use std::collections::BTreeSet;
use std::fmt;
use std::io::BufRead;

use harness_report::Sha256;
use serde_json::{Map, Value};

use crate::difference::{DetectionClass, Difference, DifferenceKind, ObjectPath};
use crate::proof::{AddedDetection, Confirmation, Proof, Proofs, Unconfirmed};

const INPUT_FIELD: &str = "input";
const KIND_FIELD: &str = "kind";
const GAP_FIELD: &str = "gap";
const CAUSE_FIELD: &str = "cause";
const DECISION_FIELD: &str = "decision";
const EVIDENCE_FIELD: &str = "evidence";
const OBJECT_ONLY_IN_DEBAR: &str = "object_only_in_debar";
const DETECTIONS_ONLY_IN_DEBAR: [&str; 3] = [
    "detection_only_in_debar",
    "detection_not_reported_by_reference",
    "detection_of_another_class",
];

#[derive(Debug, Default)]
pub struct KnownDifferences(DifferenceList<Option<String>>);

#[derive(Debug, Default)]
pub struct Additions {
    admitted_kinds: DifferenceList<String>,
    decided_detections: DifferenceList<Decision>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub decision: String,
    pub evidence: String,
}

#[derive(Debug)]
struct DifferenceList<Explanation> {
    entries: Vec<Listed<Explanation>>,
    rules: Vec<Rule<Explanation>>,
}

#[derive(Debug)]
struct Listed<Explanation> {
    difference: Difference,
    explanation: Explanation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule<Explanation> {
    fields: Map<String, Value>,
    explanation: Explanation,
}

#[derive(Debug, Default)]
pub struct Judgement {
    pub new: Vec<Difference>,
    pub known: Vec<Difference>,
    pub no_longer_occurring: Vec<Difference>,
    pub rules_not_used: Vec<Rule<Option<String>>>,
    pub additions: AdditionsJudgement,
}

#[derive(Debug, Default)]
pub struct AdditionsJudgement {
    pub failing: Vec<FailingAddition>,
    pub passing: Vec<PassingAddition>,
    pub no_longer_occurring: Vec<Difference>,
    pub rules_not_used: Vec<Rule<String>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FailingAddition {
    pub difference: Difference,
    pub failure: AdditionFailure,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdditionFailure {
    NotConfirmed(Unconfirmed),
    NotUnderAnAdmittedKind,
    NotListed,
    NoPassingDetectionOfItsClass,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PassingAddition {
    pub difference: Difference,
    pub ground: PassingGround,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PassingGround {
    ConfirmedByReference(Confirmation),
    Decided(Decision),
    Cause(String),
    FollowsFrom {
        signature: String,
        ground: Box<PassingGround>,
    },
}

#[derive(Debug)]
pub enum DifferenceListError {
    Io(std::io::Error),
    Malformed { line: usize, reason: String },
}

#[must_use]
pub fn judge(
    known: &KnownDifferences,
    additions: &Additions,
    proofs: &Proofs,
    inputs_compared: &BTreeSet<Sha256>,
    differences: Vec<Difference>,
) -> Judgement {
    let (added, others): (Vec<Difference>, Vec<Difference>) = differences
        .into_iter()
        .partition(|difference| difference.kind.is_addition());
    let others = known.0.sort(inputs_compared, others);
    Judgement {
        new: others.uncovered,
        known: others
            .covered
            .into_iter()
            .map(|(difference, _)| difference)
            .collect(),
        no_longer_occurring: others.no_longer_occurring,
        rules_not_used: others.rules_not_used,
        additions: judge_additions(additions, proofs, inputs_compared, added),
    }
}

fn judge_additions(
    additions: &Additions,
    proofs: &Proofs,
    inputs_compared: &BTreeSet<Sha256>,
    added: Vec<Difference>,
) -> AdditionsJudgement {
    let mut judgement = AdditionsJudgement::default();
    let mut objects = Vec::new();
    let mut detections = Vec::new();
    let mut verdicts = Vec::new();
    for difference in added {
        match (&difference.kind, AddedDetection::of(&difference)) {
            (DifferenceKind::ObjectOnlyInDebar { .. }, _) => objects.push(difference),
            (_, Some(detection)) => detections.push((difference, detection)),
            _ => verdicts.push(difference),
        }
    }
    let objects = additions.admitted_kinds.sort(inputs_compared, objects);
    let admitted: Vec<(Sha256, ObjectPath)> = objects
        .covered
        .iter()
        .filter_map(|(difference, _)| match &difference.kind {
            DifferenceKind::ObjectOnlyInDebar { debar_path, .. } => {
                Some((difference.input, debar_path.clone()))
            }
            _ => None,
        })
        .collect();
    let under_admitted_kind = |detection: &AddedDetection| {
        admitted.iter().any(|(input, debar_path)| {
            *input == detection.input && detection.debar_path.is_within(debar_path)
        })
    };
    judgement
        .passing
        .extend(
            objects
                .covered
                .into_iter()
                .map(|(difference, cause)| PassingAddition {
                    difference,
                    ground: PassingGround::Cause(cause),
                }),
        );
    judgement.failing.extend(
        objects
            .uncovered
            .into_iter()
            .map(|difference| FailingAddition {
                difference,
                failure: AdditionFailure::NotListed,
            }),
    );
    let decided = judge_detections(
        additions,
        proofs,
        inputs_compared,
        detections,
        &under_admitted_kind,
        &mut judgement,
    );
    for verdict in verdicts {
        match verdict_ground(&verdict, &judgement.passing) {
            Some(ground) => judgement.passing.push(PassingAddition {
                difference: verdict,
                ground,
            }),
            None => judgement.failing.push(FailingAddition {
                difference: verdict,
                failure: AdditionFailure::NoPassingDetectionOfItsClass,
            }),
        }
    }
    judgement.no_longer_occurring = objects.no_longer_occurring;
    judgement.no_longer_occurring.extend(decided);
    judgement.rules_not_used = objects.rules_not_used;
    judgement
}

fn judge_detections(
    additions: &Additions,
    proofs: &Proofs,
    inputs_compared: &BTreeSet<Sha256>,
    detections: Vec<(Difference, AddedDetection)>,
    under_admitted_kind: &dyn Fn(&AddedDetection) -> bool,
    judgement: &mut AdditionsJudgement,
) -> Vec<Difference> {
    let mut unconfirmed = Vec::new();
    for (difference, detection) in detections {
        match proofs.of(&detection) {
            Proof::Confirmed(confirmation @ Confirmation::InWholeInput { .. }) => {
                judgement.passing.push(PassingAddition {
                    difference,
                    ground: PassingGround::ConfirmedByReference(confirmation),
                });
            }
            Proof::Confirmed(confirmation @ Confirmation::ExtractedAndScanned { .. }) => {
                if under_admitted_kind(&detection) {
                    judgement.passing.push(PassingAddition {
                        difference,
                        ground: PassingGround::ConfirmedByReference(confirmation),
                    });
                } else {
                    judgement.failing.push(FailingAddition {
                        difference,
                        failure: AdditionFailure::NotUnderAnAdmittedKind,
                    });
                }
            }
            Proof::NotConfirmed(reason) => unconfirmed.push((difference, detection, reason)),
        }
    }
    let decided = additions.decided_detections.sort(
        inputs_compared,
        unconfirmed
            .iter()
            .map(|(difference, _, _)| difference.clone())
            .collect(),
    );
    let mut decisions: Vec<(Difference, Decision)> = decided.covered;
    for (difference, detection, reason) in unconfirmed {
        let decision = decisions
            .iter()
            .position(|(decided, _)| *decided == difference)
            .map(|position| decisions.remove(position).1);
        match decision {
            Some(decision) if under_admitted_kind(&detection) => {
                judgement.passing.push(PassingAddition {
                    difference,
                    ground: PassingGround::Decided(decision),
                });
            }
            Some(_) | None => judgement.failing.push(FailingAddition {
                difference,
                failure: AdditionFailure::NotConfirmed(reason),
            }),
        }
    }
    decided.no_longer_occurring
}

fn verdict_ground(verdict: &Difference, passing: &[PassingAddition]) -> Option<PassingGround> {
    let DifferenceKind::VerdictDiffers { debar, .. } = &verdict.kind else {
        return None;
    };
    let class = DetectionClass::reported_by(*debar)?;
    passing.iter().find_map(|addition| {
        let detection = AddedDetection::of(&addition.difference)?;
        (detection.input == verdict.input && DetectionClass::of(&detection.signature) == class)
            .then(|| PassingGround::FollowsFrom {
                signature: detection.signature,
                ground: Box::new(addition.ground.clone()),
            })
    })
}

impl Judgement {
    #[must_use]
    pub fn fails(&self) -> bool {
        !self.new.is_empty() || !self.additions.failing.is_empty()
    }
}

impl KnownDifferences {
    pub fn read(input: impl BufRead) -> Result<Self, DifferenceListError> {
        let mut list = DifferenceList::default();
        for (line, mut fields) in read_lines(input)? {
            if fields
                .get(KIND_FIELD)
                .and_then(Value::as_str)
                .is_some_and(DifferenceKind::is_addition_by_kind)
            {
                return Err(malformed(
                    line,
                    "an addition is never a known difference: it passes only by its proof, by an admitted kind of object only Debar reached, or by a person's decision in the additions",
                ));
            }
            let gap = match fields.remove(GAP_FIELD) {
                None => None,
                Some(Value::String(gap)) => Some(gap),
                Some(_) => {
                    return Err(malformed(
                        line,
                        "the gap a line names is a sentence of text",
                    ));
                }
            };
            list.add(line, fields, gap)?;
        }
        Ok(Self(list))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Additions {
    pub fn read(input: impl BufRead) -> Result<Self, DifferenceListError> {
        let mut additions = Self::default();
        for (line, mut fields) in read_lines(input)? {
            match fields.get(KIND_FIELD).and_then(Value::as_str) {
                Some(OBJECT_ONLY_IN_DEBAR) => {
                    let cause = sentence(&mut fields, CAUSE_FIELD).ok_or_else(|| {
                        malformed(
                            line,
                            "every admitted kind of object only Debar reached names its cause, as a sentence of text",
                        )
                    })?;
                    additions.admitted_kinds.add(line, fields, cause)?;
                }
                Some(kind) if DETECTIONS_ONLY_IN_DEBAR.contains(&kind) => {
                    let decision = decision(line, &mut fields)?;
                    additions.decided_detections.add(line, fields, decision)?;
                }
                _ => {
                    return Err(malformed(
                        line,
                        "the additions admit kinds of object only Debar reached, with their cause, and hold a person's decisions on detections only Debar makes; nothing else",
                    ));
                }
            }
        }
        Ok(additions)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.admitted_kinds
            .len()
            .saturating_add(self.decided_detections.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.admitted_kinds.is_empty() && self.decided_detections.is_empty()
    }
}

fn decision(line: usize, fields: &mut Map<String, Value>) -> Result<Decision, DifferenceListError> {
    if fields.contains_key(CAUSE_FIELD) {
        return Err(malformed(
            line,
            "a cause never passes a detection only Debar makes: it is proved, or a person decides on that one detection, under an admitted kind, with its evidence",
        ));
    }
    if !fields.contains_key(INPUT_FIELD) {
        return Err(malformed(
            line,
            "a decision on a detection only Debar makes names the one input, object and signature it was made for",
        ));
    }
    let decision = sentence(fields, DECISION_FIELD);
    let evidence = sentence(fields, EVIDENCE_FIELD);
    match (decision, evidence) {
        (Some(decision), Some(evidence)) => Ok(Decision { decision, evidence }),
        _ => Err(malformed(
            line,
            "a decision on a detection only Debar makes states who decided and when, and its evidence, each as a sentence of text",
        )),
    }
}

fn sentence(fields: &mut Map<String, Value>, name: &str) -> Option<String> {
    match fields.remove(name) {
        Some(Value::String(text)) => Some(text),
        _ => None,
    }
}

fn malformed(line: usize, reason: &str) -> DifferenceListError {
    DifferenceListError::Malformed {
        line,
        reason: reason.to_owned(),
    }
}

type LineFields = Map<String, Value>;

fn read_lines(input: impl BufRead) -> Result<Vec<(usize, LineFields)>, DifferenceListError> {
    let mut lines = Vec::new();
    for (line, text) in (1..).zip(input.lines()) {
        let text = text.map_err(DifferenceListError::Io)?;
        if text.trim().is_empty() {
            continue;
        }
        let fields: Map<String, Value> =
            serde_json::from_str(&text).map_err(|error| malformed(line, &error.to_string()))?;
        lines.push((line, fields));
    }
    Ok(lines)
}

struct Sorted<Explanation> {
    covered: Vec<(Difference, Explanation)>,
    uncovered: Vec<Difference>,
    no_longer_occurring: Vec<Difference>,
    rules_not_used: Vec<Rule<Explanation>>,
}

impl<Explanation> Default for DifferenceList<Explanation> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl<Explanation: Clone> DifferenceList<Explanation> {
    fn add(
        &mut self,
        line: usize,
        fields: Map<String, Value>,
        explanation: Explanation,
    ) -> Result<(), DifferenceListError> {
        if fields.contains_key(INPUT_FIELD) {
            let difference = serde_json::from_value(Value::Object(fields))
                .map_err(|error| malformed(line, &error.to_string()))?;
            self.entries.push(Listed {
                difference,
                explanation,
            });
        } else if fields.contains_key(KIND_FIELD) {
            self.rules.push(Rule {
                fields,
                explanation,
            });
        } else {
            return Err(malformed(
                line,
                "a line without an input is a rule, and names at least the kind",
            ));
        }
        Ok(())
    }

    fn len(&self) -> usize {
        self.entries.len().saturating_add(self.rules.len())
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.rules.is_empty()
    }

    fn sort(
        &self,
        inputs_compared: &BTreeSet<Sha256>,
        differences: Vec<Difference>,
    ) -> Sorted<Explanation> {
        let mut unused: Vec<Option<&Listed<Explanation>>> = self
            .entries
            .iter()
            .filter(|entry| inputs_compared.contains(&entry.difference.input))
            .map(Some)
            .collect();
        let mut rule_used = vec![false; self.rules.len()];
        let mut sorted = Sorted {
            covered: Vec::new(),
            uncovered: Vec::new(),
            no_longer_occurring: Vec::new(),
            rules_not_used: Vec::new(),
        };
        for difference in differences {
            let entry = unused
                .iter_mut()
                .find(|entry| entry.is_some_and(|listed| listed.difference == difference));
            if let Some(slot) = entry {
                if let Some(listed) = slot.take() {
                    sorted
                        .covered
                        .push((difference, listed.explanation.clone()));
                }
                continue;
            }
            let rule = self
                .rules
                .iter()
                .zip(rule_used.iter_mut())
                .find(|(rule, _)| rule.covers(&difference));
            match rule {
                Some((rule, used)) => {
                    *used = true;
                    sorted.covered.push((difference, rule.explanation.clone()));
                }
                None => sorted.uncovered.push(difference),
            }
        }
        sorted.no_longer_occurring = unused
            .into_iter()
            .flatten()
            .map(|listed| listed.difference.clone())
            .collect();
        sorted.rules_not_used = self
            .rules
            .iter()
            .zip(rule_used)
            .filter(|(_, used)| !used)
            .map(|(rule, _)| rule.clone())
            .collect();
        sorted
    }
}

impl<Explanation> Rule<Explanation> {
    fn covers(&self, difference: &Difference) -> bool {
        let Ok(Value::Object(fields)) = serde_json::to_value(difference) else {
            return false;
        };
        self.fields
            .iter()
            .all(|(name, value)| fields.get(name) == Some(value))
    }
}

impl<Explanation> fmt::Display for Rule<Explanation> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", Value::Object(self.fields.clone()))
    }
}

impl fmt::Display for DifferenceListError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "cannot read the list of differences: {error}"),
            Self::Malformed { line, reason } => {
                write!(formatter, "line {line} is not a difference: {reason}")
            }
        }
    }
}

impl std::error::Error for DifferenceListError {}
