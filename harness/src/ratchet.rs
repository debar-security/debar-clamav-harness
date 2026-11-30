use std::collections::BTreeSet;
use std::fmt;
use std::io::BufRead;

use harness_report::Sha256;
use serde_json::{Map, Value};

use crate::difference::{DetectionClass, Difference, DifferenceKind};
use crate::proof::{AddedDetection, Proof, Proofs, Unconfirmed};

const INPUT_FIELD: &str = "input";
const KIND_FIELD: &str = "kind";
const GAP_FIELD: &str = "gap";
const CAUSE_FIELD: &str = "cause";
const DECISION_FIELD: &str = "decision";
const EVIDENCE_FIELD: &str = "evidence";
const OBJECT_ONLY_IN_DEBAR: &str = "object_only_in_debar";
const DETECTION_ONLY_IN_DEBAR: &str = "detection_only_in_debar";

#[derive(Debug, Default)]
pub struct KnownDifferences(DifferenceList<Option<String>>);

#[derive(Debug, Default)]
pub struct Additions {
    objects: DifferenceList<String>,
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
    ConfirmedByReference {
        object: Sha256,
    },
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
    let mut unconfirmed = Vec::new();
    let mut verdicts = Vec::new();
    for difference in added {
        match (&difference.kind, AddedDetection::of(&difference)) {
            (DifferenceKind::ObjectOnlyInDebar { .. }, _) => objects.push(difference),
            (_, Some(detection)) => match proofs.of(&detection) {
                Proof::Confirmed { object } => judgement.passing.push(PassingAddition {
                    difference,
                    ground: PassingGround::ConfirmedByReference { object },
                }),
                Proof::NotConfirmed(reason) => unconfirmed.push((difference, reason)),
            },
            _ => verdicts.push(difference),
        }
    }
    let objects = additions.objects.sort(inputs_compared, objects);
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
    let mut reasons = unconfirmed;
    let decided = additions.decided_detections.sort(
        inputs_compared,
        reasons
            .iter()
            .map(|(difference, _)| difference.clone())
            .collect(),
    );
    judgement
        .passing
        .extend(
            decided
                .covered
                .into_iter()
                .map(|(difference, decision)| PassingAddition {
                    difference,
                    ground: PassingGround::Decided(decision),
                }),
        );
    for difference in decided.uncovered {
        let position = reasons
            .iter()
            .position(|(unconfirmed, _)| *unconfirmed == difference);
        let reason = match position {
            Some(position) => reasons.remove(position).1,
            None => Unconfirmed::NoProofScan,
        };
        judgement.failing.push(FailingAddition {
            difference,
            failure: AdditionFailure::NotConfirmed(reason),
        });
    }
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
    judgement
        .no_longer_occurring
        .extend(decided.no_longer_occurring);
    judgement.rules_not_used = objects.rules_not_used;
    judgement
}

fn verdict_ground(verdict: &Difference, passing: &[PassingAddition]) -> Option<PassingGround> {
    let DifferenceKind::VerdictDiffers { debar, .. } = &verdict.kind else {
        return None;
    };
    let class = DetectionClass::reported_by(*debar)?;
    passing
        .iter()
        .find_map(|addition| match &addition.difference.kind {
            DifferenceKind::DetectionOnlyInDebar { signature, .. }
                if addition.difference.input == verdict.input
                    && DetectionClass::of(signature) == class =>
            {
                Some(PassingGround::FollowsFrom {
                    signature: signature.clone(),
                    ground: Box::new(addition.ground.clone()),
                })
            }
            _ => None,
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
                            "every object only Debar reached is listed with its cause, as a sentence of text",
                        )
                    })?;
                    additions.objects.add(line, fields, cause)?;
                }
                Some(DETECTION_ONLY_IN_DEBAR) => {
                    let decision = decision(line, &mut fields)?;
                    additions.decided_detections.add(line, fields, decision)?;
                }
                _ => {
                    return Err(malformed(
                        line,
                        "the additions list objects only Debar reached, with their cause, and a person's decisions on detections only Debar makes; nothing else",
                    ));
                }
            }
        }
        Ok(additions)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.objects
            .len()
            .saturating_add(self.decided_detections.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty() && self.decided_detections.is_empty()
    }
}

fn decision(line: usize, fields: &mut Map<String, Value>) -> Result<Decision, DifferenceListError> {
    if fields.contains_key(CAUSE_FIELD) {
        return Err(malformed(
            line,
            "a cause never passes a detection only Debar makes: the reference confirms it, or a person decides on one occurrence with its evidence",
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
