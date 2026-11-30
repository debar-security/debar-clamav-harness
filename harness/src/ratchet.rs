use std::collections::BTreeSet;
use std::fmt;
use std::io::BufRead;

use harness_report::Sha256;
use serde_json::{Map, Value};

use crate::difference::{DetectionClass, Difference, DifferenceKind};

const INPUT_FIELD: &str = "input";
const KIND_FIELD: &str = "kind";
const GAP_FIELD: &str = "gap";
const CAUSE_FIELD: &str = "cause";

#[derive(Debug, Default)]
pub struct KnownDifferences(DifferenceList<Option<String>>);

#[derive(Debug, Default)]
pub struct Additions(DifferenceList<String>);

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
    pub unlisted: Vec<Difference>,
    pub listed: Vec<ListedAddition>,
    pub no_longer_occurring: Vec<Difference>,
    pub rules_not_used: Vec<Rule<String>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ListedAddition {
    pub difference: Difference,
    pub cause: String,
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
    inputs_compared: &BTreeSet<Sha256>,
    differences: Vec<Difference>,
) -> Judgement {
    let (added, others): (Vec<Difference>, Vec<Difference>) = differences
        .into_iter()
        .partition(|difference| difference.kind.is_addition());
    let others = known.0.sort(inputs_compared, others);
    let mut added = additions.0.sort(inputs_compared, added);
    explain_stronger_verdicts(&mut added);
    Judgement {
        new: others.uncovered,
        known: others
            .covered
            .into_iter()
            .map(|(difference, _)| difference)
            .collect(),
        no_longer_occurring: others.no_longer_occurring,
        rules_not_used: others.rules_not_used,
        additions: AdditionsJudgement {
            unlisted: added.uncovered,
            listed: added
                .covered
                .into_iter()
                .map(|(difference, cause)| ListedAddition { difference, cause })
                .collect(),
            no_longer_occurring: added.no_longer_occurring,
            rules_not_used: added.rules_not_used,
        },
    }
}

fn explain_stronger_verdicts(added: &mut Sorted<String>) {
    let (explained, unexplained): (Vec<_>, Vec<_>) = std::mem::take(&mut added.uncovered)
        .into_iter()
        .map(|difference| {
            let cause = stronger_verdict_cause(&difference, &added.covered);
            (difference, cause)
        })
        .partition(|(_, cause)| cause.is_some());
    added.uncovered = unexplained
        .into_iter()
        .map(|(difference, _)| difference)
        .collect();
    added.covered.extend(
        explained
            .into_iter()
            .filter_map(|(difference, cause)| cause.map(|cause| (difference, cause))),
    );
}

fn stronger_verdict_cause(verdict: &Difference, listed: &[(Difference, String)]) -> Option<String> {
    let DifferenceKind::VerdictDiffers { debar, .. } = &verdict.kind else {
        return None;
    };
    let class = DetectionClass::reported_by(*debar)?;
    listed
        .iter()
        .find_map(|(addition, cause)| match &addition.kind {
            DifferenceKind::DetectionOnlyInDebar { signature, .. }
                if addition.input == verdict.input && DetectionClass::of(signature) == class =>
            {
                Some(format!("follows from {signature}: {cause}"))
            }
            _ => None,
        })
}

impl Judgement {
    #[must_use]
    pub fn fails(&self) -> bool {
        !self.new.is_empty() || !self.additions.unlisted.is_empty()
    }
}

impl KnownDifferences {
    pub fn read(input: impl BufRead) -> Result<Self, DifferenceListError> {
        DifferenceList::read(input, GAP_FIELD, |gap| match gap {
            None => Ok(None),
            Some(Value::String(gap)) => Ok(Some(gap)),
            Some(_) => Err("the gap a line names is a sentence of text".to_owned()),
        })
        .map(Self)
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
        DifferenceList::read(input, CAUSE_FIELD, |cause| match cause {
            Some(Value::String(cause)) => Ok(cause),
            None | Some(_) => {
                Err("every addition names its cause, as a sentence of text".to_owned())
            }
        })
        .map(Self)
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
    fn read(
        input: impl BufRead,
        explanation_field: &str,
        explanation: impl Fn(Option<Value>) -> Result<Explanation, String>,
    ) -> Result<Self, DifferenceListError> {
        let mut list = Self::default();
        for (line, text) in (1..).zip(input.lines()) {
            let text = text.map_err(DifferenceListError::Io)?;
            if text.trim().is_empty() {
                continue;
            }
            let malformed = |reason: String| DifferenceListError::Malformed { line, reason };
            let mut fields: Map<String, Value> =
                serde_json::from_str(&text).map_err(|error| malformed(error.to_string()))?;
            let explanation = explanation(fields.remove(explanation_field)).map_err(malformed)?;
            if fields.contains_key(INPUT_FIELD) {
                let difference = serde_json::from_value(Value::Object(fields))
                    .map_err(|error| malformed(error.to_string()))?;
                list.entries.push(Listed {
                    difference,
                    explanation,
                });
            } else if fields.contains_key(KIND_FIELD) {
                list.rules.push(Rule {
                    fields,
                    explanation,
                });
            } else {
                return Err(malformed(
                    "a line without an input is a rule, and names at least the kind".to_owned(),
                ));
            }
        }
        Ok(list)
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
