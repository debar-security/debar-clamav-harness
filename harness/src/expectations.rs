use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, BufRead};

use harness_report::Sha256;
use serde::Deserialize;

use crate::difference::{Difference, DifferenceKind, ObjectPath};

#[derive(Debug, Default, Clone)]
pub struct Expectations {
    required: BTreeMap<Sha256, Vec<RequiredArchive>>,
    required_objects: BTreeSet<(Sha256, ObjectPath)>,
    refused: BTreeSet<Sha256>,
}

#[derive(Debug, Clone)]
struct RequiredArchive {
    archive: Sha256,
    files: Vec<Sha256>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unmet {
    InputNotCompared {
        input: Sha256,
    },
    ArchiveNotReported {
        input: Sha256,
        archive: Sha256,
    },
    FileNotReported {
        input: Sha256,
        archive: Sha256,
        file: Sha256,
    },
    ObjectNotReported {
        input: Sha256,
        debar_path: ObjectPath,
    },
    ClaimedOnARefusedInput {
        input: Sha256,
        debar_path: ObjectPath,
    },
}

#[derive(Debug)]
pub enum ExpectationsError {
    Io(io::Error),
    Malformed { line: usize, reason: String },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Line {
    ExtraContentRequired {
        input: Sha256,
        archive: Sha256,
        files: Vec<Sha256>,
    },
    ObjectRequired {
        input: Sha256,
        debar_path: ObjectPath,
    },
    ExtraContentRefused {
        input: Sha256,
    },
}

impl Expectations {
    pub fn read(input: impl BufRead) -> Result<Self, ExpectationsError> {
        let mut expectations = Self::default();
        for (number, text) in (1..).zip(input.lines()) {
            let text = text.map_err(ExpectationsError::Io)?;
            if text.trim().is_empty() {
                continue;
            }
            let line: Line =
                serde_json::from_str(&text).map_err(|error| ExpectationsError::Malformed {
                    line: number,
                    reason: error.to_string(),
                })?;
            match line {
                Line::ExtraContentRequired {
                    input,
                    archive,
                    files,
                } => expectations
                    .required
                    .entry(input)
                    .or_default()
                    .push(RequiredArchive { archive, files }),
                Line::ObjectRequired { debar_path, .. } if debar_path.0.is_empty() => {
                    return Err(ExpectationsError::Malformed {
                        line: number,
                        reason: "an object required names its path, from the input's own object on"
                            .to_owned(),
                    });
                }
                Line::ObjectRequired { input, debar_path } => {
                    expectations.required_objects.insert((input, debar_path));
                }
                Line::ExtraContentRefused { input } => {
                    expectations.refused.insert(input);
                }
            }
        }
        Ok(expectations)
    }

    #[must_use]
    pub fn and(mut self, other: Self) -> Self {
        for (input, archives) in other.required {
            self.required.entry(input).or_default().extend(archives);
        }
        self.required_objects.extend(other.required_objects);
        self.refused.extend(other.refused);
        self
    }

    #[must_use]
    pub fn required_inputs(&self) -> BTreeSet<String> {
        let of_objects = self.required_objects.iter().map(|(input, _)| input);
        self.required
            .keys()
            .chain(of_objects)
            .map(ToString::to_string)
            .collect()
    }

    #[must_use]
    pub fn refused_inputs(&self) -> BTreeSet<String> {
        self.refused.iter().map(ToString::to_string).collect()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.required.is_empty() && self.required_objects.is_empty() && self.refused.is_empty()
    }

    #[must_use]
    pub fn check(
        &self,
        inputs_compared: &BTreeSet<Sha256>,
        differences: &[Difference],
    ) -> Vec<Unmet> {
        let reported: BTreeSet<(Sha256, &ObjectPath)> = differences
            .iter()
            .filter_map(|difference| match &difference.kind {
                DifferenceKind::ObjectOnlyInDebar { debar_path, .. } => {
                    Some((difference.input, debar_path))
                }
                _ => None,
            })
            .collect();
        let mut unmet = Vec::new();
        for (input, archives) in &self.required {
            if !inputs_compared.contains(input) {
                unmet.push(Unmet::InputNotCompared { input: *input });
                continue;
            }
            for required in archives {
                let reports = |path: Vec<Sha256>| reported.contains(&(*input, &ObjectPath(path)));
                if !reports(vec![required.archive]) {
                    unmet.push(Unmet::ArchiveNotReported {
                        input: *input,
                        archive: required.archive,
                    });
                }
                for file in &required.files {
                    if !reports(vec![required.archive, *file]) {
                        unmet.push(Unmet::FileNotReported {
                            input: *input,
                            archive: required.archive,
                            file: *file,
                        });
                    }
                }
            }
        }
        for (input, debar_path) in &self.required_objects {
            if !inputs_compared.contains(input) {
                unmet.push(Unmet::InputNotCompared { input: *input });
            } else if !reported.contains(&(*input, debar_path)) {
                unmet.push(Unmet::ObjectNotReported {
                    input: *input,
                    debar_path: debar_path.clone(),
                });
            }
        }
        for input in &self.refused {
            if !inputs_compared.contains(input) {
                unmet.push(Unmet::InputNotCompared { input: *input });
            }
        }
        for difference in differences {
            if let DifferenceKind::ObjectOnlyInDebar { debar_path, .. } = &difference.kind
                && self.refused.contains(&difference.input)
            {
                unmet.push(Unmet::ClaimedOnARefusedInput {
                    input: difference.input,
                    debar_path: debar_path.clone(),
                });
            }
        }
        unmet
    }
}

fn written(path: &ObjectPath) -> String {
    path.0
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" > ")
}

impl fmt::Display for Unmet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputNotCompared { input } => write!(
                formatter,
                "input {input} is named by the expectations and was not compared in this run"
            ),
            Self::ArchiveNotReported { input, archive } => write!(
                formatter,
                "input {input}: Debar reported no archive {archive} the reference did not reach"
            ),
            Self::FileNotReported {
                input,
                archive,
                file,
            } => write!(
                formatter,
                "input {input}: Debar reported no file {file} of the archive {archive} the reference did not reach"
            ),
            Self::ClaimedOnARefusedInput { input, debar_path } => write!(
                formatter,
                "input {input}: Debar claimed an object the reference did not reach where it must claim none, at {}",
                written(debar_path)
            ),
            Self::ObjectNotReported { input, debar_path } => write!(
                formatter,
                "input {input}: Debar reported no object at {} that the reference did not reach",
                written(debar_path)
            ),
        }
    }
}

impl fmt::Display for ExpectationsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "cannot read the expectations: {error}"),
            Self::Malformed { line, reason } => {
                write!(formatter, "line {line} is not an expectation: {reason}")
            }
        }
    }
}

impl std::error::Error for ExpectationsError {}

impl Unmet {
    #[must_use]
    pub fn input(&self) -> Sha256 {
        match self {
            Self::InputNotCompared { input }
            | Self::ArchiveNotReported { input, .. }
            | Self::FileNotReported { input, .. }
            | Self::ObjectNotReported { input, .. }
            | Self::ClaimedOnARefusedInput { input, .. } => *input,
        }
    }
}
