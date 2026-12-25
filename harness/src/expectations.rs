use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, BufRead};

use harness_report::Sha256;
use serde::Deserialize;

use crate::difference::{Difference, DifferenceKind, ObjectPath};

#[derive(Debug, Default, Clone)]
pub struct Expectations {
    required: BTreeMap<Sha256, Vec<RequiredArchive>>,
    required_detections: BTreeMap<Sha256, Vec<RequiredDetection>>,
    refused: BTreeSet<Sha256>,
}

#[derive(Debug, Clone)]
struct RequiredArchive {
    archive: Sha256,
    files: Vec<Sha256>,
}

#[derive(Debug, Clone)]
struct RequiredDetection {
    path: ObjectPath,
    signature: String,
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
    DetectionNotReported {
        input: Sha256,
        debar_path: ObjectPath,
        signature: String,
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
    DetectionRequired {
        input: Sha256,
        path: Vec<Sha256>,
        signature: String,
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
                Line::DetectionRequired {
                    input,
                    path,
                    signature,
                } => expectations
                    .required_detections
                    .entry(input)
                    .or_default()
                    .push(RequiredDetection {
                        path: ObjectPath(path),
                        signature,
                    }),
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
        for (input, detections) in other.required_detections {
            self.required_detections
                .entry(input)
                .or_default()
                .extend(detections);
        }
        self.refused.extend(other.refused);
        self
    }

    #[must_use]
    pub fn required_inputs(&self) -> BTreeSet<String> {
        self.required.keys().map(ToString::to_string).collect()
    }

    #[must_use]
    pub fn refused_inputs(&self) -> BTreeSet<String> {
        self.refused.iter().map(ToString::to_string).collect()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inputs_named().is_empty()
    }

    fn inputs_named(&self) -> BTreeSet<Sha256> {
        self.required
            .keys()
            .chain(self.required_detections.keys())
            .chain(&self.refused)
            .copied()
            .collect()
    }

    #[must_use]
    pub fn check(
        &self,
        inputs_compared: &BTreeSet<Sha256>,
        differences: &[Difference],
    ) -> Vec<Unmet> {
        let mut reported: BTreeMap<(Sha256, &ObjectPath), BTreeSet<&str>> = BTreeMap::new();
        for difference in differences {
            if let DifferenceKind::ObjectOnlyInDebar {
                debar_path,
                detections,
                ..
            } = &difference.kind
            {
                reported
                    .entry((difference.input, debar_path))
                    .or_default()
                    .extend(detections.iter().map(String::as_str));
            }
        }
        let mut unmet: Vec<Unmet> = self
            .inputs_named()
            .difference(inputs_compared)
            .map(|input| Unmet::InputNotCompared { input: *input })
            .collect();
        let compared = |input: &Sha256| inputs_compared.contains(input);
        for (input, archives) in self.required.iter().filter(|(input, _)| compared(input)) {
            for required in archives {
                let reports =
                    |path: Vec<Sha256>| reported.contains_key(&(*input, &ObjectPath(path)));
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
        for (input, detections) in self
            .required_detections
            .iter()
            .filter(|(input, _)| compared(input))
        {
            for required in detections {
                if !reported
                    .get(&(*input, &required.path))
                    .is_some_and(|names| names.contains(required.signature.as_str()))
                {
                    unmet.push(Unmet::DetectionNotReported {
                        input: *input,
                        debar_path: required.path.clone(),
                        signature: required.signature.clone(),
                    });
                }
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
                in_full(debar_path)
            ),
            Self::DetectionNotReported {
                input,
                debar_path,
                signature,
            } => write!(
                formatter,
                "input {input}: Debar reported no detection {signature} on an object the reference did not reach, at {}",
                in_full(debar_path)
            ),
        }
    }
}

fn in_full(path: &ObjectPath) -> String {
    path.0
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" > ")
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
            | Self::DetectionNotReported { input, .. }
            | Self::ClaimedOnARefusedInput { input, .. } => *input,
        }
    }
}
