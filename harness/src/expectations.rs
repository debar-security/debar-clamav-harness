use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, BufRead};

use harness_report::Sha256;
use serde::Deserialize;

use crate::difference::{Difference, DifferenceKind, ObjectPath};
use crate::printable_name::printable;

#[derive(Debug, Default, Clone)]
pub struct Expectations {
    required: BTreeMap<Sha256, Vec<Required>>,
    refused: BTreeSet<Sha256>,
}

#[derive(Debug, Clone)]
enum Required {
    Archive {
        archive: Sha256,
        files: Vec<Sha256>,
    },
    Object {
        debar_path: ObjectPath,
        detections: BTreeSet<String>,
    },
    Detection {
        debar_path: ObjectPath,
        signature: String,
    },
    DetectionOnlyInDebar {
        debar_path: ObjectPath,
        signature: String,
    },
}

type DetectionsOfTheObjectsReported<'d> = BTreeMap<(Sha256, &'d ObjectPath), Vec<&'d [String]>>;
type DetectionsOnlyInDebar<'d> = BTreeSet<(Sha256, &'d ObjectPath, &'d str)>;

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
    DetectionNotReported {
        input: Sha256,
        debar_path: ObjectPath,
        signature: String,
    },
    DetectionOnlyInDebarNotReported {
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
#[serde(tag = "kind", deny_unknown_fields)]
enum Line {
    #[serde(rename = "extra_content_required")]
    ContentRequired {
        input: Sha256,
        archive: Sha256,
        files: Vec<Sha256>,
    },
    #[serde(rename = "extra_object_required")]
    ObjectRequired {
        input: Sha256,
        debar_path: ObjectPath,
        detections: BTreeSet<String>,
    },
    #[serde(rename = "detection_required")]
    DetectionRequired {
        input: Sha256,
        path: ObjectPath,
        signature: String,
    },
    #[serde(rename = "detection_only_in_debar_required")]
    DetectionOnlyInDebarRequired {
        input: Sha256,
        debar_path: ObjectPath,
        signature: String,
    },
    #[serde(rename = "extra_content_refused")]
    ContentRefused { input: Sha256 },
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
                Line::ContentRequired {
                    input,
                    archive,
                    files,
                } => expectations
                    .required
                    .entry(input)
                    .or_default()
                    .push(Required::Archive { archive, files }),
                Line::ObjectRequired {
                    input,
                    debar_path,
                    detections,
                } => {
                    refuse_no_object(number, &debar_path)?;
                    expectations
                        .required
                        .entry(input)
                        .or_default()
                        .push(Required::Object {
                            debar_path,
                            detections,
                        });
                }
                Line::DetectionRequired {
                    input,
                    path,
                    signature,
                } => expectations
                    .required
                    .entry(input)
                    .or_default()
                    .push(Required::Detection {
                        debar_path: path,
                        signature,
                    }),
                Line::DetectionOnlyInDebarRequired {
                    input,
                    debar_path,
                    signature,
                } => {
                    refuse_no_object(number, &debar_path)?;
                    expectations.required.entry(input).or_default().push(
                        Required::DetectionOnlyInDebar {
                            debar_path,
                            signature,
                        },
                    );
                }
                Line::ContentRefused { input } => {
                    expectations.refused.insert(input);
                }
            }
        }
        Ok(expectations)
    }

    #[must_use]
    pub fn and(mut self, other: Self) -> Self {
        for (input, required) in other.required {
            self.required.entry(input).or_default().extend(required);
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
        self.required.keys().chain(&self.refused).copied().collect()
    }

    #[must_use]
    pub fn check(
        &self,
        inputs_compared: &BTreeSet<Sha256>,
        differences: &[Difference],
    ) -> Vec<Unmet> {
        let mut reported = DetectionsOfTheObjectsReported::new();
        let mut only_in_debar = DetectionsOnlyInDebar::new();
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
                    .push(detections);
            }
            if let DifferenceKind::DetectionOnlyInDebar {
                debar_path,
                signature,
                ..
            } = &difference.kind
            {
                only_in_debar.insert((difference.input, debar_path, signature.as_str()));
                if debar_path.0.is_empty() {
                    reported
                        .entry((difference.input, debar_path))
                        .or_default()
                        .push(std::slice::from_ref(signature));
                }
            }
        }
        let mut unmet: Vec<Unmet> = self
            .inputs_named()
            .difference(inputs_compared)
            .map(|input| Unmet::InputNotCompared { input: *input })
            .collect();
        for (input, required) in &self.required {
            if !inputs_compared.contains(input) {
                continue;
            }
            for required in required {
                required.check(*input, &reported, &only_in_debar, &mut unmet);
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

impl Required {
    fn check(
        &self,
        input: Sha256,
        reported: &DetectionsOfTheObjectsReported<'_>,
        only_in_debar: &DetectionsOnlyInDebar<'_>,
        unmet: &mut Vec<Unmet>,
    ) {
        match self {
            Self::Archive { archive, files } => {
                let reports =
                    |path: Vec<Sha256>| reported.contains_key(&(input, &ObjectPath(path)));
                if !reports(vec![*archive]) {
                    unmet.push(Unmet::ArchiveNotReported {
                        input,
                        archive: *archive,
                    });
                }
                for file in files {
                    if !reports(vec![*archive, *file]) {
                        unmet.push(Unmet::FileNotReported {
                            input,
                            archive: *archive,
                            file: *file,
                        });
                    }
                }
            }
            Self::Object {
                debar_path,
                detections,
            } => {
                let Some(occurrences) = reported.get(&(input, debar_path)) else {
                    unmet.push(Unmet::ObjectNotReported {
                        input,
                        debar_path: debar_path.clone(),
                    });
                    return;
                };
                for signature in detections {
                    if !occurrences.iter().all(|made| made.contains(signature)) {
                        unmet.push(Unmet::DetectionNotReported {
                            input,
                            debar_path: debar_path.clone(),
                            signature: signature.clone(),
                        });
                    }
                }
            }
            Self::Detection {
                debar_path,
                signature,
            } => {
                if !reported
                    .get(&(input, debar_path))
                    .is_some_and(|occurrences| {
                        occurrences.iter().any(|made| made.contains(signature))
                    })
                {
                    unmet.push(Unmet::DetectionNotReported {
                        input,
                        debar_path: debar_path.clone(),
                        signature: signature.clone(),
                    });
                }
            }
            Self::DetectionOnlyInDebar {
                debar_path,
                signature,
            } => {
                if !only_in_debar.contains(&(input, debar_path, signature.as_str())) {
                    unmet.push(Unmet::DetectionOnlyInDebarNotReported {
                        input,
                        debar_path: debar_path.clone(),
                        signature: signature.clone(),
                    });
                }
            }
        }
    }
}

fn refuse_no_object(line: usize, debar_path: &ObjectPath) -> Result<(), ExpectationsError> {
    if debar_path.0.is_empty() {
        return Err(ExpectationsError::Malformed {
            line,
            reason: "debar_path names no object".to_owned(),
        });
    }
    Ok(())
}

struct Along<'p>(&'p ObjectPath);

impl fmt::Display for Along<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.0.is_empty() {
            return self.0.fmt(formatter);
        }
        for (place, object) in self.0.0.iter().enumerate() {
            let before = if place == 0 { "" } else { " > " };
            write!(formatter, "{before}{object}")?;
        }
        Ok(())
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
            Self::ObjectNotReported { input, debar_path } => write!(
                formatter,
                "input {input}: Debar reported no object the reference did not reach at {}",
                Along(debar_path)
            ),
            Self::DetectionNotReported {
                input,
                debar_path,
                signature,
            } => write!(
                formatter,
                "input {input}: Debar did not detect {} in the object it must detect it in, at {}",
                printable(signature),
                Along(debar_path)
            ),
            Self::DetectionOnlyInDebarNotReported {
                input,
                debar_path,
                signature,
            } => write!(
                formatter,
                "input {input}: Debar alone must detect {} in the object at {}, and no such difference was found",
                printable(signature),
                Along(debar_path)
            ),
            Self::ClaimedOnARefusedInput { input, debar_path } => write!(
                formatter,
                "input {input}: Debar claimed an object the reference did not reach where it must claim none, at {}",
                Along(debar_path)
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
            | Self::DetectionNotReported { input, .. }
            | Self::DetectionOnlyInDebarNotReported { input, .. }
            | Self::ClaimedOnARefusedInput { input, .. } => *input,
        }
    }
}
