use std::fmt;

use harness_report::{DatabaseVersion, Limit, Sha256, Verdict};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Difference {
    pub input: Sha256,
    #[serde(flatten)]
    pub kind: DifferenceKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ObjectPath(pub Vec<Sha256>);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DifferenceKind {
    DatabasesDiffer {
        reference: Vec<DatabaseVersion>,
        debar: Vec<DatabaseVersion>,
    },
    VerdictDiffers {
        reference: Verdict,
        debar: Verdict,
    },
    VerdictWithoutItsDetection {
        debar: Verdict,
    },
    LimitOnlyInDebar {
        limit: Limit,
    },
    ObjectOnlyInReference {
        path: ObjectPath,
        #[serde(rename = "type")]
        file_type: Option<String>,
        detections: Vec<String>,
    },
    ObjectOnlyInDebar {
        path: ObjectPath,
        debar_path: ObjectPath,
        #[serde(rename = "type")]
        file_type: Option<String>,
        container_type: Option<String>,
        detections: Vec<String>,
    },
    TypeDiffers {
        path: ObjectPath,
        reference: Option<String>,
        debar: Option<String>,
    },
    DepthDiffers {
        path: ObjectPath,
        reference: u32,
        debar: u32,
    },
    SizeDiffers {
        path: ObjectPath,
        reference: u64,
        debar: u64,
    },
    HashDiffers {
        path: ObjectPath,
        reference: Sha256,
        debar: Sha256,
    },
    DetectionOnlyInReference {
        path: ObjectPath,
        signature: String,
    },
    DetectionOnlyInDebar {
        path: ObjectPath,
        debar_path: ObjectPath,
        signature: String,
    },
    DetectionNotReportedByReference {
        debar_path: ObjectPath,
        signature: String,
    },
    DetectionOfAnotherClass {
        debar_path: ObjectPath,
        signature: String,
    },
}

impl DifferenceKind {
    #[must_use]
    pub fn is_addition(&self) -> bool {
        match self {
            Self::DetectionOnlyInDebar { .. }
            | Self::ObjectOnlyInDebar { .. }
            | Self::DetectionNotReportedByReference { .. }
            | Self::DetectionOfAnotherClass { .. } => true,
            Self::VerdictDiffers { reference, debar } => {
                match (detection_strength(*reference), detection_strength(*debar)) {
                    (Some(reference), Some(debar)) => debar > reference,
                    (None, _) | (_, None) => false,
                }
            }
            Self::DatabasesDiffer { .. }
            | Self::VerdictWithoutItsDetection { .. }
            | Self::LimitOnlyInDebar { .. }
            | Self::ObjectOnlyInReference { .. }
            | Self::TypeDiffers { .. }
            | Self::DepthDiffers { .. }
            | Self::SizeDiffers { .. }
            | Self::HashDiffers { .. }
            | Self::DetectionOnlyInReference { .. } => false,
        }
    }

    #[must_use]
    pub fn is_addition_by_kind(name: &str) -> bool {
        ADDITION_KINDS.contains(&name)
    }
}

const ADDITION_KINDS: [&str; 4] = [
    "detection_only_in_debar",
    "object_only_in_debar",
    "detection_not_reported_by_reference",
    "detection_of_another_class",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DetectionClass {
    Strong,
    PotentiallyUnwanted,
}

const POTENTIALLY_UNWANTED_PREFIXES: [&str; 3] = ["PUA.", "Heuristics.", "BC.Heuristics."];

impl DetectionClass {
    #[must_use]
    pub fn of(signature: &str) -> Self {
        if POTENTIALLY_UNWANTED_PREFIXES
            .iter()
            .any(|prefix| signature.starts_with(prefix))
        {
            Self::PotentiallyUnwanted
        } else {
            Self::Strong
        }
    }

    #[must_use]
    pub fn reported_by(verdict: Verdict) -> Option<Self> {
        match verdict {
            Verdict::StrongIndicator => Some(Self::Strong),
            Verdict::PotentiallyUnwanted => Some(Self::PotentiallyUnwanted),
            Verdict::NothingFound | Verdict::Trusted => None,
        }
    }
}

#[must_use]
pub fn reports_more_than(debar: Verdict, reference: Verdict) -> bool {
    let detecting = |verdict| match verdict {
        Verdict::NothingFound | Verdict::Trusted => 0,
        Verdict::PotentiallyUnwanted => 1,
        Verdict::StrongIndicator => 2,
    };
    detecting(debar) > detecting(reference)
}

fn detection_strength(verdict: Verdict) -> Option<u8> {
    match verdict {
        Verdict::NothingFound => Some(0),
        Verdict::PotentiallyUnwanted => Some(1),
        Verdict::StrongIndicator => Some(2),
        Verdict::Trusted => None,
    }
}

impl ObjectPath {
    #[must_use]
    pub fn child(&self, content: Sha256) -> Self {
        let mut steps = self.0.clone();
        steps.push(content);
        Self(steps)
    }

    #[must_use]
    pub fn object_in(&self, input: Sha256) -> Sha256 {
        self.0.last().copied().unwrap_or(input)
    }

    #[must_use]
    pub fn is_within(&self, ancestor: &Self) -> bool {
        self.0.starts_with(&ancestor.0)
    }

    #[must_use]
    pub fn reading_each_object_once(&self) -> Self {
        let mut steps = self.0.clone();
        steps.dedup();
        Self(steps)
    }
}

impl fmt::Display for ObjectPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return formatter.write_str("top level");
        }
        let steps: Vec<String> = self.0.iter().map(short_hash).collect();
        formatter.write_str(&steps.join(" > "))
    }
}

const SHORT_HASH_DIGITS: usize = 12;

#[must_use]
pub fn short_hash(content: &Sha256) -> String {
    content
        .to_string()
        .chars()
        .take(SHORT_HASH_DIGITS)
        .collect()
}

fn type_name(file_type: Option<&str>) -> &str {
    file_type.unwrap_or("untyped")
}

impl fmt::Display for DifferenceKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DatabasesDiffer { reference, debar } => write!(
                formatter,
                "databases differ: reference {}, Debar {}",
                database_list(reference),
                database_list(debar)
            ),
            Self::VerdictDiffers { reference, debar } => write!(
                formatter,
                "verdict differs: reference {reference}, Debar {debar}"
            ),
            Self::VerdictWithoutItsDetection { debar } => write!(
                formatter,
                "Debar's verdict names no detection of its class: {debar}"
            ),
            Self::LimitOnlyInDebar { limit } => {
                write!(formatter, "limit reached only by Debar: {limit}")
            }
            Self::ObjectOnlyInReference {
                path,
                file_type,
                detections,
            }
            | Self::ObjectOnlyInDebar {
                path,
                file_type,
                detections,
                ..
            } => write!(
                formatter,
                "object only in {} at {path}: {} {detections:?}",
                if self.is_addition() {
                    "Debar"
                } else {
                    "reference"
                },
                type_name(file_type.as_deref())
            ),
            Self::TypeDiffers {
                path,
                reference,
                debar,
            } => write!(
                formatter,
                "type differs at {path}: reference {}, Debar {}",
                type_name(reference.as_deref()),
                type_name(debar.as_deref())
            ),
            Self::DepthDiffers {
                path,
                reference,
                debar,
            } => number_differs(formatter, "depth", path, reference, debar),
            Self::SizeDiffers {
                path,
                reference,
                debar,
            } => number_differs(formatter, "size", path, reference, debar),
            Self::HashDiffers {
                path,
                reference,
                debar,
            } => write!(
                formatter,
                "content differs at {path}: reference {}, Debar {}",
                short_hash(reference),
                short_hash(debar)
            ),
            Self::DetectionOnlyInReference { path, signature } => write!(
                formatter,
                "detection only in reference at {path}: {signature}"
            ),
            Self::DetectionOnlyInDebar {
                path,
                debar_path,
                signature,
            } => write!(
                formatter,
                "detection only in Debar at {}: {signature}",
                both_paths(path, debar_path)
            ),
            Self::DetectionNotReportedByReference {
                debar_path,
                signature,
            } => write!(
                formatter,
                "Debar's detection at {debar_path} is not one the reference reports for the input with every match: {signature}"
            ),
            Self::DetectionOfAnotherClass {
                debar_path,
                signature,
            } => write!(
                formatter,
                "Debar's detection at {debar_path} is of another class than the reference's: {signature}"
            ),
        }
    }
}

fn number_differs<Number: fmt::Display>(
    formatter: &mut fmt::Formatter<'_>,
    name: &str,
    path: &ObjectPath,
    reference: Number,
    debar: Number,
) -> fmt::Result {
    write!(
        formatter,
        "{name} differs at {path}: reference {reference}, Debar {debar}"
    )
}

fn both_paths(path: &ObjectPath, debar_path: &ObjectPath) -> String {
    if debar_path == path {
        path.to_string()
    } else {
        format!("{path} (Debar's object {debar_path})")
    }
}

fn database_list(databases: &[DatabaseVersion]) -> String {
    let names: Vec<String> = databases
        .iter()
        .map(|database| format!("{} {}", database.name, database.version))
        .collect();
    names.join(", ")
}
