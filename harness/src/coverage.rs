use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use harness_report::{ObjectId, Report, Sha256};
use serde::Serialize;

use crate::comparison::{DifferentInputs, compare, every_detection};
use crate::difference::{Difference, DifferenceKind, ObjectPath};

const UNTYPED_KIND: &str = "untyped";
const HEURISTIC_PREFIXES: [&str; 2] = ["Heuristics.", "BC.Heuristics."];
const MISSING_REASONS_SHOWN: usize = 10;

pub enum DebarScan {
    Reported(Report),
    Failed(String),
}

#[derive(Debug, Serialize)]
pub struct SampleCoverage {
    pub input: Sha256,
    pub kind: String,
    pub reference: BTreeSet<String>,
    pub debar: Option<BTreeSet<String>>,
    pub debar_failure: Option<String>,
    pub debar_only: Vec<String>,
    pub missing: Option<MissingReason>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MissingReason {
    DebarFailed,
    NotReached {
        file_type: Option<String>,
        inside: Option<String>,
    },
    TypedDifferently {
        reference: Option<String>,
        debar: Option<String>,
    },
    ExtractedDifferently {
        file_type: Option<String>,
    },
    ReferenceHeuristic {
        signature: String,
    },
    NotMatched {
        file_type: Option<String>,
    },
}

#[derive(Debug, Default)]
pub struct KindCoverage {
    pub samples: usize,
    pub detected_by_reference: usize,
    pub debar_reports_a_reference_name: usize,
    pub debar_reports_every_reference_name: usize,
    pub debar_only: usize,
    pub debar_failed: usize,
}

#[derive(Debug, Default)]
pub struct CoverageTable {
    pub kinds: BTreeMap<String, KindCoverage>,
    pub all: KindCoverage,
    pub missing_reasons: BTreeMap<MissingReason, usize>,
}

impl SampleCoverage {
    #[must_use]
    pub fn detected_by_reference(&self) -> bool {
        !self.reference.is_empty()
    }

    #[must_use]
    pub fn debar_reports_a_reference_name(&self) -> bool {
        self.debar
            .as_ref()
            .is_some_and(|debar| !debar.is_disjoint(&self.reference))
    }

    #[must_use]
    pub fn debar_reports_every_reference_name(&self) -> bool {
        self.detected_by_reference()
            && self
                .debar
                .as_ref()
                .is_some_and(|debar| debar.is_superset(&self.reference))
    }
}

pub fn measure_sample(
    reference: &Report,
    debar: &DebarScan,
) -> Result<SampleCoverage, DifferentInputs> {
    let reference_names = every_detection(reference);
    let kind = reference
        .top_level()
        .file_type
        .clone()
        .unwrap_or_else(|| UNTYPED_KIND.to_owned());
    let mut sample = SampleCoverage {
        input: reference.top_level().sha256,
        kind,
        reference: reference_names,
        debar: None,
        debar_failure: None,
        debar_only: Vec::new(),
        missing: None,
    };
    let differences = match debar {
        DebarScan::Failed(failure) => {
            sample.debar_failure = Some(failure.clone());
            Vec::new()
        }
        DebarScan::Reported(debar) => {
            let differences = compare(reference, debar)?;
            let debar_names = every_detection(debar);
            sample.debar_only = debar_names.difference(&sample.reference).cloned().collect();
            sample.debar = Some(debar_names);
            differences
        }
    };
    if sample.detected_by_reference() && !sample.debar_reports_a_reference_name() {
        sample.missing = Some(match debar {
            DebarScan::Failed(_) => MissingReason::DebarFailed,
            DebarScan::Reported(_) => why_missed(reference, &differences),
        });
    }
    Ok(sample)
}

fn why_missed(reference: &Report, differences: &[Difference]) -> MissingReason {
    let paths = reference_paths(reference);
    let Some((detected_on, path)) = reference
        .objects()
        .find(|object| !object.detections.is_empty())
        .and_then(|object| Some((object, paths.get(&object.id)?)))
    else {
        return MissingReason::NotMatched { file_type: None };
    };
    let type_at = |at: &ObjectPath| {
        reference
            .objects()
            .find(|object| paths.get(&object.id) == Some(at))
            .and_then(|object| object.file_type.clone())
    };
    let above_or_at = |at: &ObjectPath| path.0.starts_with(&at.0);
    let kinds = || differences.iter().map(|difference| &difference.kind);
    if let Some(missing) = kinds().find_map(|kind| match kind {
        DifferenceKind::ObjectOnlyInReference {
            path: at,
            file_type,
            ..
        } if above_or_at(at) => Some(MissingReason::NotReached {
            file_type: file_type.clone(),
            inside: type_at(&parent_path(at)),
        }),
        _ => None,
    }) {
        return missing;
    }
    if let Some(typed) = kinds().find_map(|kind| match kind {
        DifferenceKind::TypeDiffers {
            path: at,
            reference,
            debar,
        } if above_or_at(at) => Some(MissingReason::TypedDifferently {
            reference: reference.clone(),
            debar: debar.clone(),
        }),
        _ => None,
    }) {
        return typed;
    }
    if let Some(extracted) = kinds().find_map(|kind| match kind {
        DifferenceKind::SizeDiffers { path: at, .. }
        | DifferenceKind::HashDiffers { path: at, .. }
            if above_or_at(at) =>
        {
            Some(MissingReason::ExtractedDifferently {
                file_type: type_at(at),
            })
        }
        _ => None,
    }) {
        return extracted;
    }
    match detected_on
        .detections
        .iter()
        .find(|name| is_heuristic(name))
    {
        Some(signature) => MissingReason::ReferenceHeuristic {
            signature: signature.clone(),
        },
        None => MissingReason::NotMatched {
            file_type: detected_on.file_type.clone(),
        },
    }
}

fn reference_paths(reference: &Report) -> BTreeMap<ObjectId, ObjectPath> {
    let mut paths = BTreeMap::new();
    for object in reference.objects() {
        let path = match object.parent.and_then(|parent| paths.get(&parent)) {
            Some(parent_path) => ObjectPath::child(parent_path, object.sha256),
            None => ObjectPath(Vec::new()),
        };
        paths.insert(object.id, path);
    }
    paths
}

fn parent_path(path: &ObjectPath) -> ObjectPath {
    let mut steps = path.0.clone();
    steps.pop();
    ObjectPath(steps)
}

fn is_heuristic(signature: &str) -> bool {
    HEURISTIC_PREFIXES
        .iter()
        .any(|prefix| signature.starts_with(prefix))
}

#[must_use]
pub fn tabulate(samples: &[SampleCoverage]) -> CoverageTable {
    let mut table = CoverageTable::default();
    for sample in samples {
        table
            .kinds
            .entry(sample.kind.clone())
            .or_default()
            .count(sample);
        table.all.count(sample);
        if let Some(reason) = &sample.missing {
            let count = table.missing_reasons.entry(reason.clone()).or_default();
            *count = count.saturating_add(1);
        }
    }
    table
}

impl KindCoverage {
    fn count(&mut self, sample: &SampleCoverage) {
        let increment = |count: &mut usize, happened: bool| {
            if happened {
                *count = count.saturating_add(1);
            }
        };
        increment(&mut self.samples, true);
        increment(
            &mut self.detected_by_reference,
            sample.detected_by_reference(),
        );
        increment(
            &mut self.debar_reports_a_reference_name,
            sample.detected_by_reference() && sample.debar_reports_a_reference_name(),
        );
        increment(
            &mut self.debar_reports_every_reference_name,
            sample.debar_reports_every_reference_name(),
        );
        increment(&mut self.debar_only, !sample.debar_only.is_empty());
        increment(&mut self.debar_failed, sample.debar_failure.is_some());
    }
}

impl fmt::Display for CoverageTable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            formatter,
            "Overall, Debar reports a name the reference reports on {} of the {} samples the reference detects ({}), across {} samples.",
            self.all.debar_reports_a_reference_name,
            self.all.detected_by_reference,
            Share(
                self.all.debar_reports_a_reference_name,
                self.all.detected_by_reference
            ),
            self.all.samples
        )?;
        writeln!(formatter)?;
        writeln!(
            formatter,
            "| Kind (the reference's type) | Samples | Reference detects | Debar, a same name | Share | Debar, every name | Debar only | Debar failed |"
        )?;
        writeln!(
            formatter,
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
        )?;
        let mut kinds: Vec<(&String, &KindCoverage)> = self.kinds.iter().collect();
        kinds.sort_by_key(|(_, coverage)| std::cmp::Reverse(coverage.samples));
        for (kind, coverage) in kinds {
            write_row(formatter, kind, coverage)?;
        }
        write_row(formatter, "All", &self.all)?;
        writeln!(formatter)?;
        if self.missing_reasons.is_empty() {
            return Ok(());
        }
        writeln!(
            formatter,
            "Why Debar missed the samples the reference detects, by the first reference detection in each:"
        )?;
        writeln!(formatter)?;
        writeln!(formatter, "| Samples | Reason |")?;
        writeln!(formatter, "| ---: | --- |")?;
        let mut reasons: Vec<(&MissingReason, &usize)> = self.missing_reasons.iter().collect();
        reasons.sort_by_key(|(_, count)| std::cmp::Reverse(**count));
        for (reason, count) in reasons.into_iter().take(MISSING_REASONS_SHOWN) {
            writeln!(formatter, "| {count} | {reason} |")?;
        }
        Ok(())
    }
}

fn write_row(
    formatter: &mut fmt::Formatter<'_>,
    kind: &str,
    coverage: &KindCoverage,
) -> fmt::Result {
    writeln!(
        formatter,
        "| {kind} | {} | {} | {} | {} | {} | {} | {} |",
        coverage.samples,
        coverage.detected_by_reference,
        coverage.debar_reports_a_reference_name,
        Share(
            coverage.debar_reports_a_reference_name,
            coverage.detected_by_reference
        ),
        coverage.debar_reports_every_reference_name,
        coverage.debar_only,
        coverage.debar_failed
    )
}

struct Share(usize, usize);

const PER_MILLE: usize = 1000;
const TENTHS_PER_PERCENT: usize = 10;

impl fmt::Display for Share {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Share(part, whole) = *self;
        let per_mille = part
            .checked_mul(PER_MILLE)
            .and_then(|scaled| scaled.checked_div(whole));
        let percent_and_tenth = per_mille.and_then(|per_mille| {
            Some((
                per_mille.checked_div(TENTHS_PER_PERCENT)?,
                per_mille.checked_rem(TENTHS_PER_PERCENT)?,
            ))
        });
        match percent_and_tenth {
            Some((percent, tenth)) => write!(formatter, "{percent}.{tenth}%"),
            None => formatter.write_str("–"),
        }
    }
}

fn type_name(file_type: Option<&String>) -> &str {
    file_type.map_or(UNTYPED_KIND, String::as_str)
}

impl fmt::Display for MissingReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DebarFailed => formatter.write_str("Debar failed to scan the sample"),
            Self::NotReached { file_type, inside } => write!(
                formatter,
                "a {} inside a {} not reached",
                type_name(file_type.as_ref()),
                type_name(inside.as_ref())
            ),
            Self::TypedDifferently { reference, debar } => write!(
                formatter,
                "typed {} by the reference, {} by Debar",
                type_name(reference.as_ref()),
                type_name(debar.as_ref())
            ),
            Self::ExtractedDifferently { file_type } => write!(
                formatter,
                "a {} extracted with other content",
                type_name(file_type.as_ref())
            ),
            Self::ReferenceHeuristic { signature } => {
                write!(formatter, "the reference's heuristic {signature}")
            }
            Self::NotMatched { file_type } => write!(
                formatter,
                "signature not matched on a {} both reached",
                type_name(file_type.as_ref())
            ),
        }
    }
}

impl Serialize for MissingReason {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
