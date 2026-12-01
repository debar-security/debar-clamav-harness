use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use harness_report::{Limit, ObjectId, Report, Sha256};
use serde::Serialize;

use crate::comparison::{RunLimits, compare, every_detection};
use crate::difference::{Difference, DifferenceKind, ObjectPath};

const UNTYPED_KIND: &str = "untyped";
const REFERENCE_FAILED_KIND: &str = "not typed: the reference failed";
const HEURISTIC_PREFIXES: [&str; 2] = ["Heuristics.", "BC.Heuristics."];
const MISSING_REASONS_SHOWN: usize = 10;

pub enum DebarScan {
    Reported(Box<Report>),
    Failed(String),
}

#[derive(Debug, Serialize)]
pub struct SampleCoverage {
    pub name: String,
    pub input: Option<Sha256>,
    pub kind: String,
    pub reference_failed: bool,
    pub reference: BTreeSet<String>,
    pub debar: Option<BTreeSet<String>>,
    pub debar_failure: Option<String>,
    pub debar_limits: Option<BTreeSet<Limit>>,
    pub debar_only: Vec<String>,
    pub debar_where_reference_failed: Vec<String>,
    pub databases_differ: bool,
    pub missing: Option<MissingReason>,
    pub partly_missing: Option<MissingReason>,
}

pub struct ResultsFile {
    path: PathBuf,
    file: File,
}

#[derive(Debug)]
pub struct ResultsFileError {
    path: PathBuf,
    error: io::Error,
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
    pub reference_failed: usize,
    pub debar_detects_where_reference_failed: usize,
    pub other_databases: usize,
}

#[derive(Debug, Default)]
pub struct MissCounts {
    pub every_name_missed: usize,
    pub some_names_missed: usize,
}

#[derive(Debug, Default)]
pub struct CoverageTable {
    pub kinds: BTreeMap<String, KindCoverage>,
    pub all: KindCoverage,
    pub samples_by_limit: BTreeMap<Limit, usize>,
    pub samples_reaching_a_limit: usize,
    pub missing_reasons: BTreeMap<MissingReason, MissCounts>,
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

#[must_use]
pub fn measure_sample(name: &str, reference: Option<&Report>, debar: &DebarScan) -> SampleCoverage {
    match reference {
        None => reference_failed(name, debar),
        Some(reference) => measure_against(name, reference, debar),
    }
}

fn reference_failed(name: &str, debar: &DebarScan) -> SampleCoverage {
    let (input, debar_names, debar_failure) = match debar {
        DebarScan::Reported(report) => (
            Some(report.top_level().sha256),
            Some(every_detection(report)),
            None,
        ),
        DebarScan::Failed(failure) => (None, None, Some(failure.clone())),
    };
    let debar_limits = limits_debar_named(debar);
    SampleCoverage {
        name: name.to_owned(),
        input,
        kind: REFERENCE_FAILED_KIND.to_owned(),
        reference_failed: true,
        reference: BTreeSet::new(),
        debar_where_reference_failed: debar_names.iter().flatten().cloned().collect(),
        debar: debar_names,
        debar_failure,
        debar_limits,
        debar_only: Vec::new(),
        databases_differ: false,
        missing: None,
        partly_missing: None,
    }
}

fn measure_against(name: &str, reference: &Report, debar: &DebarScan) -> SampleCoverage {
    let reference_names = every_detection(reference);
    let kind = reference
        .top_level()
        .file_type
        .clone()
        .unwrap_or_else(|| UNTYPED_KIND.to_owned());
    let mut sample = SampleCoverage {
        name: name.to_owned(),
        input: Some(reference.top_level().sha256),
        kind,
        reference_failed: false,
        reference: reference_names,
        debar: None,
        debar_failure: None,
        debar_limits: limits_debar_named(debar),
        debar_only: Vec::new(),
        debar_where_reference_failed: Vec::new(),
        databases_differ: false,
        missing: None,
        partly_missing: None,
    };
    let differences = match debar {
        DebarScan::Failed(failure) => {
            sample.debar_failure = Some(failure.clone());
            Vec::new()
        }
        DebarScan::Reported(debar) => match compare(reference, debar, &RunLimits::default()) {
            Err(other_content) => {
                sample.debar_failure = Some(format!("Debar's report: {other_content}"));
                Vec::new()
            }
            Ok(differences) => {
                let debar_names = every_detection(debar);
                sample.debar_only = debar_names.difference(&sample.reference).cloned().collect();
                sample.debar = Some(debar_names);
                sample.databases_differ = differences.iter().any(|difference| {
                    matches!(difference.kind, DifferenceKind::DatabasesDiffer { .. })
                });
                differences
            }
        },
    };
    if sample.detected_by_reference() && !sample.debar_reports_every_reference_name() {
        let reason = match &sample.debar {
            Some(debar_names) => why_missed(reference, debar_names, &differences),
            None => MissingReason::DebarFailed,
        };
        if sample.debar_reports_a_reference_name() {
            sample.partly_missing = Some(reason);
        } else {
            sample.missing = Some(reason);
        }
    }
    sample
}

fn limits_debar_named(debar: &DebarScan) -> Option<BTreeSet<Limit>> {
    match debar {
        DebarScan::Reported(report) => report.limits_reached().cloned(),
        DebarScan::Failed(_) => None,
    }
}

fn why_missed(
    reference: &Report,
    debar_names: &BTreeSet<String>,
    differences: &[Difference],
) -> MissingReason {
    let paths = reference_paths(reference);
    let missed_name = |name: &String| !debar_names.contains(name);
    let Some((detected_on, path)) = reference
        .objects()
        .find(|object| object.detections.iter().any(missed_name))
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
    let outermost_difference = differences
        .iter()
        .filter_map(|difference| match &difference.kind {
            DifferenceKind::ObjectOnlyInReference {
                path: at,
                file_type,
                ..
            } => Some((
                at,
                MissingReason::NotReached {
                    file_type: file_type.clone(),
                    inside: type_at(&parent_path(at)),
                },
            )),
            DifferenceKind::TypeDiffers {
                path: at,
                reference,
                debar,
            } => Some((
                at,
                MissingReason::TypedDifferently {
                    reference: reference.clone(),
                    debar: debar.clone(),
                },
            )),
            DifferenceKind::SizeDiffers { path: at, .. }
            | DifferenceKind::HashDiffers { path: at, .. } => Some((
                at,
                MissingReason::ExtractedDifferently {
                    file_type: type_at(at),
                },
            )),
            _ => None,
        })
        .filter(|(at, _)| path.0.starts_with(&at.0))
        .min_by(|(left_at, left), (right_at, right)| {
            (left_at.0.len(), left).cmp(&(right_at.0.len(), right))
        })
        .map(|(_, reason)| reason);
    if let Some(reason) = outermost_difference {
        return reason;
    }
    match detected_on
        .detections
        .iter()
        .find(|name| missed_name(name) && is_heuristic(name.as_str()))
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
        let limits = sample.debar_limits.iter().flatten();
        if limits.clone().next().is_some() {
            table.samples_reaching_a_limit = table.samples_reaching_a_limit.saturating_add(1);
        }
        for limit in limits {
            let samples = table.samples_by_limit.entry(*limit).or_default();
            *samples = samples.saturating_add(1);
        }
        if let Some(reason) = &sample.missing {
            let counts = table.missing_reasons.entry(reason.clone()).or_default();
            counts.every_name_missed = counts.every_name_missed.saturating_add(1);
        }
        if let Some(reason) = &sample.partly_missing {
            let counts = table.missing_reasons.entry(reason.clone()).or_default();
            counts.some_names_missed = counts.some_names_missed.saturating_add(1);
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
        increment(&mut self.reference_failed, sample.reference_failed);
        increment(
            &mut self.debar_detects_where_reference_failed,
            !sample.debar_where_reference_failed.is_empty(),
        );
        increment(&mut self.other_databases, sample.databases_differ);
    }
}

impl CoverageTable {
    #[must_use]
    pub fn samples_with_other_databases(&self) -> usize {
        self.all.other_databases
    }
}

impl ResultsFile {
    pub fn create(path: &Path) -> Result<Self, ResultsFileError> {
        let file = File::create(path).map_err(|error| ResultsFileError {
            path: path.to_owned(),
            error,
        })?;
        Ok(Self {
            path: path.to_owned(),
            file,
        })
    }

    pub fn record(&mut self, sample: &SampleCoverage) -> Result<(), ResultsFileError> {
        let mut line = serde_json::to_vec(sample).map_err(|error| ResultsFileError {
            path: self.path.clone(),
            error: error.into(),
        })?;
        line.push(b'\n');
        self.file
            .write_all(&line)
            .and_then(|()| self.file.sync_data())
            .map_err(|error| ResultsFileError {
                path: self.path.clone(),
                error,
            })
    }
}

impl fmt::Display for ResultsFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "cannot write {}: {}",
            self.path.display(),
            self.error
        )
    }
}

impl std::error::Error for ResultsFileError {}

impl fmt::Display for CoverageTable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            formatter,
            "Overall, Debar reports a name the reference reports on {} of the {} samples the reference detects ({}), across {} samples, {} of which the reference failed to scan.",
            self.all.debar_reports_a_reference_name,
            self.all.detected_by_reference,
            Share(
                self.all.debar_reports_a_reference_name,
                self.all.detected_by_reference
            ),
            self.all.samples,
            self.all.reference_failed
        )?;
        if self.all.other_databases > 0 {
            writeln!(formatter)?;
            writeln!(
                formatter,
                "**Not comparable:** Debar loaded other databases than the reference on {} sample{}, so this measurement does not compare like with like.",
                self.all.other_databases,
                if self.all.other_databases == 1 {
                    ""
                } else {
                    "s"
                }
            )?;
        }
        writeln!(formatter)?;
        writeln!(
            formatter,
            "| Kind (the reference's type) | Samples | Reference detects | Debar, a same name | Share | Debar, every name | Debar only | Debar failed | Reference failed | Debar detects, reference failed |"
        )?;
        writeln!(
            formatter,
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
        )?;
        let mut kinds: Vec<(&String, &KindCoverage)> = self.kinds.iter().collect();
        kinds.sort_by_key(|(_, coverage)| std::cmp::Reverse(coverage.samples));
        for (kind, coverage) in kinds {
            write_row(formatter, kind, coverage)?;
        }
        write_row(formatter, "All", &self.all)?;
        writeln!(formatter)?;
        if !self.samples_by_limit.is_empty() {
            let counts: Vec<String> = self
                .samples_by_limit
                .iter()
                .map(|(limit, samples)| format!("{limit} on {samples}"))
                .collect();
            writeln!(
                formatter,
                "Debar reached a limit on {} sample{}: {}. Coverage counts detections and does not judge limits.",
                self.samples_reaching_a_limit,
                if self.samples_reaching_a_limit == 1 {
                    ""
                } else {
                    "s"
                },
                counts.join(", ")
            )?;
            writeln!(formatter)?;
        }
        if self.missing_reasons.is_empty() {
            return Ok(());
        }
        writeln!(
            formatter,
            "Why Debar missed reference names, by the first object holding a name Debar does not report, at the outermost difference on the way to it:"
        )?;
        writeln!(formatter)?;
        writeln!(
            formatter,
            "| Samples, every name missed | Samples, some names missed | Reason |"
        )?;
        writeln!(formatter, "| ---: | ---: | --- |")?;
        let mut reasons: Vec<(&MissingReason, &MissCounts)> = self.missing_reasons.iter().collect();
        reasons.sort_by_key(|(_, counts)| {
            std::cmp::Reverse(
                counts
                    .every_name_missed
                    .saturating_add(counts.some_names_missed),
            )
        });
        for (reason, counts) in reasons.into_iter().take(MISSING_REASONS_SHOWN) {
            writeln!(
                formatter,
                "| {} | {} | {reason} |",
                counts.every_name_missed, counts.some_names_missed
            )?;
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
        "| {kind} | {} | {} | {} | {} of {} | {} | {} | {} | {} | {} |",
        coverage.samples,
        coverage.detected_by_reference,
        coverage.debar_reports_a_reference_name,
        Share(
            coverage.debar_reports_a_reference_name,
            coverage.detected_by_reference
        ),
        coverage.detected_by_reference,
        coverage.debar_reports_every_reference_name,
        coverage.debar_only,
        coverage.debar_failed,
        coverage.reference_failed,
        coverage.debar_detects_where_reference_failed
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
            .and_then(|scaled| scaled.checked_add(whole.checked_div(2)?))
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
