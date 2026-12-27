use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use harness_report::{Limit, Object, ObjectId, Report, Sha256};

use crate::difference::{DetectionClass, Difference, DifferenceKind, ObjectPath};

#[derive(Debug, PartialEq, Eq)]
pub struct DifferentInputs {
    pub reference: Sha256,
    pub debar: Sha256,
}

impl fmt::Display for DifferentInputs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the reports describe different inputs: reference {}, Debar {}",
            self.reference, self.debar
        )
    }
}

impl std::error::Error for DifferentInputs {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunLimits {
    pub set_by_the_run: BTreeSet<Limit>,
    pub alerts_on_limits: bool,
}

pub fn compare(
    reference: &Report,
    debar: &Report,
    run_limits: &RunLimits,
) -> Result<Vec<Difference>, DifferentInputs> {
    compare_in_full(reference, None, debar, run_limits)
}

pub fn compare_first_match(
    reference: &Report,
    reference_every_match: &Report,
    debar: &Report,
    run_limits: &RunLimits,
) -> Result<Vec<Difference>, DifferentInputs> {
    compare_in_full(reference, Some(reference_every_match), debar, run_limits)
}

pub fn compare_in_full(
    reference: &Report,
    reference_every_match: Option<&Report>,
    debar: &Report,
    run_limits: &RunLimits,
) -> Result<Vec<Difference>, DifferentInputs> {
    let limits_only_in_debar =
        sort_debar_limits(reference, reference_every_match, debar, run_limits).only_in_debar;
    let Some(reference_every_match) = reference_every_match else {
        return compare_with(
            reference,
            debar,
            Detections::PerObjectSets,
            &limits_only_in_debar,
        );
    };
    same_input(reference, reference_every_match)?;
    let allowed = every_detection(reference_every_match);
    if allowed.is_empty() && every_detection(reference).is_empty() {
        return compare_with(
            reference,
            debar,
            Detections::PerObjectSets,
            &limits_only_in_debar,
        );
    }
    let mut differences = compare_with(
        reference,
        debar,
        Detections::FirstMatchName,
        &limits_only_in_debar,
    )?;
    let input = reference.top_level().sha256;
    let reference_classes: BTreeSet<DetectionClass> = every_detection(reference)
        .iter()
        .map(|signature| DetectionClass::of(signature))
        .collect();
    let debar_paths = debar_paths(debar);
    for object in debar.objects() {
        let signatures: BTreeSet<&String> = object.detections.iter().collect();
        for signature in signatures {
            let debar_path = debar_paths.get(&object.id).cloned().unwrap_or_default();
            let signature = signature.clone();
            let kind = if !allowed.contains(&signature) {
                DifferenceKind::DetectionNotReportedByReference {
                    debar_path,
                    signature,
                }
            } else if !reference_classes.contains(&DetectionClass::of(&signature)) {
                DifferenceKind::DetectionOfAnotherClass {
                    debar_path,
                    signature,
                }
            } else {
                continue;
            };
            differences.push(Difference { input, kind });
        }
    }
    Ok(differences)
}

fn debar_paths(debar: &Report) -> BTreeMap<ObjectId, ObjectPath> {
    let mut paths = BTreeMap::from([(debar.top_level().id, ObjectPath::default())]);
    for object in debar.objects().skip(1) {
        let parent_path = object
            .parent
            .and_then(|parent| paths.get(&parent))
            .cloned()
            .unwrap_or_default();
        paths.insert(object.id, parent_path.child(object.sha256));
    }
    paths
}

#[derive(Clone, Copy)]
enum Detections {
    PerObjectSets,
    FirstMatchName,
}

#[must_use]
pub fn every_detection(report: &Report) -> BTreeSet<String> {
    report
        .objects()
        .flat_map(|object| object.detections.iter().cloned())
        .collect()
}

fn same_input(reference: &Report, other: &Report) -> Result<(), DifferentInputs> {
    let input = reference.top_level().sha256;
    if other.top_level().sha256 == input {
        Ok(())
    } else {
        Err(DifferentInputs {
            reference: input,
            debar: other.top_level().sha256,
        })
    }
}

fn compare_with(
    reference: &Report,
    debar: &Report,
    detections: Detections,
    limits_only_in_debar: &BTreeSet<Limit>,
) -> Result<Vec<Difference>, DifferentInputs> {
    same_input(reference, debar)?;
    let input = reference.top_level().sha256;
    let mut comparison = Comparison {
        reference: children_by_parent(reference),
        debar: children_by_parent(debar),
        debar_paths: debar_paths(debar),
        detections,
        kinds: Vec::new(),
    };
    if reference.scanner().databases != debar.scanner().databases {
        comparison.kinds.push(DifferenceKind::DatabasesDiffer {
            reference: reference.scanner().databases.clone(),
            debar: debar.scanner().databases.clone(),
        });
    }
    if reference.verdict() != debar.verdict() {
        comparison.kinds.push(DifferenceKind::VerdictDiffers {
            reference: reference.verdict(),
            debar: debar.verdict(),
        });
    }
    if let Some(class) = DetectionClass::reported_by(debar.verdict())
        && !every_detection(debar)
            .iter()
            .any(|signature| DetectionClass::of(signature) == class)
    {
        comparison
            .kinds
            .push(DifferenceKind::VerdictWithoutItsDetection {
                debar: debar.verdict(),
            });
    }
    comparison.kinds.extend(
        limits_only_in_debar
            .iter()
            .map(|limit| DifferenceKind::LimitOnlyInDebar { limit: *limit }),
    );
    comparison.compare_paired(
        &ObjectPath(Vec::new()),
        reference.top_level(),
        debar.top_level(),
    );
    Ok(comparison
        .kinds
        .into_iter()
        .map(|kind| Difference { input, kind })
        .collect())
}

#[must_use]
pub fn limits_left_to_the_run(
    reference: &Report,
    reference_every_match: Option<&Report>,
    debar: &Report,
    run_limits: &RunLimits,
) -> BTreeSet<Limit> {
    sort_debar_limits(reference, reference_every_match, debar, run_limits).left_to_the_run
}

#[derive(Default)]
struct SortedLimits {
    only_in_debar: BTreeSet<Limit>,
    left_to_the_run: BTreeSet<Limit>,
}

enum Bound {
    DebarOnly,
    SharedWithTheReference,
    DamageInTheInput,
}

impl Bound {
    const fn of(limit: Limit) -> Self {
        match limit {
            Limit::HeldBytes
            | Limit::DecodedScriptSize
            | Limit::UndecodedCompression
            | Limit::NotBuilt
            | Limit::Encrypted
            | Limit::Decoder
            | Limit::DecodedFolderSize
            | Limit::SectionHashBytesPerObjectByte
            | Limit::LargestHashedSection
            | Limit::ExecutableImports
            | Limit::RtfObjectDataDepth
            | Limit::RegularExpressionObjectSize
            | Limit::RegularExpressionSteps
            | Limit::RegularExpressionChoices
            | Limit::RegularExpressionStack
            | Limit::RegularExpressionInstructionsPerStep
            | Limit::WaitingCandidates
            | Limit::SignatureTrustMemory
            | Limit::SpillSpace
            | Limit::ProgramWork
            | Limit::ProgramTime
            | Limit::ProgramState
            | Limit::ProgramBuffers
            | Limit::HeldTypeFinds
            | Limit::TypeFindsLeftOut
            | Limit::Results
            | Limit::RegeneratedReadingMemory
            | Limit::SolidBlocksKept
            | Limit::Picture
            | Limit::Script
            | Limit::MissingVolume
            | Limit::AlternateDataStream
            | Limit::ServiceData
            | Limit::ExtraSize
            | Limit::ExtraFiles
            | Limit::AddedScanTime
            | Limit::ExtraContentFailed
            | Limit::ExtraDepth => Self::DebarOnly,
            Limit::DamagedStructure => Self::DamageInTheInput,
            Limit::ScanTime
            | Limit::FileSize
            | Limit::ScanSize
            | Limit::Files
            | Limit::Recursion
            | Limit::VbaModuleSize
            | Limit::IconGroupEntries
            | Limit::EmbeddedExecutableSize
            | Limit::NormalisedPageSize
            | Limit::PageWithoutTagsSize
            | Limit::NormalisedTextSize
            | Limit::EmailLineFolds
            | Limit::EmailHeaderBytes
            | Limit::EmailHeaders
            | Limit::EmailMimeArguments
            | Limit::EmailMimeParts => Self::SharedWithTheReference,
        }
    }
}

fn sort_debar_limits(
    reference: &Report,
    reference_every_match: Option<&Report>,
    debar: &Report,
    run_limits: &RunLimits,
) -> SortedLimits {
    let named_by_reference = limits_named_by(reference, reference_every_match);
    let one_shared_alert_spent = alerted_on(reference, reference_every_match, &SHARED_LIMIT_ALERTS)
        .next()
        .is_some();
    let mut sorted = SortedLimits::default();
    for limit in debar.limits_reached().into_iter().flatten().copied() {
        if named_by_reference.contains(&limit) {
            continue;
        }
        let unconfirmable = match Bound::of(limit) {
            Bound::DebarOnly => false,
            Bound::DamageInTheInput => true,
            Bound::SharedWithTheReference => {
                !run_limits.alerts_on_limits
                    || run_limits.set_by_the_run.contains(&limit)
                    || one_shared_alert_spent
            }
        };
        if unconfirmable {
            sorted.left_to_the_run.insert(limit);
        } else {
            sorted.only_in_debar.insert(limit);
        }
    }
    sorted
}

const SHARED_LIMIT_ALERTS: [(&str, Limit); 5] = [
    ("Heuristics.Limits.Exceeded.MaxScanTime", Limit::ScanTime),
    ("Heuristics.Limits.Exceeded.MaxScanSize", Limit::ScanSize),
    ("Heuristics.Limits.Exceeded.MaxFileSize", Limit::FileSize),
    ("Heuristics.Limits.Exceeded.MaxFiles", Limit::Files),
    ("Heuristics.Limits.Exceeded.MaxRecursion", Limit::Recursion),
];

const MAIL_LIMIT_ALERTS: [(&str, Limit); 5] = [
    (
        "Heuristics.Limits.Exceeded.EmailLineFoldCnt",
        Limit::EmailLineFolds,
    ),
    (
        "Heuristics.Limits.Exceeded.EmailHeaderBytes",
        Limit::EmailHeaderBytes,
    ),
    (
        "Heuristics.Limits.Exceeded.EmailHeaders",
        Limit::EmailHeaders,
    ),
    (
        "Heuristics.Limits.Exceeded.EmailMIMEArguments",
        Limit::EmailMimeArguments,
    ),
    (
        "Heuristics.Limits.Exceeded.EmailMIMEPartsPerMessage",
        Limit::EmailMimeParts,
    ),
];

fn alerted_on<'alerts>(
    reference: &Report,
    reference_every_match: Option<&Report>,
    alerts: &'alerts [(&str, Limit)],
) -> impl Iterator<Item = Limit> + 'alerts {
    let detections: BTreeSet<String> = std::iter::once(reference)
        .chain(reference_every_match)
        .flat_map(every_detection)
        .collect();
    alerts
        .iter()
        .filter(move |(alert, _)| detections.contains(*alert))
        .map(|(_, limit)| *limit)
}

fn limits_named_by(reference: &Report, reference_every_match: Option<&Report>) -> BTreeSet<Limit> {
    let mut named: BTreeSet<Limit> = std::iter::once(reference)
        .chain(reference_every_match)
        .flat_map(|report| report.limits_reached().into_iter().flatten().copied())
        .collect();
    named.extend(alerted_on(
        reference,
        reference_every_match,
        &SHARED_LIMIT_ALERTS,
    ));
    named.extend(alerted_on(
        reference,
        reference_every_match,
        &MAIL_LIMIT_ALERTS,
    ));
    named
}

type ChildrenByParent<'report> = BTreeMap<ObjectId, Vec<&'report Object>>;

fn children_by_parent(report: &Report) -> ChildrenByParent<'_> {
    let mut children: ChildrenByParent<'_> = BTreeMap::new();
    for object in report.objects() {
        if let Some(parent) = object.parent {
            children.entry(parent).or_default().push(object);
        }
    }
    children
}

struct Comparison<'report> {
    reference: ChildrenByParent<'report>,
    debar: ChildrenByParent<'report>,
    debar_paths: BTreeMap<ObjectId, ObjectPath>,
    detections: Detections,
    kinds: Vec<DifferenceKind>,
}

enum Side {
    Reference,
    Debar,
}

impl Comparison<'_> {
    fn debar_path(&self, debar: &Object) -> ObjectPath {
        self.debar_paths.get(&debar.id).cloned().unwrap_or_default()
    }

    fn compare_paired(&mut self, path: &ObjectPath, reference: &Object, debar: &Object) {
        self.compare_facts(path, reference, debar);
        match self.detections {
            Detections::PerObjectSets => {
                let debar_path = self.debar_path(debar);
                self.compare_detections(
                    path,
                    &debar_path,
                    &reference.detections,
                    &debar.detections,
                );
            }
            Detections::FirstMatchName => {}
        }
        self.compare_children(path, reference.id, debar);
    }

    fn compare_facts(&mut self, path: &ObjectPath, reference: &Object, debar: &Object) {
        if reference.file_type != debar.file_type {
            self.kinds.push(DifferenceKind::TypeDiffers {
                path: path.clone(),
                reference: reference.file_type.clone(),
                debar: debar.file_type.clone(),
            });
        }
        if reference.depth != debar.depth {
            self.kinds.push(DifferenceKind::DepthDiffers {
                path: path.clone(),
                reference: reference.depth,
                debar: debar.depth,
            });
        }
        if reference.size != debar.size {
            self.kinds.push(DifferenceKind::SizeDiffers {
                path: path.clone(),
                reference: reference.size,
                debar: debar.size,
            });
        } else if reference.sha256 != debar.sha256 {
            self.kinds.push(DifferenceKind::HashDiffers {
                path: path.clone(),
                reference: reference.sha256,
                debar: debar.sha256,
            });
        }
    }

    fn compare_detections(
        &mut self,
        path: &ObjectPath,
        debar_path: &ObjectPath,
        reference: &[String],
        debar: &[String],
    ) {
        let reference: BTreeSet<&String> = reference.iter().collect();
        let debar: BTreeSet<&String> = debar.iter().collect();
        for signature in reference.difference(&debar) {
            self.kinds.push(DifferenceKind::DetectionOnlyInReference {
                path: path.clone(),
                signature: (*signature).clone(),
            });
        }
        for signature in debar.difference(&reference) {
            self.kinds.push(DifferenceKind::DetectionOnlyInDebar {
                path: path.clone(),
                debar_path: debar_path.clone(),
                signature: (*signature).clone(),
            });
        }
    }

    fn compare_children(&mut self, path: &ObjectPath, reference: ObjectId, debar: &Object) {
        let reference_children = self.reference.get(&reference).cloned().unwrap_or_default();
        let debar_children = self.debar.get(&debar.id).cloned().unwrap_or_default();
        let pairing = pair_children(&reference_children, &debar_children);
        for (child, counterpart) in reference_children.iter().zip(&pairing.counterparts) {
            match counterpart.and_then(|index| debar_children.get(index)) {
                Some(debar_child) => {
                    self.compare_paired(&path.child(child.sha256), child, debar_child);
                }
                None => self.report_unmatched(path, child, &Side::Reference, None),
            }
        }
        for debar_child in pairing
            .unpaired_in_debar
            .iter()
            .filter_map(|index| debar_children.get(*index))
        {
            self.report_unmatched(path, debar_child, &Side::Debar, debar.file_type.as_deref());
        }
    }

    fn report_unmatched(
        &mut self,
        parent_path: &ObjectPath,
        object: &Object,
        side: &Side,
        container_type: Option<&str>,
    ) {
        let path = parent_path.child(object.sha256);
        let file_type = object.file_type.clone();
        let detections = object.detections.clone();
        let (kind, children) = match side {
            Side::Reference => (
                DifferenceKind::ObjectOnlyInReference {
                    path: path.clone(),
                    file_type,
                    detections,
                },
                self.reference.get(&object.id).cloned().unwrap_or_default(),
            ),
            Side::Debar => (
                DifferenceKind::ObjectOnlyInDebar {
                    path: path.clone(),
                    debar_path: self.debar_path(object),
                    file_type,
                    container_type: container_type.map(str::to_owned),
                    detections,
                },
                self.debar.get(&object.id).cloned().unwrap_or_default(),
            ),
        };
        self.kinds.push(kind);
        if let (Side::Debar, Detections::PerObjectSets) = (side, self.detections) {
            let debar_path = self.debar_path(object);
            self.compare_detections(&path, &debar_path, &[], &object.detections);
        }
        for child in children {
            self.report_unmatched(&path, child, side, object.file_type.as_deref());
        }
    }
}

struct Pairing {
    counterparts: Vec<Option<usize>>,
    unpaired_in_debar: Vec<usize>,
}

fn same_content(reference: &Object, debar: &Object) -> bool {
    reference.sha256 == debar.sha256
}

fn same_type(reference: &Object, debar: &Object) -> bool {
    reference.file_type == debar.file_type
}

fn pair_children(reference: &[&Object], debar: &[&Object]) -> Pairing {
    let mut counterparts: Vec<Option<usize>> = vec![None; reference.len()];
    let mut taken = vec![false; debar.len()];
    for belong_together in [same_content, same_type] {
        for (counterpart, reference_child) in counterparts.iter_mut().zip(reference) {
            if counterpart.is_some() {
                continue;
            }
            let candidate = debar.iter().zip(taken.iter_mut()).enumerate().find(
                |(_, (debar_child, already_taken))| {
                    !**already_taken && belong_together(reference_child, debar_child)
                },
            );
            if let Some((index, (_, already_taken))) = candidate {
                *already_taken = true;
                *counterpart = Some(index);
            }
        }
    }
    let unpaired_in_debar = taken
        .iter()
        .enumerate()
        .filter(|(_, already_taken)| !**already_taken)
        .map(|(index, _)| index)
        .collect();
    Pairing {
        counterparts,
        unpaired_in_debar,
    }
}
