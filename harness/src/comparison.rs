use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use harness_report::{Object, ObjectId, Report, Sha256};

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

#[derive(Debug)]
pub struct ComparedReports {
    pub differences: Vec<Difference>,
    pub debar_content: BTreeMap<ObjectPath, Sha256>,
}

pub fn compare(reference: &Report, debar: &Report) -> Result<Vec<Difference>, DifferentInputs> {
    compare_in_full(reference, None, debar).map(|compared| compared.differences)
}

pub fn compare_first_match(
    reference: &Report,
    reference_every_match: &Report,
    debar: &Report,
) -> Result<Vec<Difference>, DifferentInputs> {
    compare_in_full(reference, Some(reference_every_match), debar)
        .map(|compared| compared.differences)
}

pub fn compare_in_full(
    reference: &Report,
    reference_every_match: Option<&Report>,
    debar: &Report,
) -> Result<ComparedReports, DifferentInputs> {
    let Some(reference_every_match) = reference_every_match else {
        return compare_with(reference, debar, Detections::PerObjectSets);
    };
    same_input(reference, reference_every_match)?;
    let allowed = every_detection(reference_every_match);
    if allowed.is_empty() && every_detection(reference).is_empty() {
        return compare_with(reference, debar, Detections::PerObjectSets);
    }
    let mut compared = compare_with(reference, debar, Detections::FirstMatchName)?;
    let input = reference.top_level().sha256;
    let reference_classes: BTreeSet<DetectionClass> = every_detection(reference)
        .iter()
        .map(|signature| DetectionClass::of(signature))
        .collect();
    for signature in every_detection(debar) {
        let kind = if !allowed.contains(&signature) {
            DifferenceKind::DetectionNotReportedByReference { signature }
        } else if !reference_classes.contains(&DetectionClass::of(&signature)) {
            DifferenceKind::DetectionOfAnotherClass { signature }
        } else {
            continue;
        };
        compared.differences.push(Difference { input, kind });
    }
    Ok(compared)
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
) -> Result<ComparedReports, DifferentInputs> {
    same_input(reference, debar)?;
    let input = reference.top_level().sha256;
    let mut comparison = Comparison {
        reference: children_by_parent(reference),
        debar: children_by_parent(debar),
        detections,
        kinds: Vec::new(),
        debar_content: BTreeMap::new(),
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
    comparison.compare_paired(
        &ObjectPath(Vec::new()),
        reference.top_level(),
        debar.top_level(),
    );
    Ok(ComparedReports {
        differences: comparison
            .kinds
            .into_iter()
            .map(|kind| Difference { input, kind })
            .collect(),
        debar_content: comparison.debar_content,
    })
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
    detections: Detections,
    kinds: Vec<DifferenceKind>,
    debar_content: BTreeMap<ObjectPath, Sha256>,
}

enum Side {
    Reference,
    Debar,
}

impl Comparison<'_> {
    fn compare_paired(&mut self, path: &ObjectPath, reference: &Object, debar: &Object) {
        self.debar_content.insert(path.clone(), debar.sha256);
        self.compare_facts(path, reference, debar);
        match self.detections {
            Detections::PerObjectSets => {
                self.compare_detections(path, &reference.detections, &debar.detections);
            }
            Detections::FirstMatchName => {}
        }
        self.compare_children(path, reference.id, debar.id);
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

    fn compare_detections(&mut self, path: &ObjectPath, reference: &[String], debar: &[String]) {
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
                signature: (*signature).clone(),
            });
        }
    }

    fn compare_children(&mut self, path: &ObjectPath, reference: ObjectId, debar: ObjectId) {
        let reference_children = self.reference.get(&reference).cloned().unwrap_or_default();
        let debar_children = self.debar.get(&debar).cloned().unwrap_or_default();
        let pairing = pair_children(&reference_children, &debar_children);
        for (child, counterpart) in reference_children.iter().zip(&pairing.counterparts) {
            match counterpart.and_then(|index| debar_children.get(index)) {
                Some(debar_child) => {
                    self.compare_paired(&path.child(child.sha256), child, debar_child);
                }
                None => self.report_unmatched(path, child, &Side::Reference),
            }
        }
        for debar_child in pairing
            .unpaired_in_debar
            .iter()
            .filter_map(|index| debar_children.get(*index))
        {
            self.report_unmatched(path, debar_child, &Side::Debar);
        }
    }

    fn report_unmatched(&mut self, parent_path: &ObjectPath, object: &Object, side: &Side) {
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
                    file_type,
                    detections,
                },
                self.debar.get(&object.id).cloned().unwrap_or_default(),
            ),
        };
        self.kinds.push(kind);
        if let Side::Debar = side {
            self.debar_content.insert(path.clone(), object.sha256);
        }
        if let (Side::Debar, Detections::PerObjectSets) = (side, self.detections) {
            self.compare_detections(&path, &[], &object.detections);
        }
        for child in children {
            self.report_unmatched(&path, child, side);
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
