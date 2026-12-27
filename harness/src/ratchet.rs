use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::BufRead;

use harness_report::{Sha256, Verdict};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::difference::{DetectionClass, Difference, DifferenceKind, ObjectPath};
use crate::proof::{
    AddedDetection, Confirmation, ExtractedLink, Extractor, FoundObject, Proof, Proofs, Unconfirmed,
};

const INPUT_FIELD: &str = "input";
const KIND_FIELD: &str = "kind";
const VERDICT_DIFFERS_KIND: &str = "verdict_differs";
const REFERENCE_VERDICT_FIELD: &str = "reference";
const DEBAR_VERDICT_FIELD: &str = "debar";
const GAP_FIELD: &str = "gap";
const CAUSE_FIELD: &str = "cause";
const DECISION_FIELD: &str = "decision";
const EVIDENCE_FIELD: &str = "evidence";
const EXTRACTOR_FIELD: &str = "extractor";
const VERIFIED_CAUSE_FIELD: &str = "verified_cause";
const CONTAINER_TYPE_FIELD: &str = "container_type";
const PATH_FIELD: &str = "path";
const OBJECT_ONLY_IN_DEBAR: &str = "object_only_in_debar";
const DETECTION_ONLY_IN_DEBAR: &str = "detection_only_in_debar";
const DETECTIONS_ONLY_IN_DEBAR: [&str; 3] = [
    DETECTION_ONLY_IN_DEBAR,
    "detection_not_reported_by_reference",
    "detection_of_another_class",
];

#[derive(Debug, Default)]
pub struct KnownDifferences(PinnedDifferences<Option<String>>);

#[derive(Debug, Default)]
pub struct Additions {
    admitted_kinds: AdmittedKinds,
    decided_detections: PinnedDifferences<Decision>,
    causes_of_a_miss: BTreeMap<CauseOfAMiss, Rule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    pub cause: String,
    pub verified_cause: AdmittedCause,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmittedCause {
    Zip64Entry,
    PdfAttachment,
    UpxLzmaImage,
    RarExtraContent,
    RarEndingAnUnsearchedObject,
    MailPart,
    Ole2Part,
    HelpFilePart,
    SzddContent,
    OneNoteContent,
    DiskImageFile,
    ZipContentBeforeDamage,
    ArjPart,
    LhaPart,
    XmlOrXarPart,
    ObjectBehindAnEnd,
    TnefContent,
    ZipMemberListedBehindBytes,
    ZipDataAProgramExtracts,
    EggPart,
    AlzPart,
    CompressedStreams,
    BinHexContent,
    SymbianContent,
    ActiveMimeContent,
    FlashContent,
    PdfStream,
    InstallShieldContent,
    NsisFile,
    NsisUninstaller,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CauseOfAMiss {
    ForgottenFirstPart,
    ProgramsTurnedOff,
    TypeNeverScanned,
}

struct VerifiedLink {
    debar_path: ObjectPath,
    verified_causes: Vec<AdmittedCause>,
}

struct AdmittedObject {
    input: Sha256,
    debar_path: ObjectPath,
    admission: Admission,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub decision: String,
    pub evidence: String,
}

#[derive(Debug)]
struct PinnedDifferences<Explanation>(Vec<Listed<Explanation>>);

#[derive(Debug, Default)]
struct AdmittedKinds {
    pinned: PinnedDifferences<Admission>,
    rules: Vec<(Rule, Admission)>,
}

#[derive(Debug)]
struct Listed<Explanation> {
    difference: Difference,
    explanation: Explanation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    fields: Map<String, Value>,
}

#[derive(Debug, Default)]
pub struct Judgement {
    pub new: Vec<Difference>,
    pub known: Vec<Difference>,
    pub no_longer_occurring: Vec<Difference>,
    pub additions: AdditionsJudgement,
}

#[derive(Debug, Default)]
pub struct AdditionsJudgement {
    pub failing: Vec<FailingAddition>,
    pub passing: Vec<PassingAddition>,
    pub no_longer_occurring: Vec<Difference>,
    pub rules_not_used: Vec<Rule>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FailingAddition {
    pub difference: Difference,
    pub failure: AdditionFailure,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdditionFailure {
    NotConfirmed(Unconfirmed),
    NotUnderAnAdmittedKind,
    NotListed,
    NoPassingDetectionOfItsClass,
    ForgottenFirstPartNotAdmitted(Confirmation),
    TypeNeverScannedNotAdmitted(Confirmation),
    ProgramsTurnedOffNotAdmitted(Confirmation),
    AdmittedCauseNotVerified {
        debar_path: ObjectPath,
        extractors: BTreeSet<Extractor>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct PassingAddition {
    pub difference: Difference,
    pub ground: PassingGround,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PassingGround {
    ConfirmedByReference(Confirmation),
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
    let mut detections = Vec::new();
    let mut verdicts = Vec::new();
    for difference in added {
        match (&difference.kind, AddedDetection::of(&difference)) {
            (DifferenceKind::ObjectOnlyInDebar { .. }, _) => objects.push(difference),
            (_, Some(detection)) => detections.push((difference, detection)),
            _ => verdicts.push(difference),
        }
    }
    let objects = additions
        .admitted_kinds
        .sort(inputs_compared, objects, proofs);
    let admitted = admitted_with_what_their_parts_hold(
        &additions.admitted_kinds,
        proofs,
        &objects.covered,
        &objects.uncovered,
    );
    for difference in objects.uncovered {
        match admitted.iter().find(|object| object.is(&difference)) {
            Some(object) => judgement.passing.push(PassingAddition {
                difference,
                ground: PassingGround::Cause(object.admission.cause.clone()),
            }),
            None => judgement.failing.push(FailingAddition {
                difference,
                failure: AdditionFailure::NotListed,
            }),
        }
    }
    judgement
        .passing
        .extend(
            objects
                .covered
                .into_iter()
                .map(|(difference, admission)| PassingAddition {
                    difference,
                    ground: PassingGround::Cause(admission.cause),
                }),
        );
    let decided = judge_detections(
        additions,
        proofs,
        inputs_compared,
        detections,
        &admitted,
        &mut judgement,
    );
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
    judgement.no_longer_occurring.extend(decided);
    judgement.rules_not_used = additions
        .admitted_kinds
        .rules
        .iter()
        .filter(|(rule, admission)| {
            !judgement.passing.iter().any(|passing| {
                rule.covers(&passing.difference) && admission.admits(&passing.difference, proofs)
            })
        })
        .map(|(rule, _)| rule)
        .chain(
            additions
                .causes_of_a_miss
                .iter()
                .filter(|(cause, _)| {
                    !judgement
                        .passing
                        .iter()
                        .any(|passing| passing.is_a_miss_by(**cause))
                })
                .map(|(_, rule)| rule),
        )
        .cloned()
        .collect();
    judgement
}

impl PassingAddition {
    fn is_a_miss_by(&self, cause: CauseOfAMiss) -> bool {
        match &self.ground {
            PassingGround::ConfirmedByReference(confirmation) => {
                CauseOfAMiss::shown_by(confirmation) == Some(cause)
            }
            PassingGround::Decided(_)
            | PassingGround::Cause(_)
            | PassingGround::FollowsFrom { .. } => false,
        }
    }
}

impl CauseOfAMiss {
    const ALL: [Self; 3] = [
        Self::ForgottenFirstPart,
        Self::ProgramsTurnedOff,
        Self::TypeNeverScanned,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::ForgottenFirstPart => "forgotten-first-part",
            Self::ProgramsTurnedOff => "programs-turned-off",
            Self::TypeNeverScanned => "type-never-scanned",
        }
    }

    fn shown_by(confirmation: &Confirmation) -> Option<Self> {
        match confirmation {
            Confirmation::InEveryCopyWithSevenLaterFirstPartsLeft { .. } => {
                Some(Self::ForgottenFirstPart)
            }
            Confirmation::ScannedAsData { .. } => Some(Self::TypeNeverScanned),
            Confirmation::InWholeInputWithoutStartUpPrograms { .. } => {
                Some(Self::ProgramsTurnedOff)
            }
            Confirmation::InWholeInput { .. } | Confirmation::ExtractedAndScanned { .. } => None,
        }
    }

    fn not_admitted(self, confirmation: Confirmation) -> AdditionFailure {
        match self {
            Self::ForgottenFirstPart => {
                AdditionFailure::ForgottenFirstPartNotAdmitted(confirmation)
            }
            Self::ProgramsTurnedOff => AdditionFailure::ProgramsTurnedOffNotAdmitted(confirmation),
            Self::TypeNeverScanned => AdditionFailure::TypeNeverScannedNotAdmitted(confirmation),
        }
    }
}

impl AdmittedObject {
    fn by(difference: &Difference, admission: &Admission) -> Option<Self> {
        match &difference.kind {
            DifferenceKind::ObjectOnlyInDebar { debar_path, .. } => Some(Self {
                input: difference.input,
                debar_path: debar_path.clone(),
                admission: admission.clone(),
            }),
            _ => None,
        }
    }

    fn is(&self, difference: &Difference) -> bool {
        matches!(
            &difference.kind,
            DifferenceKind::ObjectOnlyInDebar { debar_path, .. }
                if self.input == difference.input && self.debar_path == *debar_path
        )
    }

    fn admits_what_it_holds_at(&self, input: Sha256, debar_path: &ObjectPath) -> bool {
        self.admission.verified_cause.admits_what_its_object_holds()
            && self.input == input
            && self.debar_path != *debar_path
            && debar_path.is_within(&self.debar_path)
    }
}

fn admitted_with_what_their_parts_hold(
    kinds: &AdmittedKinds,
    proofs: &Proofs,
    covered: &[(Difference, Admission)],
    uncovered: &[Difference],
) -> Vec<AdmittedObject> {
    let mut admitted: Vec<AdmittedObject> = covered
        .iter()
        .flat_map(|(difference, admission)| {
            std::iter::once(admission)
                .chain(
                    kinds
                        .rules_covering(difference)
                        .filter(|admission| admission.admits(difference, proofs)),
                )
                .filter_map(|admission| AdmittedObject::by(difference, admission))
        })
        .collect();
    let held: Vec<AdmittedObject> = covered
        .iter()
        .map(|(difference, _)| difference)
        .chain(uncovered)
        .flat_map(|difference| {
            admissions_of_the_parts_holding(difference, &admitted)
                .into_iter()
                .filter_map(|admission| AdmittedObject::by(difference, &admission))
        })
        .collect();
    admitted.extend(held);
    admitted
}

fn admissions_of_the_parts_holding(
    object: &Difference,
    admitted: &[AdmittedObject],
) -> Vec<Admission> {
    let DifferenceKind::ObjectOnlyInDebar { debar_path, .. } = &object.kind else {
        return Vec::new();
    };
    admitted
        .iter()
        .filter(|part| part.admits_what_it_holds_at(object.input, debar_path))
        .map(|part| part.admission.clone())
        .collect()
}

fn judge_detections(
    additions: &Additions,
    proofs: &Proofs,
    inputs_compared: &BTreeSet<Sha256>,
    detections: Vec<(Difference, AddedDetection)>,
    admitted: &[AdmittedObject],
    judgement: &mut AdditionsJudgement,
) -> Vec<Difference> {
    let mut unconfirmed = Vec::new();
    for (difference, detection) in detections {
        match proofs.of(&detection) {
            Proof::Confirmed(confirmation) => {
                match confirmation_failure(additions, admitted, &detection, &confirmation) {
                    None => judgement.passing.push(PassingAddition {
                        difference,
                        ground: PassingGround::ConfirmedByReference(confirmation),
                    }),
                    Some(failure) => judgement.failing.push(FailingAddition {
                        difference,
                        failure,
                    }),
                }
            }
            Proof::NotConfirmed(reason) => unconfirmed.push((difference, detection, reason)),
        }
    }
    let decided = additions.decided_detections.sort(
        inputs_compared,
        unconfirmed
            .iter()
            .map(|(difference, _, _)| difference.clone())
            .collect(),
    );
    let mut decisions: Vec<(Difference, Decision)> = decided.covered;
    for (difference, detection, reason) in unconfirmed {
        let decision = decisions
            .iter()
            .position(|(decided, _)| *decided == difference)
            .map(|position| decisions.remove(position).1);
        match decision {
            Some(decision)
                if decided_inside_a_verified_admitted_container(admitted, &detection, &reason) =>
            {
                judgement.passing.push(PassingAddition {
                    difference,
                    ground: PassingGround::Decided(decision),
                });
            }
            Some(_) | None => judgement.failing.push(FailingAddition {
                difference,
                failure: AdditionFailure::NotConfirmed(reason),
            }),
        }
    }
    decided.no_longer_occurring
}

fn confirmation_failure(
    additions: &Additions,
    admitted: &[AdmittedObject],
    detection: &AddedDetection,
    confirmation: &Confirmation,
) -> Option<AdditionFailure> {
    if let Some(cause) = CauseOfAMiss::shown_by(confirmation) {
        return (!additions.causes_of_a_miss.contains_key(&cause))
            .then(|| cause.not_admitted(confirmation.clone()));
    }
    let Confirmation::ExtractedAndScanned { links, .. } = confirmation else {
        return None;
    };
    if under_admitted_kind(admitted, detection) {
        extracted_by_admitted_extractors(admitted, detection.input, links).err()
    } else {
        Some(AdditionFailure::NotUnderAnAdmittedKind)
    }
}

fn under_admitted_kind(admitted: &[AdmittedObject], detection: &AddedDetection) -> bool {
    admitted.iter().any(|object| {
        object.input == detection.input && detection.debar_path.is_within(&object.debar_path)
    })
}

fn extracted_by_admitted_extractors(
    admitted: &[AdmittedObject],
    input: Sha256,
    links: &[ExtractedLink],
) -> Result<(), AdditionFailure> {
    let mut its_container: Option<VerifiedLink> = None;
    for link in links {
        let verified_causes: Vec<AdmittedCause> = admitted
            .iter()
            .filter(|object| object.input == input && object.debar_path == link.debar_path)
            .map(|object| object.admission.verified_cause)
            .filter(|cause| cause.is_verified_on(link, its_container.as_ref()))
            .collect();
        if verified_causes.is_empty() {
            return Err(AdditionFailure::AdmittedCauseNotVerified {
                debar_path: link.debar_path.clone(),
                extractors: link.extractors.clone(),
            });
        }
        its_container = Some(VerifiedLink {
            debar_path: link.debar_path.clone(),
            verified_causes,
        });
    }
    Ok(())
}

fn decided_inside_a_verified_admitted_container(
    admitted: &[AdmittedObject],
    detection: &AddedDetection,
    reason: &Unconfirmed,
) -> bool {
    let Unconfirmed::NotIndependentlyExtracted {
        container,
        object,
        verified_links,
    } = reason
    else {
        return false;
    };
    let Some((detected, container_path)) = detection.debar_path.0.split_last() else {
        return false;
    };
    let Some(link_to_container) = verified_links.last() else {
        return false;
    };
    object == detected
        && container_path.last() == Some(container)
        && link_to_container.debar_path.0 == container_path
        && extracted_by_admitted_extractors(admitted, detection.input, verified_links).is_ok()
}

fn verdict_ground(verdict: &Difference, passing: &[PassingAddition]) -> Option<PassingGround> {
    let DifferenceKind::VerdictDiffers { debar, .. } = &verdict.kind else {
        return None;
    };
    let class = DetectionClass::reported_by(*debar)?;
    passing.iter().find_map(|addition| {
        let detection = AddedDetection::of(&addition.difference)?;
        (detection.input == verdict.input && DetectionClass::of(&detection.signature) == class)
            .then(|| PassingGround::FollowsFrom {
                signature: detection.signature,
                ground: Box::new(addition.ground.clone()),
            })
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
        let mut list = PinnedDifferences::default();
        for (line, mut fields) in read_lines(input)? {
            if fields
                .get(KIND_FIELD)
                .and_then(Value::as_str)
                .is_some_and(DifferenceKind::is_addition_by_kind)
                || names_a_stronger_verdict_from_debar(&fields)
            {
                return Err(malformed(
                    line,
                    "an addition is never a known difference: it passes only by its proof, by an admitted kind of object only Debar reached, or by a person's decision in the additions",
                ));
            }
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
            let difference = pinned(line, fields)?;
            if matches!(
                difference.kind,
                DifferenceKind::VerdictWithoutItsDetection { .. }
            ) {
                return Err(malformed(
                    line,
                    "a report whose verdict names no detection contradicts itself, which no gap of the scanner under test explains",
                ));
            }
            list.add(difference, gap);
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
                            "every admitted kind of object only Debar reached names its cause, as a sentence of text",
                        )
                    })?;
                    let verified_cause = admitted_cause(line, &mut fields)?;
                    refuse_an_unverified_cause_naming_no_content(line, &fields, verified_cause)?;
                    additions.admitted_kinds.add(
                        line,
                        fields,
                        Admission {
                            cause,
                            verified_cause,
                        },
                    )?;
                }
                Some(DETECTION_ONLY_IN_DEBAR) if fields.contains_key(VERIFIED_CAUSE_FIELD) => {
                    let (cause, rule) = rule_for_a_cause_of_a_miss(line, fields)?;
                    additions.causes_of_a_miss.insert(cause, rule);
                }
                Some(kind) if DETECTIONS_ONLY_IN_DEBAR.contains(&kind) => {
                    let decision = decision(line, &mut fields)?;
                    additions
                        .decided_detections
                        .add(pinned(line, fields)?, decision);
                }
                _ => {
                    return Err(malformed(
                        line,
                        "the additions admit kinds of object only Debar reached, with their cause, and hold a person's decisions on detections only Debar makes; nothing else",
                    ));
                }
            }
        }
        Ok(additions)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.admitted_kinds
            .len()
            .saturating_add(self.decided_detections.len())
            .saturating_add(self.causes_of_a_miss.len())
    }

    #[must_use]
    pub fn admit_only_what_an_extractor_finds(&self) -> bool {
        self.admitted_kinds
            .rules
            .iter()
            .any(|(_, admission)| admission.verified_cause == AdmittedCause::MailPart)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.admitted_kinds.is_empty()
            && self.decided_detections.is_empty()
            && self.causes_of_a_miss.is_empty()
    }
}

fn rule_for_a_cause_of_a_miss(
    line: usize,
    mut fields: LineFields,
) -> Result<(CauseOfAMiss, Rule), DifferenceListError> {
    let says_why = sentence(&mut fields, CAUSE_FIELD).is_some();
    let names_nothing_else = fields.keys().eq([KIND_FIELD, VERIFIED_CAUSE_FIELD]);
    let admitted = CauseOfAMiss::ALL.into_iter().find(|cause| {
        fields.get(VERIFIED_CAUSE_FIELD).and_then(Value::as_str) == Some(cause.name())
    });
    match admitted {
        Some(cause) if says_why && names_nothing_else => Ok((cause, Rule { fields })),
        Some(_) | None => Err(malformed(
            line,
            "the causes that admit detections on an object the reference reached are forgotten-first-part, programs-turned-off and type-never-scanned, each on a line that holds it as verified_cause, its cause as a sentence of text, and nothing else",
        )),
    }
}

fn admitted_cause(
    line: usize,
    fields: &mut Map<String, Value>,
) -> Result<AdmittedCause, DifferenceListError> {
    if fields.contains_key(EXTRACTOR_FIELD) {
        return Err(malformed(
            line,
            "an admitted kind names the cause its extractor verifies on each link, as verified_cause, not an extractor",
        ));
    }
    let names_the_container = match fields.get(CONTAINER_TYPE_FIELD) {
        None => false,
        Some(Value::String(_)) => true,
        Some(_) => {
            return Err(malformed(
                line,
                "the type of the container an admitted kind's objects lie in, container_type, is text",
            ));
        }
    };
    let cause = match fields.remove(VERIFIED_CAUSE_FIELD) {
        Some(Value::String(name)) => AdmittedCause::named(&name).ok_or_else(|| {
            malformed(
                line,
                "an admitted kind names its cause, one of zip64-entry, pdf-attachment, mail-part, ole2-part, help-file-part, szdd-content, onenote-content, disk-image-file, zip-content-before-damage, pdf-stream, install-shield-content, arj-part, lha-part, egg-part, alz-part, xml-or-xar-part, object-behind-an-end, tnef-content, zip-member-listed-behind-bytes, compressed-streams, nsis-file, nsis-uninstaller, binhex-content, symbian-content, active-mime-content, flash-content, zip-data-a-program-extracts, rar-extra-content, rar-ending-an-unsearched-object and upx-lzma-image",
            )
        })?,
        _ => {
            return Err(malformed(
                line,
                "an admitted kind names its cause, as verified_cause: zip64-entry, pdf-attachment, mail-part, ole2-part, help-file-part, szdd-content, onenote-content, disk-image-file, zip-content-before-damage, pdf-stream, install-shield-content, arj-part, lha-part, egg-part, alz-part, xml-or-xar-part, object-behind-an-end, tnef-content, zip-member-listed-behind-bytes, compressed-streams, nsis-file, nsis-uninstaller, binhex-content, symbian-content, active-mime-content, flash-content, zip-data-a-program-extracts, rar-extra-content, rar-ending-an-unsearched-object or upx-lzma-image",
            ));
        }
    };
    if cause == AdmittedCause::MailPart && names_the_container {
        return Err(malformed(
            line,
            "a mail part is admitted in a container of any type, and only when the mail reader finds it there, so its line names no container_type",
        ));
    }
    if cause != AdmittedCause::MailPart && !names_the_container {
        return Err(malformed(
            line,
            "an admitted kind other than mail-part names the type of the container its objects lie in, as container_type",
        ));
    }
    Ok(cause)
}

fn is_found_in_mail(input: Sha256, debar_path: &ObjectPath, proofs: &Proofs) -> bool {
    let found_by = |extractor: Extractor, path: &ObjectPath| {
        proofs.finds(&FoundObject {
            input,
            debar_path: path.clone(),
            extractor,
        })
    };
    let found_by_a_mail_reader = |path: &ObjectPath| {
        found_by(Extractor::MailParts, path) || found_by(Extractor::MailContent, path)
    };
    let in_a_text_of_a_message = debar_path
        .0
        .split_last()
        .is_some_and(|(_, text)| found_by_a_mail_reader(&ObjectPath(text.to_vec())));
    found_by_a_mail_reader(debar_path)
        || (in_a_text_of_a_message && found_by(Extractor::EncodedBlocks, debar_path))
}

impl Admission {
    fn admits(&self, difference: &Difference, proofs: &Proofs) -> bool {
        match (self.verified_cause, &difference.kind) {
            (AdmittedCause::MailPart, DifferenceKind::ObjectOnlyInDebar { debar_path, .. }) => {
                is_found_in_mail(difference.input, debar_path, proofs)
            }
            (AdmittedCause::MailPart, _) => false,
            (
                AdmittedCause::Zip64Entry
                | AdmittedCause::PdfAttachment
                | AdmittedCause::Ole2Part
                | AdmittedCause::UpxLzmaImage
                | AdmittedCause::RarExtraContent
                | AdmittedCause::RarEndingAnUnsearchedObject
                | AdmittedCause::HelpFilePart
                | AdmittedCause::SzddContent
                | AdmittedCause::OneNoteContent
                | AdmittedCause::DiskImageFile
                | AdmittedCause::ZipContentBeforeDamage
                | AdmittedCause::ArjPart
                | AdmittedCause::LhaPart
                | AdmittedCause::XmlOrXarPart
                | AdmittedCause::TnefContent
                | AdmittedCause::ZipMemberListedBehindBytes
                | AdmittedCause::ZipDataAProgramExtracts
                | AdmittedCause::EggPart
                | AdmittedCause::AlzPart
                | AdmittedCause::CompressedStreams
                | AdmittedCause::PdfStream
                | AdmittedCause::InstallShieldContent
                | AdmittedCause::BinHexContent
                | AdmittedCause::SymbianContent
                | AdmittedCause::ActiveMimeContent
                | AdmittedCause::FlashContent
                | AdmittedCause::ObjectBehindAnEnd
                | AdmittedCause::NsisFile
                | AdmittedCause::NsisUninstaller,
                _,
            ) => true,
        }
    }
}

fn refuse_an_unverified_cause_naming_no_content(
    line: usize,
    fields: &Map<String, Value>,
    verified_cause: AdmittedCause,
) -> Result<(), DifferenceListError> {
    let names_its_content =
        matches!(fields.get(PATH_FIELD), Some(Value::Array(hashes)) if !hashes.is_empty());
    if verified_cause.verified_by().is_empty() && !names_its_content {
        return Err(malformed(
            line,
            "an admitted kind whose cause no extractor verifies names the content it admits, as path",
        ));
    }
    Ok(())
}

impl AdmittedCause {
    const ALL: [Self; 30] = [
        Self::Zip64Entry,
        Self::PdfAttachment,
        Self::RarExtraContent,
        Self::RarEndingAnUnsearchedObject,
        Self::UpxLzmaImage,
        Self::MailPart,
        Self::Ole2Part,
        Self::HelpFilePart,
        Self::SzddContent,
        Self::OneNoteContent,
        Self::DiskImageFile,
        Self::ZipContentBeforeDamage,
        Self::ArjPart,
        Self::LhaPart,
        Self::XmlOrXarPart,
        Self::ObjectBehindAnEnd,
        Self::TnefContent,
        Self::ZipMemberListedBehindBytes,
        Self::ZipDataAProgramExtracts,
        Self::EggPart,
        Self::AlzPart,
        Self::CompressedStreams,
        Self::BinHexContent,
        Self::SymbianContent,
        Self::ActiveMimeContent,
        Self::FlashContent,
        Self::PdfStream,
        Self::InstallShieldContent,
        Self::NsisFile,
        Self::NsisUninstaller,
    ];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Zip64Entry => "zip64-entry",
            Self::PdfAttachment => "pdf-attachment",
            Self::RarExtraContent => "rar-extra-content",
            Self::RarEndingAnUnsearchedObject => "rar-ending-an-unsearched-object",
            Self::UpxLzmaImage => "upx-lzma-image",
            Self::MailPart => "mail-part",
            Self::Ole2Part => "ole2-part",
            Self::HelpFilePart => "help-file-part",
            Self::SzddContent => "szdd-content",
            Self::OneNoteContent => "onenote-content",
            Self::DiskImageFile => "disk-image-file",
            Self::ZipContentBeforeDamage => "zip-content-before-damage",
            Self::ArjPart => "arj-part",
            Self::LhaPart => "lha-part",
            Self::XmlOrXarPart => "xml-or-xar-part",
            Self::ObjectBehindAnEnd => "object-behind-an-end",
            Self::TnefContent => "tnef-content",
            Self::ZipMemberListedBehindBytes => "zip-member-listed-behind-bytes",
            Self::ZipDataAProgramExtracts => "zip-data-a-program-extracts",
            Self::EggPart => "egg-part",
            Self::AlzPart => "alz-part",
            Self::CompressedStreams => "compressed-streams",
            Self::BinHexContent => "binhex-content",
            Self::SymbianContent => "symbian-content",
            Self::ActiveMimeContent => "active-mime-content",
            Self::FlashContent => "flash-content",
            Self::PdfStream => "pdf-stream",
            Self::InstallShieldContent => "install-shield-content",
            Self::NsisFile => "nsis-file",
            Self::NsisUninstaller => "nsis-uninstaller",
        }
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|cause| cause.name() == name)
    }

    #[must_use]
    pub const fn verified_by(self) -> &'static [Extractor] {
        match self {
            Self::Zip64Entry => &[Extractor::Zip64Entries],
            Self::PdfAttachment => &[Extractor::PdfAttachments],
            Self::RarExtraContent => &[Extractor::RarExtraContent],
            Self::RarEndingAnUnsearchedObject => &[Extractor::RarEndingAnUnsearchedObject],
            Self::MailPart => &[
                Extractor::MailParts,
                Extractor::MailContent,
                Extractor::EncodedBlocks,
            ],
            Self::Ole2Part => &[Extractor::Ole2Parts],
            Self::HelpFilePart => &[Extractor::HelpFileParts],
            Self::SzddContent => &[Extractor::SzddContent],
            Self::OneNoteContent => &[Extractor::OneNoteContent],
            Self::DiskImageFile => &[Extractor::DiskImageFiles],
            Self::ZipContentBeforeDamage => &[Extractor::ZipContentBeforeDamage],
            Self::ArjPart => &[Extractor::ArjParts],
            Self::LhaPart => &[Extractor::LhaParts],
            Self::XmlOrXarPart => &[Extractor::XmlAndXarParts],
            Self::ObjectBehindAnEnd => &[Extractor::ObjectsBehindAnEnd],
            Self::TnefContent => &[Extractor::TnefContent],
            Self::ZipMemberListedBehindBytes => &[Extractor::ZipMembersListedBehindBytes],
            Self::EggPart => &[Extractor::EggParts],
            Self::AlzPart => &[Extractor::AlzParts],
            Self::CompressedStreams => &[Extractor::CompressedStreams],
            Self::BinHexContent => &[Extractor::BinHexContent],
            Self::ZipDataAProgramExtracts => &[Extractor::ZipDataProgramsExtract],
            Self::SymbianContent => &[Extractor::SymbianContent],
            Self::ActiveMimeContent => &[Extractor::ActiveMimeContent],
            Self::FlashContent => &[Extractor::FlashContent],
            Self::PdfStream => &[Extractor::PdfStreams],
            Self::InstallShieldContent => &[Extractor::InstallShieldContent],
            Self::NsisFile => &[Extractor::NsisFiles],
            Self::NsisUninstaller => &[Extractor::NsisUninstallers],
            Self::UpxLzmaImage => &[],
        }
    }

    fn is_verified_on(self, link: &ExtractedLink, its_container: Option<&VerifiedLink>) -> bool {
        let found_by_the_extractor_of_its_cause = self
            .verified_by()
            .iter()
            .any(|extractor| link.extractors.contains(extractor));
        found_by_the_extractor_of_its_cause || self.is_a_member_of_its_own_kind(link, its_container)
    }

    fn is_a_member_of_its_own_kind(
        self,
        link: &ExtractedLink,
        its_container: Option<&VerifiedLink>,
    ) -> bool {
        let inside = its_container.filter(|container| {
            link.debar_path
                .reading_each_object_once()
                .0
                .split_last()
                .map(|(_, path)| path)
                == Some(container.debar_path.reading_each_object_once().0.as_slice())
        });
        match self {
            Self::RarExtraContent => inside.is_some_and(|container| {
                container
                    .verified_causes
                    .iter()
                    .any(|cause| cause.holds_rar_archives_found_beyond_the_reference())
                    && link.extractors.contains(&Extractor::Rar)
            }),
            Self::MailPart
            | Self::Ole2Part
            | Self::HelpFilePart
            | Self::SzddContent
            | Self::OneNoteContent
            | Self::DiskImageFile
            | Self::ZipContentBeforeDamage
            | Self::ArjPart
            | Self::LhaPart
            | Self::ObjectBehindAnEnd
            | Self::EggPart
            | Self::AlzPart
            | Self::CompressedStreams
            | Self::XmlOrXarPart
            | Self::TnefContent
            | Self::BinHexContent
            | Self::SymbianContent
            | Self::ActiveMimeContent
            | Self::FlashContent
            | Self::InstallShieldContent
            | Self::ZipMemberListedBehindBytes
            | Self::PdfStream
            | Self::NsisFile
            | Self::NsisUninstaller
            | Self::ZipDataAProgramExtracts => {
                inside.is_some_and(|container| container.verified_causes.contains(&self))
                    && !link.extractors.is_empty()
            }
            Self::Zip64Entry
            | Self::PdfAttachment
            | Self::RarEndingAnUnsearchedObject
            | Self::UpxLzmaImage => false,
        }
    }

    const fn admits_what_its_object_holds(self) -> bool {
        match self {
            Self::MailPart
            | Self::Ole2Part
            | Self::HelpFilePart
            | Self::SzddContent
            | Self::OneNoteContent
            | Self::DiskImageFile
            | Self::ZipContentBeforeDamage
            | Self::ArjPart
            | Self::LhaPart
            | Self::ObjectBehindAnEnd
            | Self::EggPart
            | Self::AlzPart
            | Self::CompressedStreams
            | Self::XmlOrXarPart
            | Self::TnefContent
            | Self::BinHexContent
            | Self::SymbianContent
            | Self::ActiveMimeContent
            | Self::FlashContent
            | Self::InstallShieldContent
            | Self::ZipMemberListedBehindBytes
            | Self::PdfStream
            | Self::NsisFile
            | Self::NsisUninstaller
            | Self::ZipDataAProgramExtracts => true,
            Self::Zip64Entry
            | Self::PdfAttachment
            | Self::RarExtraContent
            | Self::RarEndingAnUnsearchedObject
            | Self::UpxLzmaImage => false,
        }
    }

    const fn holds_rar_archives_found_beyond_the_reference(self) -> bool {
        matches!(
            self,
            Self::RarExtraContent | Self::RarEndingAnUnsearchedObject
        )
    }
}

fn decision(line: usize, fields: &mut Map<String, Value>) -> Result<Decision, DifferenceListError> {
    if fields.contains_key(CAUSE_FIELD) {
        return Err(malformed(
            line,
            "a cause never passes a detection only Debar makes: it is proved, or a person decides on that one detection, under an admitted kind, with its evidence",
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
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text),
        _ => None,
    }
}

fn names_a_stronger_verdict_from_debar(fields: &LineFields) -> bool {
    let verdict = |name: &str| {
        fields
            .get(name)
            .and_then(|value| serde_json::from_value::<Verdict>(value.clone()).ok())
    };
    match (
        verdict(REFERENCE_VERDICT_FIELD),
        verdict(DEBAR_VERDICT_FIELD),
    ) {
        (Some(reference), Some(debar)) => {
            fields.get(KIND_FIELD).and_then(Value::as_str) == Some(VERDICT_DIFFERS_KIND)
                && DifferenceKind::VerdictDiffers { reference, debar }.is_addition()
        }
        (None, _) | (_, None) => false,
    }
}

fn pinned(line: usize, fields: LineFields) -> Result<Difference, DifferenceListError> {
    if !matches!(fields.get(INPUT_FIELD), Some(Value::String(_))) {
        return Err(malformed(
            line,
            "a line names the one input it covers, by its SHA-256, in its input field: without one it would excuse the difference on every input",
        ));
    }
    let fields = Value::Object(fields);
    let difference =
        Difference::deserialize(&fields).map_err(|error| malformed(line, &error.to_string()))?;
    let whole =
        serde_json::to_value(&difference).map_err(|error| malformed(line, &error.to_string()))?;
    if whole != fields {
        return Err(malformed(
            line,
            &format!(
                "a line names every field of the one difference it covers and no other: {whole}"
            ),
        ));
    }
    Ok(difference)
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
}

impl<Explanation> Default for PinnedDifferences<Explanation> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<Explanation: Clone> PinnedDifferences<Explanation> {
    fn add(&mut self, difference: Difference, explanation: Explanation) {
        self.0.push(Listed {
            difference,
            explanation,
        });
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn sort(
        &self,
        inputs_compared: &BTreeSet<Sha256>,
        differences: Vec<Difference>,
    ) -> Sorted<Explanation> {
        let mut unused: Vec<Option<&Listed<Explanation>>> = self
            .0
            .iter()
            .filter(|entry| inputs_compared.contains(&entry.difference.input))
            .map(Some)
            .collect();
        let mut covered = Vec::new();
        let mut uncovered = Vec::new();
        for difference in differences {
            let listed = unused
                .iter_mut()
                .find(|entry| entry.is_some_and(|listed| listed.difference == difference))
                .and_then(Option::take);
            match listed {
                Some(listed) => covered.push((difference, listed.explanation.clone())),
                None => uncovered.push(difference),
            }
        }
        Sorted {
            covered,
            uncovered,
            no_longer_occurring: unused
                .into_iter()
                .flatten()
                .map(|listed| listed.difference.clone())
                .collect(),
        }
    }
}

impl AdmittedKinds {
    fn add(
        &mut self,
        line: usize,
        fields: LineFields,
        admission: Admission,
    ) -> Result<(), DifferenceListError> {
        if fields.contains_key(INPUT_FIELD) {
            self.pinned.add(pinned(line, fields)?, admission);
        } else {
            self.rules.push((Rule { fields }, admission));
        }
        Ok(())
    }

    fn len(&self) -> usize {
        self.pinned.len().saturating_add(self.rules.len())
    }

    fn is_empty(&self) -> bool {
        self.pinned.is_empty() && self.rules.is_empty()
    }

    fn rules_covering(&self, difference: &Difference) -> impl Iterator<Item = &Admission> {
        self.rules
            .iter()
            .filter(|(rule, _)| rule.covers(difference))
            .map(|(_, admission)| admission)
    }

    fn sort(
        &self,
        inputs_compared: &BTreeSet<Sha256>,
        differences: Vec<Difference>,
        proofs: &Proofs,
    ) -> Sorted<Admission> {
        let mut sorted = self.pinned.sort(inputs_compared, differences);
        for difference in std::mem::take(&mut sorted.uncovered) {
            let admission = self
                .rules_covering(&difference)
                .find(|admission| admission.admits(&difference, proofs))
                .cloned();
            match admission {
                Some(admission) => sorted.covered.push((difference, admission)),
                None => sorted.uncovered.push(difference),
            }
        }
        sorted
    }
}

impl Rule {
    fn covers(&self, difference: &Difference) -> bool {
        let Ok(Value::Object(fields)) = serde_json::to_value(difference) else {
            return false;
        };
        self.fields
            .iter()
            .all(|(name, value)| fields.get(name) == Some(value))
    }
}

impl fmt::Display for Rule {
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
