use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};

use harness_report::{Object, ObjectId, Report, ReportError, Sha256, Verdict};
use sha2::{Digest as _, Sha256 as Sha256Hasher};

use crate::difference::{Difference, DifferenceKind, ObjectPath, short_hash};
use crate::forgotten_first_part::{ForgottenFirstPart, TwoLiteralParts};
use crate::inputs::{Inputs, InputsError};
use crate::message_body::{is_text_as_written, states_a_boundary_that_delimits_nothing};
use crate::observer::ObserverError;
use crate::run::ComparedInput;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AddedDetection {
    pub input: Sha256,
    pub debar_path: ObjectPath,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofRequest {
    pub detection: AddedDetection,
    pub input_file: PathBuf,
    pub exported_objects: PathBuf,
    pub provable_in: ProvableIn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvableIn {
    WholeInputOrAlone,
    WholeInputOnly,
}

pub trait ProofReference {
    fn scan_with_limits_raised(
        &self,
        objects: &Inputs,
        reports: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError>;

    fn probe_trust(
        &self,
        objects: &Inputs,
        probe: &Path,
        reports: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError>;

    fn scan_as_data(&self, objects: &Inputs, reports: &Path)
    -> Result<Vec<PathBuf>, ObserverError>;

    fn scan_without_start_up_programs(
        &self,
        objects: &Inputs,
        databases: &Path,
        reports: &Path,
    ) -> Result<Option<Vec<PathBuf>>, ObserverError>;

    fn context_bound_signatures(&self) -> Result<BTreeSet<String>, ObserverError>;

    fn signatures_if_all_are_extended(&self) -> Result<Option<Vec<String>>, ObserverError>;

    fn extract_independently(
        &self,
        objects: &Inputs,
        extracted: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError>;
}

impl Extractor {
    pub const ALL: [Self; 36] = [
        Self::Zip,
        Self::Zip64Entries,
        Self::PdfAttachments,
        Self::Rar,
        Self::RarExtraContent,
        Self::RarEndingAnUnsearchedObject,
        Self::MailParts,
        Self::MailContent,
        Self::EncodedBlocks,
        Self::Ole2Parts,
        Self::HelpFileParts,
        Self::SzddContent,
        Self::OneNoteContent,
        Self::DiskImageFiles,
        Self::ZipContentBeforeDamage,
        Self::ArjParts,
        Self::LhaParts,
        Self::XmlAndXarParts,
        Self::ObjectsBehindAnEnd,
        Self::TnefContent,
        Self::ZipMembersListedBehindBytes,
        Self::ZipMemberRecord,
        Self::ZipDataProgramsExtract,
        Self::ZipPackedData,
        Self::EggParts,
        Self::AlzParts,
        Self::CompressedStreams,
        Self::BinHexContent,
        Self::SymbianContent,
        Self::ActiveMimeContent,
        Self::FlashContent,
        Self::PdfStreams,
        Self::InstallShieldContent,
        Self::NsisFiles,
        Self::NsisInstallers,
        Self::NsisUninstallers,
    ];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Zip64Entries => "zip64-entries",
            Self::PdfAttachments => "pdf-attachments",
            Self::Rar => "rar",
            Self::RarExtraContent => "rar-extra-content",
            Self::RarEndingAnUnsearchedObject => "rar-ending-an-unsearched-object",
            Self::MailParts => "mail-parts",
            Self::MailContent => "mail-content",
            Self::EncodedBlocks => "encoded-blocks",
            Self::Ole2Parts => "ole2-parts",
            Self::HelpFileParts => "help-file-parts",
            Self::SzddContent => "szdd-content",
            Self::OneNoteContent => "onenote-content",
            Self::DiskImageFiles => "disk-image-files",
            Self::ZipContentBeforeDamage => "zip-content-before-damage",
            Self::ArjParts => "arj-parts",
            Self::LhaParts => "lha-parts",
            Self::XmlAndXarParts => "xml-and-xar-parts",
            Self::ObjectsBehindAnEnd => "objects-behind-an-end",
            Self::TnefContent => "tnef-content",
            Self::ZipMembersListedBehindBytes => "zip-members-listed-behind-bytes",
            Self::ZipMemberRecord => "zip-member-record",
            Self::ZipDataProgramsExtract => "zip-data-programs-extract",
            Self::ZipPackedData => "zip-packed-data",
            Self::EggParts => "egg-parts",
            Self::AlzParts => "alz-parts",
            Self::CompressedStreams => "compressed-streams",
            Self::BinHexContent => "binhex-content",
            Self::SymbianContent => "symbian-content",
            Self::ActiveMimeContent => "active-mime-content",
            Self::FlashContent => "flash-content",
            Self::PdfStreams => "pdf-streams",
            Self::InstallShieldContent => "install-shield-content",
            Self::NsisFiles => "nsis-files",
            Self::NsisInstallers => "nsis-installers",
            Self::NsisUninstallers => "nsis-uninstallers",
        }
    }

    const fn finds_content_the_reference_never_reads(self) -> bool {
        match self {
            Self::Zip64Entries
            | Self::PdfAttachments
            | Self::RarExtraContent
            | Self::RarEndingAnUnsearchedObject
            | Self::MailParts
            | Self::MailContent
            | Self::EncodedBlocks
            | Self::Ole2Parts
            | Self::HelpFileParts
            | Self::SzddContent
            | Self::OneNoteContent
            | Self::DiskImageFiles
            | Self::ZipContentBeforeDamage
            | Self::ArjParts
            | Self::LhaParts
            | Self::ObjectsBehindAnEnd
            | Self::EggParts
            | Self::AlzParts
            | Self::CompressedStreams
            | Self::XmlAndXarParts
            | Self::TnefContent
            | Self::BinHexContent
            | Self::SymbianContent
            | Self::ActiveMimeContent
            | Self::FlashContent
            | Self::InstallShieldContent
            | Self::ZipMembersListedBehindBytes
            | Self::PdfStreams
            | Self::NsisFiles
            | Self::NsisUninstallers
            | Self::ZipDataProgramsExtract => true,
            Self::Zip
            | Self::Rar
            | Self::ZipMemberRecord
            | Self::NsisInstallers
            | Self::ZipPackedData => false,
        }
    }

    fn says_something_of(self, link_to_the_container: Option<&ExtractedLink>) -> bool {
        self != Self::ZipPackedData || self.counts_directly_below(link_to_the_container)
    }

    fn counts_directly_below(self, link_to_the_container: Option<&ExtractedLink>) -> bool {
        match self {
            Self::ZipMemberRecord => link_to_the_container
                .is_some_and(|link| link.extractors.contains(&Self::ZipMembersListedBehindBytes)),
            Self::ZipPackedData => link_to_the_container
                .is_some_and(|link| link.extractors.contains(&Self::ZipDataProgramsExtract)),
            Self::Zip
            | Self::Zip64Entries
            | Self::PdfAttachments
            | Self::Rar
            | Self::RarExtraContent
            | Self::RarEndingAnUnsearchedObject
            | Self::MailParts
            | Self::MailContent
            | Self::EncodedBlocks
            | Self::Ole2Parts
            | Self::HelpFileParts
            | Self::SzddContent
            | Self::OneNoteContent
            | Self::DiskImageFiles
            | Self::ZipContentBeforeDamage
            | Self::ArjParts
            | Self::LhaParts
            | Self::ObjectsBehindAnEnd
            | Self::EggParts
            | Self::AlzParts
            | Self::CompressedStreams
            | Self::XmlAndXarParts
            | Self::TnefContent
            | Self::BinHexContent
            | Self::SymbianContent
            | Self::ActiveMimeContent
            | Self::FlashContent
            | Self::InstallShieldContent
            | Self::ZipMembersListedBehindBytes
            | Self::PdfStreams
            | Self::NsisFiles
            | Self::NsisInstallers
            | Self::NsisUninstallers
            | Self::ZipDataProgramsExtract => true,
        }
    }
}

const FINDS_WHAT_THE_REFERENCE_READS_NOWHERE_EVEN_IN_AN_UNINSTALLER: [Extractor; 6] = [
    Extractor::MailContent,
    Extractor::EncodedBlocks,
    Extractor::ObjectsBehindAnEnd,
    Extractor::ZipDataProgramsExtract,
    Extractor::ActiveMimeContent,
    Extractor::FlashContent,
];
const UNREVIEWED_PROGRAM: &str = "{}";
const UNREVIEWED_PROGRAM_TEXT: &str = "the observer image holds a bytecode program bound to its container that no person has reviewed, so any name could be one it reports in its container's context, and nothing is proved on an object the reference never reaches until it is reviewed";
const LIMIT_REACHED_PREFIX: &str = "Heuristics.Limits.Exceeded.";
const OPENED_SUFFIX: &str = ".opened";
const REFUSED_MEMBERS_SUFFIX: &str = ".failed";
const STOPPED_SUFFIX: &str = ".stopped";
const MAIL_TYPE: &str = "CL_TYPE_MAIL";
const TYPE_NEVER_SCANNED: &str = "CL_TYPE_IGNORED";
const EXTRACTION_FINISHED: &str = "extraction.finished";

pub const TYPE_OF_DATA: &str = "CL_TYPE_BINARY_DATA";

pub const TRUST_PROBE_SIGNATURE: &str = "Harness.Trust-Probe";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proof {
    Confirmed(Confirmation),
    NotConfirmed(Unconfirmed),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Confirmation {
    InWholeInput {
        object: Sha256,
    },
    ScannedAsData {
        object: Sha256,
    },
    InWholeInputWithoutStartUpPrograms {
        object: Sha256,
    },
    ExtractedAndScanned {
        object: Sha256,
        scanned_in: Sha256,
        links: Vec<ExtractedLink>,
        reached_elsewhere_without_it: Vec<ReachedElsewhere>,
    },
    InEveryCopyWithSevenLaterFirstPartsLeft {
        object: Sha256,
        copies: Vec<Sha256>,
        first_part_ends_at: usize,
        second_part_starts_at: usize,
        later_occurrences: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedAlone {
    pub told: Told,
    pub file_type: Option<String>,
    pub reported: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Told {
    Nothing,
    ItIsData,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedLink {
    pub debar_path: ObjectPath,
    pub extractors: BTreeSet<Extractor>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachedElsewhere {
    pub reference_path: ObjectPath,
    pub reported: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Extractor {
    Zip,
    Zip64Entries,
    PdfAttachments,
    Rar,
    RarExtraContent,
    RarEndingAnUnsearchedObject,
    MailParts,
    MailContent,
    EncodedBlocks,
    Ole2Parts,
    HelpFileParts,
    SzddContent,
    OneNoteContent,
    DiskImageFiles,
    ZipContentBeforeDamage,
    ArjParts,
    LhaParts,
    XmlAndXarParts,
    ObjectsBehindAnEnd,
    TnefContent,
    ZipMembersListedBehindBytes,
    ZipMemberRecord,
    ZipDataProgramsExtract,
    ZipPackedData,
    EggParts,
    AlzParts,
    CompressedStreams,
    BinHexContent,
    SymbianContent,
    ActiveMimeContent,
    FlashContent,
    PdfStreams,
    InstallShieldContent,
    NsisFiles,
    NsisInstallers,
    NsisUninstallers,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unconfirmed {
    NoProofScan,
    ProofScanCannotShowItFinished,
    ProofScanReachedALimit {
        scanned: Sha256,
        limits: BTreeSet<String>,
    },
    InputTrusted {
        input: Sha256,
    },
    NotReportedInWholeInput {
        object: Sha256,
        reported: BTreeSet<String>,
    },
    NotKeptBackByItsType {
        object: Sha256,
        alone: ScannedAlone,
    },
    ReachedElsewhereWithoutIt {
        object: Sha256,
        elsewhere: Vec<ReachedElsewhere>,
    },
    LinkReachedElsewhere {
        object: Sha256,
        elsewhere: Vec<ReachedElsewhere>,
    },
    ContentOfPackedDataUnknown {
        packed_data: Sha256,
    },
    ObjectNotExported {
        object: Sha256,
    },
    ExportedContentDiffers {
        object: Sha256,
        exported: Sha256,
    },
    NotIndependentlyExtracted {
        container: Sha256,
        object: Sha256,
        verified_links: Vec<ExtractedLink>,
    },
    NotAmongExtractedMembers {
        container: Sha256,
        object: Sha256,
    },
    ExtractionStopped {
        container: Sha256,
        object: Sha256,
    },
    NotReportedForTheFile {
        object: Sha256,
    },
    AncestorTrusted {
        ancestor: Sha256,
    },
    ObjectTrusted {
        object: Sha256,
    },
    TrustNotShown {
        ancestor: Sha256,
    },
    NeedsItsContext {
        object: Sha256,
        signature: String,
    },
    NotReportedAlone {
        object: Sha256,
        reported: BTreeSet<String>,
    },
    NotReportedInContext {
        object: Sha256,
        scanned_in: Sha256,
        reported: BTreeSet<String>,
    },
    ContextBoundSignaturesUnknown,
    ContextBoundSignaturesUnreviewed,
}

#[derive(Debug, Default)]
pub struct Proofs {
    detections: BTreeMap<AddedDetection, Proof>,
    objects_found: BTreeSet<FoundObject>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FoundObject {
    pub input: Sha256,
    pub debar_path: ObjectPath,
    pub extractor: Extractor,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRequest {
    pub input: Sha256,
    pub debar_path: ObjectPath,
    pub container_type: Option<String>,
    pub input_file: PathBuf,
    pub exported_objects: PathBuf,
}

#[derive(Debug)]
pub enum ProofError {
    Gathering { path: PathBuf, error: io::Error },
    Inputs(InputsError),
    Observer(ObserverError),
    Report { path: PathBuf, error: ReportError },
    ReportMissing { object: Sha256 },
    ExtractionUnfinished { directory: PathBuf },
}

impl AddedDetection {
    #[must_use]
    pub fn of(difference: &Difference) -> Option<Self> {
        let (DifferenceKind::DetectionOnlyInDebar {
            debar_path,
            signature,
            ..
        }
        | DifferenceKind::DetectionNotReportedByReference {
            debar_path,
            signature,
        }
        | DifferenceKind::DetectionOfAnotherClass {
            debar_path,
            signature,
        }) = &difference.kind
        else {
            return None;
        };
        Some(Self {
            input: difference.input,
            debar_path: debar_path.clone(),
            signature: signature.clone(),
        })
    }

    #[must_use]
    pub fn object(&self) -> Sha256 {
        self.debar_path.object_in(self.input)
    }

    fn every_step(&self) -> Vec<Sha256> {
        std::iter::once(self.input)
            .chain(self.debar_path.0.iter().copied())
            .collect()
    }

    fn chain(&self) -> Vec<Sha256> {
        let mut chain = self.every_step();
        chain.dedup();
        chain
    }

    fn steps_from_each_object_of_the_chain(&self) -> Vec<Vec<Sha256>> {
        let steps = self.every_step();
        self.path_to_each_object_of_the_chain()
            .iter()
            .map(|path| steps.iter().skip(path.0.len()).copied().collect())
            .collect()
    }

    fn path_to_each_object_of_the_chain(&self) -> Vec<ObjectPath> {
        let mut paths = vec![ObjectPath::default()];
        let mut container = self.input;
        for (object, length) in self.debar_path.0.iter().zip(1..) {
            if *object != container {
                paths.push(ObjectPath(
                    self.debar_path.0.iter().take(length).copied().collect(),
                ));
            }
            container = *object;
        }
        paths
    }
}

#[must_use]
pub fn proof_requests(
    compared: &ComparedInput,
    input_file: &Path,
    exported_objects: &Path,
) -> Vec<ProofRequest> {
    compared
        .differences
        .iter()
        .filter_map(|difference| {
            Some(ProofRequest {
                detection: AddedDetection::of(difference)?,
                input_file: input_file.to_owned(),
                exported_objects: exported_objects.to_owned(),
                provable_in: ProvableIn::of(&difference.kind),
            })
        })
        .collect()
}

impl ProvableIn {
    fn of(kind: &DifferenceKind) -> Self {
        match kind {
            DifferenceKind::DetectionNotReportedByReference { .. }
            | DifferenceKind::DetectionOfAnotherClass { .. } => Self::WholeInputOnly,
            DifferenceKind::DetectionOnlyInDebar { .. }
            | DifferenceKind::DatabasesDiffer { .. }
            | DifferenceKind::VerdictDiffers { .. }
            | DifferenceKind::VerdictWithoutItsDetection { .. }
            | DifferenceKind::LimitOnlyInDebar { .. }
            | DifferenceKind::ObjectOnlyInReference { .. }
            | DifferenceKind::ObjectOnlyInDebar { .. }
            | DifferenceKind::TypeDiffers { .. }
            | DifferenceKind::DepthDiffers { .. }
            | DifferenceKind::SizeDiffers { .. }
            | DifferenceKind::HashDiffers { .. }
            | DifferenceKind::DetectionOnlyInReference { .. } => Self::WholeInputOrAlone,
        }
    }
}

#[must_use]
pub fn object_requests(
    compared: &ComparedInput,
    input_file: &Path,
    exported_objects: &Path,
) -> Vec<ObjectRequest> {
    compared
        .differences
        .iter()
        .filter_map(|difference| match &difference.kind {
            DifferenceKind::ObjectOnlyInDebar {
                debar_path,
                container_type,
                ..
            } => Some(ObjectRequest {
                input: difference.input,
                debar_path: debar_path.clone(),
                container_type: container_type.clone(),
                input_file: input_file.to_owned(),
                exported_objects: exported_objects.to_owned(),
            }),
            _ => None,
        })
        .collect()
}

impl ObjectRequest {
    fn the_object_and_its_container(&self) -> [ObjectPath; 2] {
        let container = self
            .debar_path
            .0
            .split_last()
            .map_or_else(Vec::new, |(_, container)| container.to_vec());
        [self.debar_path.clone(), ObjectPath(container)]
    }

    fn container_is_typed_as_mail(&self) -> bool {
        self.container_type.as_deref() == Some(MAIL_TYPE)
    }

    fn container_of(&self, path: &ObjectPath) -> Result<Option<(Sha256, PathBuf)>, ProofError> {
        let Some((_, container_path)) = path.0.split_last() else {
            return Ok(None);
        };
        let Some(container) = container_path.last() else {
            return Ok(Some((self.input, self.input_file.clone())));
        };
        Ok(match exported_object(&self.exported_objects, *container)? {
            Export::Matches(file) => Some((*container, file)),
            Export::Missing | Export::Differs(_) => None,
        })
    }
}

pub fn find_objects(
    requests: &[ObjectRequest],
    work: &Path,
    reference: &impl ProofReference,
) -> Result<BTreeSet<FoundObject>, ProofError> {
    let mut containers = BTreeMap::new();
    let mut held_in = Vec::new();
    let mut not_typed_as_mail = BTreeSet::new();
    for request in requests {
        if !request.container_is_typed_as_mail()
            && let Some((container, _)) = request.container_of(&request.debar_path)?
        {
            not_typed_as_mail.insert(container);
        }
        for path in request.the_object_and_its_container() {
            if let Some((container, file)) = request.container_of(&path)? {
                containers.insert(container, file);
                held_in.push((request.input, path, container));
            }
        }
    }
    if containers.is_empty() {
        return Ok(BTreeSet::new());
    }
    let work = ProofWork::prepare(work)?;
    let extracted = work.extract(0, &containers, |objects, extracted| {
        reference.extract_independently(objects, extracted)
    })?;
    let mut members = BTreeSet::new();
    for (container, directory) in extracted {
        if !extraction_finished(&directory)? {
            return Err(ProofError::ExtractionUnfinished { directory });
        }
        for extractor in Extractor::ALL {
            if extractor == Extractor::NsisUninstallers {
                continue;
            }
            let mut found = members_found(&containers, container, &directory, extractor)?;
            if extractor == Extractor::MailContent
                && not_typed_as_mail.contains(&container)
                && let Some(file) = containers.get(&container)
            {
                found = without_text_as_written(file, found)?;
            }
            members.extend(
                found
                    .into_keys()
                    .map(|object| (container, extractor, object)),
            );
        }
    }
    Ok(held_in
        .into_iter()
        .flat_map(|(input, path, container)| {
            Extractor::ALL
                .into_iter()
                .filter(|extractor| {
                    path.0
                        .last()
                        .is_some_and(|object| members.contains(&(container, *extractor, *object)))
                })
                .map(|extractor| FoundObject {
                    input,
                    debar_path: path.clone(),
                    extractor,
                })
                .collect::<Vec<_>>()
        })
        .collect())
}

#[must_use]
pub fn unprovable(requests: &[ProofRequest], reason: &Unconfirmed) -> Proofs {
    requests
        .iter()
        .map(|request| {
            (
                request.detection.clone(),
                Proof::NotConfirmed(reason.clone()),
            )
        })
        .collect()
}

pub fn prove(
    requests: &[ProofRequest],
    work: &Path,
    reference: &impl ProofReference,
) -> Result<Proofs, ProofError> {
    if requests.is_empty() {
        return Ok(Proofs::default());
    }
    let work = ProofWork::prepare(work)?;
    let input_files: BTreeMap<Sha256, &Path> = requests
        .iter()
        .map(|request| (request.detection.input, request.input_file.as_path()))
        .collect();
    let whole_inputs = work.scan("whole-inputs", &input_files, |objects, reports| {
        reference.scan_with_limits_raised(objects, reports)
    })?;
    let mut proofs = BTreeMap::new();
    let mut unreached = Vec::new();
    let mut never_scanned = Vec::new();
    for request in requests {
        let Some(whole) = whole_inputs.get(&request.detection.input) else {
            proofs.insert(
                request.detection.clone(),
                Proof::NotConfirmed(Unconfirmed::NoProofScan),
            );
            continue;
        };
        match judge_in_whole_input(&request.detection, whole) {
            WholeInputRun::Judged(proof) => {
                proofs.insert(request.detection.clone(), proof);
            }
            WholeInputRun::ReachedButNeverScannedForItsType { reported }
                if request.provable_in == ProvableIn::WholeInputOnly =>
            {
                proofs.insert(
                    request.detection.clone(),
                    Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput {
                        object: request.detection.object(),
                        reported,
                    }),
                );
            }
            WholeInputRun::ReachedButNeverScannedForItsType { .. } => never_scanned.push(request),
            WholeInputRun::ReachedOnPathUntil { .. }
                if request.provable_in == ProvableIn::WholeInputOnly =>
            {
                proofs.insert(
                    request.detection.clone(),
                    Proof::NotConfirmed(Unconfirmed::NotReportedForTheFile {
                        object: request.detection.object(),
                    }),
                );
            }
            WholeInputRun::ReachedOnPathUntil {
                deepest,
                reached_elsewhere_without_it,
                beyond_the_reach_reached_elsewhere,
            } => unreached.push(LoneRequest {
                request,
                whole_input_run: whole,
                deepest_reached: deepest,
                reached_elsewhere_without_it,
                beyond_the_reach_reached_elsewhere,
            }),
        }
    }
    let forgotten = forgotten_first_parts(requests, &proofs, reference)?;
    proofs.extend(prove_forgotten_first_parts(
        &work,
        &forgotten,
        &whole_inputs,
        reference,
    )?);
    proofs.extend(prove_programs_turned_off(
        &work,
        requests,
        &proofs,
        &whole_inputs,
        reference,
    )?);
    let as_data = AsDataProofs::gather(&work, &never_scanned, reference)?;
    for request in never_scanned {
        proofs.insert(request.detection.clone(), as_data.proof(request));
    }
    let lone = LoneProofs::gather(&work, &unreached, reference)?;
    for unreached in &unreached {
        proofs.insert(unreached.request.detection.clone(), lone.proof(unreached));
    }
    Ok(proofs.into_iter().collect())
}

fn prove_programs_turned_off(
    work: &ProofWork,
    requests: &[ProofRequest],
    proofs: &BTreeMap<AddedDetection, Proof>,
    whole_inputs: &BTreeMap<Sha256, Report>,
    reference: &impl ProofReference,
) -> Result<BTreeMap<AddedDetection, Proof>, ProofError> {
    let missed: Vec<&ProofRequest> = requests
        .iter()
        .filter(|request| {
            request.provable_in == ProvableIn::WholeInputOrAlone
                && matches!(
                    proofs.get(&request.detection),
                    Some(Proof::NotConfirmed(
                        Unconfirmed::NotReportedInWholeInput { .. }
                    ))
                )
        })
        .collect();
    let inputs: BTreeMap<Sha256, &Path> = missed
        .iter()
        .map(|request| (request.detection.input, request.input_file.as_path()))
        .collect();
    if inputs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let Some(scans) =
        work.scan_if_it_applies("without-start-up-programs", &inputs, |objects, reports| {
            reference.scan_without_start_up_programs(
                objects,
                &work.root.join("databases-without-start-up-programs"),
                reports,
            )
        })?
    else {
        return Ok(BTreeMap::new());
    };
    let made_without_them = |detection: &AddedDetection| {
        scans.get(&detection.input).is_some_and(|scan| {
            whole_inputs
                .get(&detection.input)
                .is_some_and(|input| input.top_level().file_type == scan.top_level().file_type)
                && matches!(
                    judge_in_whole_input(detection, scan),
                    WholeInputRun::Judged(Proof::Confirmed(Confirmation::InWholeInput { .. }))
                )
        })
    };
    Ok(missed
        .into_iter()
        .map(|request| &request.detection)
        .filter(|detection| made_without_them(detection))
        .map(|detection| {
            (
                detection.clone(),
                Proof::Confirmed(Confirmation::InWholeInputWithoutStartUpPrograms {
                    object: detection.object(),
                }),
            )
        })
        .collect())
}

fn forgotten_first_parts<'request>(
    requests: &'request [ProofRequest],
    proofs: &BTreeMap<AddedDetection, Proof>,
    reference: &impl ProofReference,
) -> Result<Vec<(&'request AddedDetection, ForgottenFirstPart)>, ProofError> {
    let missed_on_the_input_itself: Vec<&ProofRequest> = requests
        .iter()
        .filter(|request| {
            request.provable_in == ProvableIn::WholeInputOrAlone
                && request.detection.debar_path.0.is_empty()
                && matches!(
                    proofs.get(&request.detection),
                    Some(Proof::NotConfirmed(
                        Unconfirmed::NotReportedInWholeInput { .. }
                    ))
                )
        })
        .collect();
    if missed_on_the_input_itself.is_empty() {
        return Ok(Vec::new());
    }
    let Some(signatures) = reference
        .signatures_if_all_are_extended()
        .map_err(ProofError::Observer)?
    else {
        return Ok(Vec::new());
    };
    let mut forgotten = Vec::new();
    for request in missed_on_the_input_itself {
        let Some(parts) =
            TwoLiteralParts::of_the_one_signature_named(&request.detection.signature, &signatures)
        else {
            continue;
        };
        let content = fs::read(&request.input_file).map_err(|error| ProofError::Gathering {
            path: request.input_file.clone(),
            error,
        })?;
        if let Some(first_part) = parts.forgotten_in(&content) {
            forgotten.push((&request.detection, first_part));
        }
    }
    Ok(forgotten)
}

fn prove_forgotten_first_parts(
    work: &ProofWork,
    forgotten: &[(&AddedDetection, ForgottenFirstPart)],
    whole_inputs: &BTreeMap<Sha256, Report>,
    reference: &impl ProofReference,
) -> Result<BTreeMap<AddedDetection, Proof>, ProofError> {
    let mut copies = BTreeMap::new();
    for (_, first_part) in forgotten {
        for (content, copy) in first_part
            .copies()
            .into_iter()
            .zip(&first_part.copies_with_seven_left)
        {
            copies.insert(content, work.write_copy(content, copy)?);
        }
    }
    let borrowed: BTreeMap<Sha256, &Path> = copies
        .iter()
        .map(|(content, file)| (*content, file.as_path()))
        .collect();
    let scans = work.scan(
        "seven-later-first-parts-left",
        &borrowed,
        |objects, reports| reference.scan_with_limits_raised(objects, reports),
    )?;
    let made_in = |detection: &AddedDetection, copy: &Sha256| {
        scans.get(copy).is_some_and(|scan| {
            let read_as_the_input = whole_inputs
                .get(&detection.input)
                .is_some_and(|input| input.top_level().file_type == scan.top_level().file_type);
            read_as_the_input
                && scan.verdict() != Verdict::Trusted
                && limits_reached(scan).is_none()
                && scan.top_level().detections.contains(&detection.signature)
        })
    };
    Ok(forgotten
        .iter()
        .map(|(detection, first_part)| (*detection, first_part, first_part.copies()))
        .filter(|(detection, _, copies)| copies.iter().all(|copy| made_in(detection, copy)))
        .map(|(detection, first_part, copies)| {
            (
                detection.clone(),
                Proof::Confirmed(Confirmation::InEveryCopyWithSevenLaterFirstPartsLeft {
                    object: detection.object(),
                    copies,
                    first_part_ends_at: first_part.first_part_ends_at,
                    second_part_starts_at: first_part.second_part_starts_at,
                    later_occurrences: first_part.later_occurrences,
                }),
            )
        })
        .collect())
}

enum WholeInputRun {
    Judged(Proof),
    ReachedButNeverScannedForItsType {
        reported: BTreeSet<String>,
    },
    ReachedOnPathUntil {
        deepest: usize,
        reached_elsewhere_without_it: Vec<ReachedElsewhere>,
        beyond_the_reach_reached_elsewhere: BTreeMap<Sha256, Vec<ReachedElsewhere>>,
    },
}

fn judge_in_whole_input(detection: &AddedDetection, whole: &Report) -> WholeInputRun {
    if whole.verdict() == Verdict::Trusted {
        return WholeInputRun::Judged(Proof::NotConfirmed(Unconfirmed::InputTrusted {
            input: detection.input,
        }));
    }
    if let Some(limits) = limits_reached(whole) {
        return WholeInputRun::Judged(Proof::NotConfirmed(Unconfirmed::ProofScanReachedALimit {
            scanned: detection.input,
            limits,
        }));
    }
    let chain = detection.chain();
    let Some(reach) = reach_along(whole, &detection.every_step()) else {
        return WholeInputRun::Judged(Proof::NotConfirmed(Unconfirmed::NoProofScan));
    };
    let object = detection.object();
    if !reach.reaches_the_end {
        return WholeInputRun::ReachedOnPathUntil {
            deepest: reach.deepest,
            reached_elsewhere_without_it: reached_elsewhere_without(
                whole,
                object,
                &detection.signature,
            ),
            beyond_the_reach_reached_elsewhere: chain
                .iter()
                .skip(reach.deepest.saturating_add(1))
                .map(|beyond| (*beyond, reached_anywhere(whole, *beyond)))
                .filter(|(_, elsewhere)| !elsewhere.is_empty())
                .collect(),
        };
    }
    WholeInputRun::Judged(match reach.lacking(&detection.signature) {
        None => Proof::Confirmed(Confirmation::InWholeInput { object }),
        Some(reported) if reach.is_never_scanned_for_its_type() => {
            let scanned_elsewhere = occurrences_where(whole, |occurrence| {
                occurrence.sha256 == object
                    && !is_left_out_for_its_type(occurrence)
                    && !occurrence.detections.contains(&detection.signature)
            });
            if scanned_elsewhere.is_empty() {
                return WholeInputRun::ReachedButNeverScannedForItsType { reported };
            }
            Proof::NotConfirmed(Unconfirmed::ReachedElsewhereWithoutIt {
                object,
                elsewhere: scanned_elsewhere,
            })
        }
        Some(reported) => {
            Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput { object, reported })
        }
    })
}

fn limits_reached(report: &Report) -> Option<BTreeSet<String>> {
    let limits: BTreeSet<String> = report
        .objects()
        .flat_map(|object| object.detections.iter())
        .filter(|name| name.starts_with(LIMIT_REACHED_PREFIX))
        .cloned()
        .collect();
    (!limits.is_empty()).then_some(limits)
}

fn reached_elsewhere_without(
    report: &Report,
    object: Sha256,
    signature: &str,
) -> Vec<ReachedElsewhere> {
    occurrences_where(report, |occurrence| {
        occurrence.sha256 == object && !occurrence.detections.iter().any(|name| name == signature)
    })
}

fn reached_anywhere(report: &Report, object: Sha256) -> Vec<ReachedElsewhere> {
    occurrences_where(report, |occurrence| occurrence.sha256 == object)
}

fn occurrences_where(report: &Report, wanted: impl Fn(&Object) -> bool) -> Vec<ReachedElsewhere> {
    let by_id: BTreeMap<ObjectId, &Object> =
        report.objects().map(|object| (object.id, object)).collect();
    report
        .objects()
        .filter(|occurrence| wanted(occurrence))
        .map(|occurrence| ReachedElsewhere {
            reference_path: reference_path_of(&by_id, occurrence),
            reported: occurrence.detections.iter().cloned().collect(),
        })
        .collect()
}

fn reference_path_of(by_id: &BTreeMap<ObjectId, &Object>, object: &Object) -> ObjectPath {
    let mut path = Vec::new();
    let mut current = object;
    for _ in 0..by_id.len() {
        let Some(parent) = current.parent.and_then(|parent| by_id.get(&parent)) else {
            break;
        };
        path.push(current.sha256);
        current = parent;
    }
    path.reverse();
    ObjectPath(path)
}

struct Reach<'report> {
    deepest: usize,
    reaches_the_end: bool,
    occurrences: Vec<&'report Object>,
}

impl Reach<'_> {
    fn is_never_scanned_for_its_type(&self) -> bool {
        self.occurrences
            .iter()
            .all(|occurrence| is_left_out_for_its_type(occurrence))
    }

    fn lacking(&self, signature: &str) -> Option<BTreeSet<String>> {
        self.occurrences
            .iter()
            .find(|occurrence| !occurrence.detections.iter().any(|name| name == signature))
            .map(|occurrence| occurrence.detections.iter().cloned().collect())
    }
}

fn reach_along<'report>(report: &'report Report, steps: &[Sha256]) -> Option<Reach<'report>> {
    let (top_level, below) = steps.split_first()?;
    if report.top_level().sha256 != *top_level {
        return None;
    }
    let mut reach = Reach {
        deepest: 0,
        reaches_the_end: true,
        occurrences: vec![report.top_level()],
    };
    for (container, step) in steps.iter().zip(below) {
        let deeper: Vec<&Object> = reach
            .occurrences
            .iter()
            .flat_map(|occurrence| report.children_of(occurrence.id))
            .filter(|child| child.sha256 == *step)
            .collect();
        let read_again = container == step;
        if deeper.is_empty() && read_again {
            continue;
        }
        if deeper.is_empty() {
            reach.reaches_the_end = false;
            break;
        }
        reach.occurrences = deeper;
        if !read_again {
            reach.deepest = reach.deepest.saturating_add(1);
        }
    }
    Some(reach)
}

fn is_left_out_for_its_type(object: &Object) -> bool {
    object.file_type.as_deref() == Some(TYPE_NEVER_SCANNED) && object.detections.is_empty()
}

struct AsDataProofs {
    unavailable: BTreeMap<(PathBuf, Sha256), Unconfirmed>,
    probed: BTreeMap<Sha256, Report>,
    context_bound: BTreeSet<String>,
    alone: BTreeMap<Sha256, Report>,
    as_data: BTreeMap<Sha256, Report>,
}

impl AsDataProofs {
    fn gather(
        work: &ProofWork,
        requests: &[&ProofRequest],
        reference: &impl ProofReference,
    ) -> Result<Self, ProofError> {
        let mut proofs = Self {
            unavailable: BTreeMap::new(),
            probed: BTreeMap::new(),
            context_bound: BTreeSet::new(),
            alone: BTreeMap::new(),
            as_data: BTreeMap::new(),
        };
        if requests.is_empty() {
            return Ok(proofs);
        }
        let mut files = BTreeMap::new();
        for request in requests {
            files.insert(request.detection.input, request.input_file.clone());
            for object in &request.detection.debar_path.0 {
                let unavailable = match exported_object(&request.exported_objects, *object)? {
                    Export::Matches(file) => {
                        files.insert(*object, file);
                        continue;
                    }
                    Export::Missing => Unconfirmed::ObjectNotExported { object: *object },
                    Export::Differs(exported) => Unconfirmed::ExportedContentDiffers {
                        object: *object,
                        exported,
                    },
                };
                proofs
                    .unavailable
                    .insert((request.exported_objects.clone(), *object), unavailable);
            }
        }
        let files_of = |wanted: BTreeSet<Sha256>| -> BTreeMap<Sha256, &Path> {
            wanted
                .into_iter()
                .filter_map(|object| Some((object, files.get(&object)?.as_path())))
                .collect()
        };
        let ancestors = files_of(
            requests
                .iter()
                .flat_map(|request| ancestors_of(&request.detection))
                .collect(),
        );
        if !ancestors.is_empty() {
            let probe = work.trust_probe(&ancestors)?;
            proofs.probed = work.scan("trust-above-data", &ancestors, |objects, reports| {
                reference.probe_trust(objects, &probe, reports)
            })?;
        }
        proofs.context_bound = reference
            .context_bound_signatures()
            .map_err(ProofError::Observer)?;
        let below_the_input = files_of(
            requests
                .iter()
                .filter(|request| !ancestors_of(&request.detection).is_empty())
                .map(|request| request.detection.object())
                .collect(),
        );
        proofs.alone = work.scan("alone-by-its-type", &below_the_input, |objects, reports| {
            reference.scan_with_limits_raised(objects, reports)
        })?;
        let objects = files_of(
            requests
                .iter()
                .map(|request| request.detection.object())
                .collect(),
        );
        proofs.as_data = work.scan("as-data", &objects, |objects, reports| {
            reference.scan_as_data(objects, reports)
        })?;
        Ok(proofs)
    }

    fn proof(&self, request: &ProofRequest) -> Proof {
        match self.unconfirmed(request) {
            Err(unconfirmed) => Proof::NotConfirmed(unconfirmed),
            Ok(()) => Proof::Confirmed(Confirmation::ScannedAsData {
                object: request.detection.object(),
            }),
        }
    }

    fn unconfirmed(&self, request: &ProofRequest) -> Result<(), Unconfirmed> {
        let detection = &request.detection;
        let object = detection.object();
        for exported in &detection.debar_path.0 {
            let exported_by_this_input = (request.exported_objects.clone(), *exported);
            if let Some(unavailable) = self.unavailable.get(&exported_by_this_input) {
                return Err(unavailable.clone());
            }
        }
        let ancestors = ancestors_of(detection);
        if !ancestors.is_empty() {
            untrusted(&ancestors, &self.probed)?;
            self.not_bound_to_its_container(object, &detection.signature)?;
            shows(&self.alone, object, Told::Nothing, is_left_out_for_its_type)?;
        }
        shows(&self.as_data, object, Told::ItIsData, |scanned| {
            scanned.file_type.as_deref() == Some(TYPE_OF_DATA)
                && scanned.detections.contains(&detection.signature)
        })
    }

    fn not_bound_to_its_container(
        &self,
        object: Sha256,
        signature: &str,
    ) -> Result<(), Unconfirmed> {
        if self.context_bound.is_empty() {
            return Err(Unconfirmed::ContextBoundSignaturesUnknown);
        }
        if self.context_bound.contains(UNREVIEWED_PROGRAM) {
            return Err(Unconfirmed::ContextBoundSignaturesUnreviewed);
        }
        if self.context_bound.contains(signature) {
            return Err(Unconfirmed::NeedsItsContext {
                object,
                signature: signature.to_owned(),
            });
        }
        Ok(())
    }
}

fn shows(
    scans: &BTreeMap<Sha256, Report>,
    object: Sha256,
    told: Told,
    its_type_kept_the_detection_back: impl Fn(&Object) -> bool,
) -> Result<(), Unconfirmed> {
    let report = scans.get(&object).ok_or(Unconfirmed::NoProofScan)?;
    finished_untrusted(object, report)?;
    let scanned = report.top_level();
    if its_type_kept_the_detection_back(scanned) {
        Ok(())
    } else {
        Err(Unconfirmed::NotKeptBackByItsType {
            object,
            alone: ScannedAlone {
                told,
                file_type: scanned.file_type.clone(),
                reported: scanned.detections.iter().cloned().collect(),
            },
        })
    }
}

fn finished_untrusted(object: Sha256, report: &Report) -> Result<(), Unconfirmed> {
    if report.verdict() == Verdict::Trusted {
        return Err(Unconfirmed::ObjectTrusted { object });
    }
    limits_reached(report).map_or(Ok(()), |limits| {
        Err(Unconfirmed::ProofScanReachedALimit {
            scanned: object,
            limits,
        })
    })
}

fn ancestors_of(detection: &AddedDetection) -> Vec<Sha256> {
    let mut chain = detection.chain();
    chain.pop();
    chain
}

struct LoneRequest<'request> {
    request: &'request ProofRequest,
    whole_input_run: &'request Report,
    deepest_reached: usize,
    reached_elsewhere_without_it: Vec<ReachedElsewhere>,
    beyond_the_reach_reached_elsewhere: BTreeMap<Sha256, Vec<ReachedElsewhere>>,
}

impl LoneRequest<'_> {
    fn chain(&self) -> Vec<Sha256> {
        self.request.detection.chain()
    }
}

enum Export {
    Matches(PathBuf),
    Missing,
    Differs(Sha256),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ProgramAndItsInstaller {
    program: Sha256,
    installer: Sha256,
}

struct LoneProofs {
    exports: BTreeMap<(PathBuf, Sha256), Export>,
    shown_in_input: BTreeMap<Sha256, PathBuf>,
    extracted: BTreeMap<Sha256, BTreeMap<Extractor, BTreeSet<Sha256>>>,
    written_by_the_installer_in: BTreeMap<ProgramAndItsInstaller, BTreeSet<Sha256>>,
    opened: BTreeMap<Sha256, BTreeSet<Extractor>>,
    stopped: BTreeMap<Sha256, BTreeSet<Extractor>>,
    probed: BTreeMap<Sha256, Report>,
    context_bound: BTreeSet<String>,
    alone: BTreeMap<Sha256, Report>,
}

impl LoneProofs {
    fn gather(
        work: &ProofWork,
        requests: &[LoneRequest<'_>],
        reference: &impl ProofReference,
    ) -> Result<Self, ProofError> {
        let mut lone = Self {
            exports: BTreeMap::new(),
            shown_in_input: BTreeMap::new(),
            extracted: BTreeMap::new(),
            written_by_the_installer_in: BTreeMap::new(),
            opened: BTreeMap::new(),
            stopped: BTreeMap::new(),
            probed: BTreeMap::new(),
            context_bound: BTreeSet::new(),
            alone: BTreeMap::new(),
        };
        if requests.is_empty() {
            return Ok(lone);
        }
        for unreached in requests {
            let request = unreached.request;
            lone.shown_in_input
                .insert(request.detection.input, request.input_file.clone());
            for object in &request.detection.debar_path.0 {
                let exported_by_this_input = (request.exported_objects.clone(), *object);
                if let Entry::Vacant(unread) = lone.exports.entry(exported_by_this_input) {
                    unread.insert(exported_object(&request.exported_objects, *object)?);
                }
            }
        }
        lone.extract_link_by_link(work, requests, reference)?;
        lone.context_bound = reference
            .context_bound_signatures()
            .map_err(ProofError::Observer)?;
        let mut to_probe = BTreeMap::new();
        let mut to_scan = BTreeMap::new();
        for unreached in requests {
            let chain = unreached.chain();
            let shown = lone.shown_prefix(unreached);
            for object in chain.iter().take(shown.min(chain.len().saturating_sub(1))) {
                if let Some(file) = lone.shown_in_input.get(object) {
                    to_probe.insert(*object, file.clone());
                }
            }
            for object in chain.iter().take(shown).skip(1) {
                if let Some(file) = lone.shown_in_input.get(object) {
                    to_scan.insert(*object, file.clone());
                }
            }
        }
        let borrowed: BTreeMap<Sha256, &Path> = to_probe
            .iter()
            .map(|(object, file)| (*object, file.as_path()))
            .collect();
        if !borrowed.is_empty() {
            let probe = work.trust_probe(&borrowed)?;
            lone.probed = work.scan("trust", &borrowed, |objects, reports| {
                reference.probe_trust(objects, &probe, reports)
            })?;
        }
        let borrowed: BTreeMap<Sha256, &Path> = to_scan
            .iter()
            .map(|(object, file)| (*object, file.as_path()))
            .collect();
        lone.alone = work.scan("alone", &borrowed, |objects, reports| {
            reference.scan_with_limits_raised(objects, reports)
        })?;
        Ok(lone)
    }

    fn extract_link_by_link(
        &mut self,
        work: &ProofWork,
        requests: &[LoneRequest<'_>],
        reference: &impl ProofReference,
    ) -> Result<(), ProofError> {
        for round in 0.. {
            let mut containers = BTreeMap::new();
            for unreached in requests {
                let chain = unreached.chain();
                let shown = self.shown_prefix(unreached);
                let containers_on_the_path = shown.min(chain.len().saturating_sub(1));
                for container in chain
                    .iter()
                    .take(containers_on_the_path)
                    .chain(self.packed_data_detected(&chain))
                {
                    if self.extracted.contains_key(container) {
                        continue;
                    }
                    if let Some(file) = self.shown_in_input.get(container) {
                        containers.insert(*container, file.clone());
                    }
                }
            }
            if containers.is_empty() && !self.take_reached_objects_from_exports(requests) {
                break;
            }
            if containers.is_empty() {
                continue;
            }
            let extracted = work.extract(round, &containers, |objects, extracted| {
                reference.extract_independently(objects, extracted)
            })?;
            for container in containers.keys() {
                self.extracted.insert(*container, BTreeMap::new());
            }
            for (container, directory) in extracted {
                if !extraction_finished(&directory)? {
                    return Err(ProofError::ExtractionUnfinished { directory });
                }
                let mut by_extractor = BTreeMap::new();
                let mut opened = BTreeSet::new();
                let mut stopped = BTreeSet::new();
                for extractor in Extractor::ALL {
                    if opened_by(&directory, extractor)? {
                        opened.insert(extractor);
                    }
                    if stopped_by_a_limit(&directory, extractor)? {
                        stopped.insert(extractor);
                    }
                    let members = members_found(&containers, container, &directory, extractor)?;
                    if extractor == Extractor::NsisUninstallers {
                        self.credit_uninstallers_to_their_installers(container, &members);
                    } else {
                        by_extractor.insert(extractor, members.keys().copied().collect());
                    }
                    for (member, file) in members {
                        self.shown_in_input.entry(member).or_insert(file);
                    }
                }
                self.extracted.insert(container, by_extractor);
                self.opened.insert(container, opened);
                self.stopped.insert(container, stopped);
            }
        }
        Ok(())
    }

    fn credit_uninstallers_to_their_installers(
        &mut self,
        program: Sha256,
        uninstallers: &BTreeMap<Sha256, PathBuf>,
    ) {
        for (uninstaller, file) in uninstallers {
            let Some(installer) = file
                .parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                .and_then(|name| name.parse().ok())
            else {
                continue;
            };
            self.written_by_the_installer_in
                .entry(ProgramAndItsInstaller { program, installer })
                .or_default()
                .insert(*uninstaller);
        }
    }

    fn extractors_finding(&self, chain: &[Sha256], position: usize) -> BTreeSet<Extractor> {
        let at_step = |steps_out: usize| {
            position
                .checked_sub(steps_out)
                .and_then(|place| chain.get(place))
        };
        let (Some(object), Some(container)) = (at_step(0), at_step(1)) else {
            return BTreeSet::new();
        };
        let mut found: BTreeSet<Extractor> = self
            .extracted
            .get(container)
            .into_iter()
            .flatten()
            .filter(|(_, members)| members.contains(object))
            .map(|(extractor, _)| *extractor)
            .collect();
        let written_by_the_container = at_step(2)
            .and_then(|program| {
                self.written_by_the_installer_in
                    .get(&ProgramAndItsInstaller {
                        program: *program,
                        installer: *container,
                    })
            })
            .is_some_and(|uninstallers| uninstallers.contains(object));
        if written_by_the_container {
            found.insert(Extractor::NsisUninstallers);
        }
        found
    }

    fn take_reached_objects_from_exports(&mut self, requests: &[LoneRequest<'_>]) -> bool {
        let mut taken = false;
        for unreached in requests {
            for object in unreached
                .chain()
                .iter()
                .take(unreached.deepest_reached.saturating_add(1))
            {
                if self.shown_in_input.contains_key(object) {
                    continue;
                }
                let exported_by_this_input = (unreached.request.exported_objects.clone(), *object);
                if let Some(Export::Matches(file)) = self.exports.get(&exported_by_this_input) {
                    self.shown_in_input.insert(*object, file.clone());
                    taken = true;
                }
            }
        }
        taken
    }

    fn packed_data_detected<'chain>(&self, chain: &'chain [Sha256]) -> Option<&'chain Sha256> {
        let (detected, containers) = chain.split_last()?;
        self.extracted
            .get(containers.last()?)?
            .get(&Extractor::ZipDataProgramsExtract)?
            .contains(detected)
            .then_some(detected)
    }

    fn shown_prefix(&self, unreached: &LoneRequest<'_>) -> usize {
        let chain = unreached.chain();
        (0..chain.len())
            .take_while(|position| self.is_shown_at(unreached, &chain, *position))
            .count()
    }

    fn is_shown_at(&self, unreached: &LoneRequest<'_>, chain: &[Sha256], position: usize) -> bool {
        let Some(object) = chain.get(position) else {
            return false;
        };
        if !self.shown_in_input.contains_key(object) {
            return false;
        }
        if position <= unreached.deepest_reached {
            return true;
        }
        !self.extractors_finding(chain, position).is_empty()
    }

    fn links(&self, unreached: &LoneRequest<'_>) -> Result<Vec<ExtractedLink>, Unconfirmed> {
        let found = self.extracted_links(unreached);
        let verified: &[ExtractedLink] = match &found {
            Ok(links)
            | Err(Unconfirmed::NotIndependentlyExtracted {
                verified_links: links,
                ..
            }) => links,
            Err(_) => &[],
        };
        Self::no_link_reached_elsewhere(unreached, verified)?;
        self.no_packed_data_unpacked_elsewhere(unreached, verified)?;
        found
    }

    fn extracted_links(
        &self,
        unreached: &LoneRequest<'_>,
    ) -> Result<Vec<ExtractedLink>, Unconfirmed> {
        let chain = unreached.chain();
        let paths = unreached
            .request
            .detection
            .path_to_each_object_of_the_chain();
        let mut links = Vec::new();
        for (position, (link, debar_path)) in chain
            .windows(2)
            .zip(paths.into_iter().skip(1))
            .enumerate()
            .skip(unreached.deepest_reached)
        {
            let (Some(container), Some(object)) = (link.first(), link.get(1)) else {
                break;
            };
            if !self.extracted.contains_key(container) {
                return Err(Unconfirmed::ObjectNotExported { object: *container });
            }
            let extractors: BTreeSet<Extractor> = self
                .extractors_finding(&chain, position.saturating_add(1))
                .into_iter()
                .filter(|extractor| extractor.counts_directly_below(links.last()))
                .collect();
            if extractors.is_empty() {
                let by_one_that_speaks_here = |marked: &BTreeMap<Sha256, BTreeSet<Extractor>>| {
                    marked.get(container).is_some_and(|extractors| {
                        extractors
                            .iter()
                            .any(|extractor| extractor.says_something_of(links.last()))
                    })
                };
                return Err(if by_one_that_speaks_here(&self.stopped) {
                    Unconfirmed::ExtractionStopped {
                        container: *container,
                        object: *object,
                    }
                } else if by_one_that_speaks_here(&self.opened) {
                    Unconfirmed::NotAmongExtractedMembers {
                        container: *container,
                        object: *object,
                    }
                } else {
                    Unconfirmed::NotIndependentlyExtracted {
                        container: *container,
                        object: *object,
                        verified_links: links,
                    }
                });
            }
            links.push(ExtractedLink {
                debar_path,
                extractors,
            });
        }
        Ok(links)
    }

    fn no_link_reached_elsewhere(
        unreached: &LoneRequest<'_>,
        links: &[ExtractedLink],
    ) -> Result<(), Unconfirmed> {
        let detected = unreached.request.detection.object();
        let mut below_content_the_reference_never_reads = false;
        let mut below_what_it_reads_nowhere_even_in_an_uninstaller = false;
        let mut below_an_uninstaller = false;
        let mut must_be_unreached = Vec::new();
        for link in links {
            below_content_the_reference_never_reads |= link
                .extractors
                .iter()
                .any(|extractor| extractor.finds_content_the_reference_never_reads());
            below_what_it_reads_nowhere_even_in_an_uninstaller |=
                FINDS_WHAT_THE_REFERENCE_READS_NOWHERE_EVEN_IN_AN_UNINSTALLER
                    .iter()
                    .any(|extractor| link.extractors.contains(extractor));
            if let Some(object) = link.debar_path.0.last()
                && (*object != detected || below_content_the_reference_never_reads)
                && (!below_an_uninstaller || below_what_it_reads_nowhere_even_in_an_uninstaller)
            {
                must_be_unreached.push(*object);
            }
            below_an_uninstaller |= link.extractors.contains(&Extractor::NsisUninstallers);
        }
        if below_content_the_reference_never_reads {
            must_be_unreached.extend(
                unreached.chain().iter().skip(
                    unreached
                        .deepest_reached
                        .saturating_add(1)
                        .saturating_add(links.len()),
                ),
            );
        }
        must_be_unreached.iter().try_for_each(|object| {
            unreached
                .beyond_the_reach_reached_elsewhere
                .get(object)
                .map_or(Ok(()), |elsewhere| {
                    Err(Unconfirmed::LinkReachedElsewhere {
                        object: *object,
                        elsewhere: elsewhere.clone(),
                    })
                })
        })
    }

    fn no_packed_data_unpacked_elsewhere(
        &self,
        unreached: &LoneRequest<'_>,
        links: &[ExtractedLink],
    ) -> Result<(), Unconfirmed> {
        let packed = links
            .iter()
            .filter(|link| link.extractors.contains(&Extractor::ZipDataProgramsExtract))
            .filter_map(|link| link.debar_path.0.last());
        for packed_data in packed {
            let contents = self
                .extracted
                .get(packed_data)
                .and_then(|by_extractor| by_extractor.get(&Extractor::ZipPackedData))
                .filter(|contents| !contents.is_empty())
                .ok_or(Unconfirmed::ContentOfPackedDataUnknown {
                    packed_data: *packed_data,
                })?;
            for content in contents {
                let elsewhere = reached_anywhere(unreached.whole_input_run, *content);
                if !elsewhere.is_empty() {
                    return Err(Unconfirmed::LinkReachedElsewhere {
                        object: *content,
                        elsewhere,
                    });
                }
            }
        }
        Ok(())
    }

    fn is_bound_to_context(&self, signature: &str) -> bool {
        self.context_bound.contains(signature)
    }

    fn proof(&self, unreached: &LoneRequest<'_>) -> Proof {
        match self.unconfirmed(unreached) {
            Err(unconfirmed) => Proof::NotConfirmed(unconfirmed),
            Ok(confirmation) => Proof::Confirmed(confirmation),
        }
    }

    fn unconfirmed(&self, unreached: &LoneRequest<'_>) -> Result<Confirmation, Unconfirmed> {
        let detection = &unreached.request.detection;
        let object = detection.object();
        let chain = detection.chain();
        self.exports_agree(unreached.request)?;
        let shown = self.shown_prefix(unreached);
        if shown <= unreached.deepest_reached {
            return Err(Unconfirmed::ObjectNotExported {
                object: chain.get(shown).copied().unwrap_or(object),
            });
        }
        let ancestors = chain
            .get(..shown.min(chain.len().saturating_sub(1)))
            .unwrap_or_default();
        untrusted(ancestors, &self.probed)?;
        if self.context_bound.is_empty() {
            return Err(Unconfirmed::ContextBoundSignaturesUnknown);
        }
        if self.context_bound.contains(UNREVIEWED_PROGRAM) {
            return Err(Unconfirmed::ContextBoundSignaturesUnreviewed);
        }
        let bound_to_context = self.is_bound_to_context(&detection.signature);
        let confirmed_in = self.scanned_alone(&chain, shown, detection, bound_to_context)?;
        let elsewhere = &unreached.reached_elsewhere_without_it;
        let contradicted_elsewhere = Unconfirmed::ReachedElsewhereWithoutIt {
            object,
            elsewhere: elsewhere.clone(),
        };
        if !elsewhere.is_empty() && !bound_to_context {
            return Err(contradicted_elsewhere);
        }
        let links = match self.links(unreached) {
            Ok(links) => links,
            Err(reached @ Unconfirmed::LinkReachedElsewhere { .. }) => return Err(reached),
            Err(_) if !elsewhere.is_empty() => return Err(contradicted_elsewhere),
            Err(unconfirmed) => return Err(unconfirmed),
        };
        match confirmed_in {
            Some(scanned_in) => Ok(Confirmation::ExtractedAndScanned {
                object,
                scanned_in,
                links,
                reached_elsewhere_without_it: elsewhere.clone(),
            }),
            None => Err(Unconfirmed::NeedsItsContext {
                object,
                signature: detection.signature.clone(),
            }),
        }
    }

    fn scanned_alone(
        &self,
        chain: &[Sha256],
        shown: usize,
        detection: &AddedDetection,
        bound_to_context: bool,
    ) -> Result<Option<Sha256>, Unconfirmed> {
        let object = detection.object();
        let steps = detection.steps_from_each_object_of_the_chain();
        let scans: Vec<(&[Sha256], &Report)> = (1..shown.min(chain.len()))
            .rev()
            .map(|position| {
                let from_scanned = steps.get(position).map_or(&[][..], Vec::as_slice);
                from_scanned
                    .first()
                    .and_then(|scanned| self.alone.get(scanned))
                    .map(|report| (from_scanned, report))
                    .ok_or(Unconfirmed::NoProofScan)
            })
            .collect::<Result<_, _>>()?;
        for (from_scanned, report) in &scans {
            let scanned = from_scanned.first().copied().unwrap_or(object);
            if report.verdict() == Verdict::Trusted {
                return Err(if scanned == object {
                    Unconfirmed::ObjectTrusted { object }
                } else {
                    Unconfirmed::AncestorTrusted { ancestor: scanned }
                });
            }
            if let Some(limits) = limits_reached(report) {
                return Err(Unconfirmed::ProofScanReachedALimit { scanned, limits });
            }
        }
        let mut confirmed_in = None;
        for (from_scanned, report) in &scans {
            let scanned_in = from_scanned.first().copied().unwrap_or(object);
            if bound_to_context && scanned_in == object {
                continue;
            }
            let Some(reach) = reach_along(report, from_scanned) else {
                continue;
            };
            if !reach.reaches_the_end {
                continue;
            }
            if let Some(reported) = reach.lacking(&detection.signature) {
                return Err(if scanned_in == object {
                    Unconfirmed::NotReportedAlone { object, reported }
                } else {
                    Unconfirmed::NotReportedInContext {
                        object,
                        scanned_in,
                        reported,
                    }
                });
            }
            confirmed_in.get_or_insert(scanned_in);
        }
        Ok(confirmed_in)
    }

    fn exports_agree(&self, request: &ProofRequest) -> Result<(), Unconfirmed> {
        for object in &request.detection.debar_path.0 {
            let exported_by_this_input = (request.exported_objects.clone(), *object);
            if let Some(Export::Differs(exported)) = self.exports.get(&exported_by_this_input) {
                return Err(Unconfirmed::ExportedContentDiffers {
                    object: *object,
                    exported: *exported,
                });
            }
        }
        Ok(())
    }
}

fn untrusted(ancestors: &[Sha256], probed: &BTreeMap<Sha256, Report>) -> Result<(), Unconfirmed> {
    for ancestor in ancestors {
        let probed = probed.get(ancestor).ok_or(Unconfirmed::TrustNotShown {
            ancestor: *ancestor,
        })?;
        if probed.verdict() == Verdict::Trusted {
            return Err(Unconfirmed::AncestorTrusted {
                ancestor: *ancestor,
            });
        }
        if let Some(limits) = limits_reached(probed) {
            return Err(Unconfirmed::ProofScanReachedALimit {
                scanned: *ancestor,
                limits,
            });
        }
        let probe_alerted = probed
            .top_level()
            .detections
            .iter()
            .any(|name| name.starts_with(TRUST_PROBE_SIGNATURE));
        if !probe_alerted {
            return Err(Unconfirmed::TrustNotShown {
                ancestor: *ancestor,
            });
        }
    }
    Ok(())
}

fn exported_object(exported_objects: &Path, object: Sha256) -> Result<Export, ProofError> {
    let path = exported_objects.join(object.to_string());
    let exported = match File::open(&path) {
        Ok(file) => content_of(file).map_err(|error| ProofError::Gathering {
            path: path.clone(),
            error,
        })?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Export::Missing),
        Err(error) => return Err(ProofError::Gathering { path, error }),
    };
    if exported == object {
        Ok(Export::Matches(path))
    } else {
        Ok(Export::Differs(exported))
    }
}

fn content_of(file: File) -> io::Result<Sha256> {
    let mut hasher = Sha256Hasher::new();
    io::copy(&mut BufReader::new(file), &mut hasher)?;
    Ok(Sha256::from_digest(hasher.finalize().into()))
}

fn opened_by(extracted: &Path, extractor: Extractor) -> Result<bool, ProofError> {
    for suffix in [OPENED_SUFFIX, REFUSED_MEMBERS_SUFFIX] {
        if marker_present(&extracted.join(format!("{}{suffix}", extractor.name())))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn stopped_by_a_limit(extracted: &Path, extractor: Extractor) -> Result<bool, ProofError> {
    marker_present(&extracted.join(format!("{}{STOPPED_SUFFIX}", extractor.name())))
}

fn extraction_finished(extracted: &Path) -> Result<bool, ProofError> {
    marker_present(&extracted.join(EXTRACTION_FINISHED))
}

fn marker_present(marker: &Path) -> Result<bool, ProofError> {
    marker.try_exists().map_err(|error| ProofError::Gathering {
        path: marker.to_owned(),
        error,
    })
}

fn members_found(
    containers: &BTreeMap<Sha256, PathBuf>,
    container: Sha256,
    extracted: &Path,
    extractor: Extractor,
) -> Result<BTreeMap<Sha256, PathBuf>, ProofError> {
    let members = contents_under(&extracted.join(extractor.name()))?;
    match containers.get(&container) {
        Some(message) if extractor == Extractor::MailParts => {
            without_text_as_written(message, members)
        }
        _ => Ok(members),
    }
}

fn without_text_as_written(
    message: &Path,
    mut members: BTreeMap<Sha256, PathBuf>,
) -> Result<BTreeMap<Sha256, PathBuf>, ProofError> {
    if members.is_empty() {
        return Ok(members);
    }
    let content = fs::read(message).map_err(|error| ProofError::Gathering {
        path: message.to_owned(),
        error,
    })?;
    if states_a_boundary_that_delimits_nothing(&content) {
        return Ok(BTreeMap::new());
    }
    let mut as_written = Vec::new();
    for (member, path) in &members {
        if is_text_as_written(&content, path).map_err(|error| ProofError::Gathering {
            path: path.clone(),
            error,
        })? {
            as_written.push(*member);
        }
    }
    for member in as_written {
        members.remove(&member);
    }
    Ok(members)
}

fn contents_under(directory: &Path) -> Result<BTreeMap<Sha256, PathBuf>, ProofError> {
    let mut contents = BTreeMap::new();
    let unreadable = |error| ProofError::Gathering {
        path: directory.to_owned(),
        error,
    };
    match fs::symlink_metadata(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(contents),
        Err(error) => return Err(unreadable(error)),
        Ok(metadata) if !metadata.is_dir() => {
            return Err(unreadable(io::Error::new(
                io::ErrorKind::InvalidData,
                "an extractor's output is not a directory",
            )));
        }
        Ok(_) => {}
    }
    let found = match Inputs::find(directory) {
        Ok(found) => found,
        Err(InputsError::NoFiles { .. }) => return Ok(contents),
        Err(error) => return Err(ProofError::Inputs(error)),
    };
    for relative in found.relative_paths() {
        let path = found.root().join(relative);
        let file = File::open(&path).map_err(|error| ProofError::Gathering {
            path: path.clone(),
            error,
        })?;
        let content = content_of(file).map_err(|error| ProofError::Gathering {
            path: path.clone(),
            error,
        })?;
        contents.insert(content, path);
    }
    Ok(contents)
}

struct ProofWork {
    root: PathBuf,
}

impl ProofWork {
    fn prepare(root: &Path) -> Result<Self, ProofError> {
        let failed = |error| ProofError::Gathering {
            path: root.to_owned(),
            error,
        };
        if root.exists() {
            fs::remove_dir_all(root).map_err(failed)?;
        }
        fs::create_dir_all(root).map_err(failed)?;
        Ok(Self {
            root: root.to_owned(),
        })
    }

    fn gather(&self, name: &str, files: &BTreeMap<Sha256, &Path>) -> Result<PathBuf, ProofError> {
        let gathered = self.root.join(name).join("objects");
        let failed = |path: &Path| {
            let path = path.to_owned();
            move |error| ProofError::Gathering { path, error }
        };
        fs::create_dir_all(&gathered).map_err(failed(&gathered))?;
        for (object, file) in files {
            let destination = gathered.join(object.to_string());
            fs::copy(file, &destination).map_err(failed(&destination))?;
        }
        Ok(gathered)
    }

    fn write_copy(&self, copy: Sha256, content: &[u8]) -> Result<PathBuf, ProofError> {
        let directory = self.root.join("copies");
        let file = directory.join(copy.to_string());
        fs::create_dir_all(&directory)
            .and_then(|()| fs::write(&file, content))
            .map_err(|error| ProofError::Gathering {
                path: file.clone(),
                error,
            })?;
        Ok(file)
    }

    fn scan(
        &self,
        name: &str,
        files: &BTreeMap<Sha256, &Path>,
        scan: impl FnOnce(&Inputs, &Path) -> Result<Vec<PathBuf>, ObserverError>,
    ) -> Result<BTreeMap<Sha256, Report>, ProofError> {
        self.scan_if_it_applies(name, files, |objects, reports| {
            scan(objects, reports).map(Some)
        })
        .map(Option::unwrap_or_default)
    }

    fn scan_if_it_applies(
        &self,
        name: &str,
        files: &BTreeMap<Sha256, &Path>,
        scan: impl FnOnce(&Inputs, &Path) -> Result<Option<Vec<PathBuf>>, ObserverError>,
    ) -> Result<Option<BTreeMap<Sha256, Report>>, ProofError> {
        if files.is_empty() {
            return Ok(Some(BTreeMap::new()));
        }
        let gathered = self.gather(name, files)?;
        let reports = self.root.join(name).join("reports");
        fs::create_dir_all(&reports).map_err(|error| ProofError::Gathering {
            path: reports.clone(),
            error,
        })?;
        let objects = Inputs::find(&gathered).map_err(ProofError::Inputs)?;
        let Some(written) = scan(&objects, &reports).map_err(ProofError::Observer)? else {
            return Ok(None);
        };
        let mut by_object = BTreeMap::new();
        for report_path in written {
            let report = read_report(&report_path)?;
            by_object.insert(report.top_level().sha256, report);
        }
        for object in files.keys() {
            if !by_object.contains_key(object) {
                return Err(ProofError::ReportMissing { object: *object });
            }
        }
        Ok(Some(by_object))
    }

    fn trust_probe(&self, files: &BTreeMap<Sha256, &Path>) -> Result<PathBuf, ProofError> {
        let directory = self.root.join("trust-probe");
        let probe = directory.join("trust-probe.hsb");
        let failed = |path: &Path| {
            let path = path.to_owned();
            move |error| ProofError::Gathering { path, error }
        };
        fs::create_dir_all(&directory).map_err(failed(&directory))?;
        let mut lines = Vec::new();
        for (object, file) in files {
            let size = fs::metadata(file).map_err(failed(file))?.len();
            lines.push(format!("{object}:{size}:{TRUST_PROBE_SIGNATURE}\n"));
        }
        fs::write(&probe, lines.concat()).map_err(failed(&probe))?;
        Ok(probe)
    }

    fn extract(
        &self,
        round: usize,
        files: &BTreeMap<Sha256, PathBuf>,
        extract: impl FnOnce(&Inputs, &Path) -> Result<Vec<PathBuf>, ObserverError>,
    ) -> Result<Vec<(Sha256, PathBuf)>, ProofError> {
        if files.is_empty() {
            return Ok(Vec::new());
        }
        let borrowed: BTreeMap<Sha256, &Path> = files
            .iter()
            .map(|(object, file)| (*object, file.as_path()))
            .collect();
        let name = format!("extraction-{round}");
        let gathered = self.gather(&name, &borrowed)?;
        let extracted = self.root.join(&name).join("extracted");
        fs::create_dir_all(&extracted).map_err(|error| ProofError::Gathering {
            path: extracted.clone(),
            error,
        })?;
        let objects = Inputs::find(&gathered).map_err(ProofError::Inputs)?;
        let directories = extract(&objects, &extracted).map_err(ProofError::Observer)?;
        Ok(objects
            .relative_paths()
            .iter()
            .zip(directories)
            .filter_map(|(relative, directory)| {
                let object = relative.to_str()?.parse::<Sha256>().ok()?;
                Some((object, directory))
            })
            .collect())
    }
}

fn read_report(path: &Path) -> Result<Report, ProofError> {
    let failed = |error| ProofError::Report {
        path: path.to_owned(),
        error,
    };
    let file = File::open(path).map_err(|error| failed(ReportError::Io(error)))?;
    Report::read(BufReader::new(file)).map_err(failed)
}

impl Proofs {
    #[must_use]
    pub fn of(&self, detection: &AddedDetection) -> Proof {
        self.detections
            .get(detection)
            .cloned()
            .unwrap_or(Proof::NotConfirmed(Unconfirmed::NoProofScan))
    }

    #[must_use]
    pub fn with_objects_found(mut self, found: BTreeSet<FoundObject>) -> Self {
        self.objects_found = found;
        self
    }

    #[must_use]
    pub fn finds(&self, object: &FoundObject) -> bool {
        self.objects_found.contains(object)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.detections.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.detections.is_empty()
    }
}

impl FromIterator<(AddedDetection, Proof)> for Proofs {
    fn from_iter<Pairs: IntoIterator<Item = (AddedDetection, Proof)>>(pairs: Pairs) -> Self {
        Self {
            detections: pairs.into_iter().collect(),
            objects_found: BTreeSet::new(),
        }
    }
}

impl Extend<(AddedDetection, Proof)> for Proofs {
    fn extend<Pairs: IntoIterator<Item = (AddedDetection, Proof)>>(&mut self, pairs: Pairs) {
        self.detections.extend(pairs);
    }
}

fn names_text(names: &BTreeSet<String>) -> String {
    if names.is_empty() {
        "nothing".to_owned()
    } else {
        names
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn elsewhere_text(elsewhere: &[ReachedElsewhere]) -> String {
    elsewhere
        .iter()
        .map(|occurrence| {
            format!(
                "at {} it reported {}",
                occurrence.reference_path,
                names_text(&occurrence.reported)
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

impl fmt::Display for Confirmation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InWholeInput { object } => write!(
                formatter,
                "the reference makes the same detection on the object {} in its own run over the whole input, with its limits raised",
                short_hash(object)
            ),
            Self::ScannedAsData { object } => write!(
                formatter,
                "the reference reaches the object {}, types it as never scanned and reports nothing on it, there and alone, trusts neither it nor anything it lies in, and makes the same detection on it alone when told it is binary data",
                short_hash(object)
            ),
            Self::InWholeInputWithoutStartUpPrograms { object } => write!(
                formatter,
                "the reference reaches the object {} and misses the detection while its databases hold a program that runs as they load, and makes the same detection on it, in the same scan of the whole input, once that program alone is taken out of them",
                short_hash(object)
            ),
            Self::ExtractedAndScanned {
                object,
                scanned_in,
                links,
                reached_elsewhere_without_it,
            } => {
                let found_by: Vec<String> = links
                    .iter()
                    .map(|link| {
                        let extractors: Vec<&str> = link
                            .extractors
                            .iter()
                            .map(|extractor| extractor.name())
                            .collect();
                        format!("{} by {}", link.debar_path, extractors.join(" and "))
                    })
                    .collect();
                write!(
                    formatter,
                    "independent extractors find the object {} in the input link by link ({}), no ancestor is trusted, and the reference makes the same detection on it ",
                    short_hash(object),
                    found_by.join("; ")
                )?;
                if object == scanned_in {
                    formatter.write_str("scanned alone")?;
                } else {
                    write!(
                        formatter,
                        "inside its ancestor {} scanned alone",
                        short_hash(scanned_in)
                    )?;
                }
                if !reached_elsewhere_without_it.is_empty() {
                    write!(
                        formatter,
                        "; the signature is bound to its container, and the run over the whole input reached the same content elsewhere without it ({})",
                        elsewhere_text(reached_elsewhere_without_it)
                    )?;
                }
                Ok(())
            }
            Self::InEveryCopyWithSevenLaterFirstPartsLeft {
                object,
                copies,
                first_part_ends_at,
                second_part_starts_at,
                later_occurrences,
            } => write!(
                formatter,
                "the signature's two parts lie in the object {} at a distance it allows, the first ending at byte {first_part_ends_at} and the second starting at byte {second_part_starts_at}, and the reference, which misses them behind {later_occurrences} later occurrences of the first part too close to the second, makes the same detection in each of {} copies that leave seven of those in a row and blank the rest ({})",
                short_hash(object),
                copies.len(),
                copies.iter().map(short_hash).collect::<Vec<_>>().join(", ")
            ),
        }
    }
}

const WITHOUT_THE_DETECTION: &str = "without making the detection";
const SO_THE_REFERENCE_READS_IT: &str = "so nothing shows it is content the reference never reads";

fn reached_elsewhere(
    formatter: &mut fmt::Formatter<'_>,
    object: &Sha256,
    elsewhere: &[ReachedElsewhere],
    so: &str,
) -> fmt::Result {
    write!(
        formatter,
        "the reference never reaches the object {} on Debar's path, but its run over the whole input reaches the same content elsewhere ({}), {so}",
        short_hash(object),
        elsewhere_text(elsewhere)
    )
}

fn write_proof_scan_reached_a_limit(
    formatter: &mut fmt::Formatter<'_>,
    scanned: &Sha256,
    limits: &BTreeSet<String>,
) -> fmt::Result {
    write!(
        formatter,
        "the reference's proof scan of {} reached a limit ({}), so it did not finish and proves nothing",
        short_hash(scanned),
        names_text(limits)
    )
}

fn write_content_of_packed_data_unknown(
    formatter: &mut fmt::Formatter<'_>,
    packed_data: &Sha256,
) -> fmt::Result {
    write!(
        formatter,
        "no independent extractor said what the packed data {} holds, so whether the reference reaches that content elsewhere in the input is unknown",
        short_hash(packed_data)
    )
}

impl fmt::Display for Unconfirmed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoProofScan => formatter.write_str(
                "no proof was made: the reference never ran over the input with its limits raised",
            ),
            Self::ProofScanCannotShowItFinished => formatter.write_str(
                "no proof was made: a raw-only scan raises no alert when it reaches a limit, so a proof scan with the run's raw-only setting cannot show that it finished",
            ),
            Self::ProofScanReachedALimit { scanned, limits } => {
                write_proof_scan_reached_a_limit(formatter, scanned, limits)
            }
            Self::ReachedElsewhereWithoutIt { object, elsewhere } => {
                reached_elsewhere(formatter, object, elsewhere, WITHOUT_THE_DETECTION)
            }
            Self::LinkReachedElsewhere { object, elsewhere } => {
                reached_elsewhere(formatter, object, elsewhere, SO_THE_REFERENCE_READS_IT)
            }
            Self::ContentOfPackedDataUnknown { packed_data } => {
                write_content_of_packed_data_unknown(formatter, packed_data)
            }
            Self::ObjectTrusted { object } => write!(
                formatter,
                "the reference trusts the object {} scanned alone, so it reports nothing on it",
                short_hash(object)
            ),
            Self::InputTrusted { input } => write!(
                formatter,
                "the reference trusts the input {}, so it reports nothing in it",
                short_hash(input)
            ),
            Self::NotReportedInWholeInput { object, reported } => write!(
                formatter,
                "the reference reached the object {} in its run over the whole input with its limits raised and reported {} on it",
                short_hash(object),
                names_text(reported)
            ),
            Self::NotKeptBackByItsType { object, alone } => {
                write_not_kept_back_by_its_type(formatter, object, alone)
            }
            Self::ObjectNotExported { object } => write_not_exported(formatter, object),
            Self::ExportedContentDiffers { object, exported } => write!(
                formatter,
                "the object Debar exported as {} holds other content, {}",
                short_hash(object),
                short_hash(exported)
            ),
            Self::NotIndependentlyExtracted {
                container, object, ..
            } => write_not_independently_extracted(formatter, *container, *object),
            Self::NotAmongExtractedMembers { container, object } => write!(
                formatter,
                "an independent extractor opened {} and listed its members, and the object {} is not among those it extracted and verified, which is evidence against the detection",
                short_hash(container),
                short_hash(object)
            ),
            Self::ExtractionStopped { container, object } => {
                write_extraction_stopped(formatter, *container, *object)
            }
            Self::NotReportedForTheFile { object } => write!(
                formatter,
                "the reference reported another detection for this input in its first-match run, so Debar's name passes only when the reference's run over the whole input with every match reports it on the object {}, and that run never reaches it",
                short_hash(object)
            ),
            Self::AncestorTrusted { ancestor } => write!(
                formatter,
                "the reference trusts the ancestor {} (a false-positive entry, or a trusted signer), so it reports nothing under it",
                short_hash(ancestor)
            ),
            Self::TrustNotShown { ancestor } => write!(
                formatter,
                "the reference's trust probe did not alert on the ancestor {}, so whether the reference trusts it is not known",
                short_hash(ancestor)
            ),
            Self::NeedsItsContext { object, signature } => write!(
                formatter,
                "{signature} carries a container condition, so scanning the object {} alone proves nothing, and no ancestor scanned alone that reaches it makes the detection",
                short_hash(object)
            ),
            Self::NotReportedAlone { object, reported } => write!(
                formatter,
                "the reference scanned the object {} alone, and each ancestor that reaches it, with its limits raised and reported {} on it",
                short_hash(object),
                names_text(reported)
            ),
            Self::ContextBoundSignaturesUnknown => formatter.write_str(
                "the observer image listed no signature bound to its container, so which signatures need their context is not known and nothing is proved alone",
            ),
            Self::ContextBoundSignaturesUnreviewed => formatter.write_str(UNREVIEWED_PROGRAM_TEXT),
            Self::NotReportedInContext {
                object,
                scanned_in,
                reported,
            } => write!(
                formatter,
                "the reference reached the object {} inside its ancestor {} scanned alone and reported {} on it there",
                short_hash(object),
                short_hash(scanned_in),
                names_text(reported)
            ),
        }
    }
}

impl fmt::Display for ProofError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gathering { path, error } => write!(
                formatter,
                "cannot gather the objects to prove at {}: {error}",
                path.display()
            ),
            Self::Inputs(error) => error.fmt(formatter),
            Self::Observer(error) => error.fmt(formatter),
            Self::Report { path, error } => {
                write!(formatter, "proof report {}: {error}", path.display())
            }
            Self::ReportMissing { object } => write!(
                formatter,
                "the reference wrote no proof report of the object {object}"
            ),
            Self::ExtractionUnfinished { directory } => write!(
                formatter,
                "the independent extraction into {} did not finish, so whether it opened the object is unknown",
                directory.display()
            ),
        }
    }
}

impl std::error::Error for ProofError {}

fn write_not_kept_back_by_its_type(
    formatter: &mut fmt::Formatter<'_>,
    object: &Sha256,
    alone: &ScannedAlone,
) -> fmt::Result {
    write!(
        formatter,
        "the reference types the object {} as never scanned in the input, but alone{} it scans it as {} and reported {} on it, so its type is not shown to be what kept the detection back",
        short_hash(object),
        match alone.told {
            Told::Nothing => "",
            Told::ItIsData => " and told that it is binary data",
        },
        alone.file_type.as_deref().unwrap_or("a file of no type"),
        names_text(&alone.reported)
    )
}

fn write_not_exported(formatter: &mut fmt::Formatter<'_>, object: &Sha256) -> fmt::Result {
    write!(
        formatter,
        "the reference reaches the object {} on Debar's path, but no independent extractor finds its bytes and Debar did not export them, so its trust cannot be probed",
        short_hash(object)
    )
}

fn write_extraction_stopped(
    formatter: &mut fmt::Formatter<'_>,
    container: Sha256,
    object: Sha256,
) -> fmt::Result {
    write!(
        formatter,
        "an independent extractor did not finish on {}: a limit or a signal stopped it, or it failed without saying the container is not its format, so whether it holds the object {} is unknown, and an unfinished check proves nothing",
        short_hash(&container),
        short_hash(&object)
    )
}

fn write_not_independently_extracted(
    formatter: &mut fmt::Formatter<'_>,
    container: Sha256,
    object: Sha256,
) -> fmt::Result {
    write!(
        formatter,
        "the reference never reaches the object {}, and no independent extractor finds it in {}: its bytes are not shown to be in the input",
        short_hash(&object),
        short_hash(&container)
    )
}
