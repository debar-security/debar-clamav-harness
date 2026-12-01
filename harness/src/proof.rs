use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};

use harness_report::{Report, ReportError, Sha256, Verdict};
use sha2::{Digest as _, Sha256 as Sha256Hasher};

use crate::difference::{Difference, DifferenceKind, ObjectPath, short_hash};
use crate::inputs::{Inputs, InputsError};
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

    fn context_bound_signatures(&self) -> Result<BTreeSet<String>, ObserverError>;

    fn extract_independently(
        &self,
        objects: &Inputs,
        extracted: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError>;
}

pub const TRUST_PROBE_SIGNATURE: &str = "Harness.Trust-Probe";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proof {
    Confirmed(Confirmation),
    NotConfirmed(Unconfirmed),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Confirmation {
    InWholeInput { object: Sha256 },
    ExtractedAndScanned { object: Sha256, scanned_in: Sha256 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unconfirmed {
    NoProofScan,
    InputTrusted {
        input: Sha256,
    },
    NotReportedInWholeInput {
        object: Sha256,
        reported: BTreeSet<String>,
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
    },
    AncestorTrusted {
        ancestor: Sha256,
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
}

#[derive(Debug, Default)]
pub struct Proofs(BTreeMap<AddedDetection, Proof>);

#[derive(Debug)]
pub enum ProofError {
    Gathering { path: PathBuf, error: io::Error },
    Inputs(InputsError),
    Observer(ObserverError),
    Report { path: PathBuf, error: ReportError },
    ReportMissing { object: Sha256 },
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

    fn chain(&self) -> Vec<Sha256> {
        std::iter::once(self.input)
            .chain(self.debar_path.0.iter().copied())
            .collect()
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
        .filter_map(AddedDetection::of)
        .map(|detection| ProofRequest {
            detection,
            input_file: input_file.to_owned(),
            exported_objects: exported_objects.to_owned(),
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
    for request in requests {
        let whole = whole_inputs.get(&request.detection.input);
        match judge_in_whole_input(&request.detection, whole) {
            Some(proof) => {
                proofs.insert(request.detection.clone(), proof);
            }
            None => unreached.push(request),
        }
    }
    let lone = LoneProofs::gather(&work, &unreached, &whole_inputs, reference)?;
    for request in unreached {
        proofs.insert(
            request.detection.clone(),
            lone.proof(request, &whole_inputs),
        );
    }
    Ok(Proofs(proofs))
}

fn judge_in_whole_input(detection: &AddedDetection, whole: Option<&Report>) -> Option<Proof> {
    let Some(whole) = whole else {
        return Some(Proof::NotConfirmed(Unconfirmed::NoProofScan));
    };
    if whole.verdict() == Verdict::Trusted {
        return Some(Proof::NotConfirmed(Unconfirmed::InputTrusted {
            input: detection.input,
        }));
    }
    let object = detection.object();
    let reported = names_on(whole, object)?;
    Some(if reported.contains(&detection.signature) {
        Proof::Confirmed(Confirmation::InWholeInput { object })
    } else {
        Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput { object, reported })
    })
}

fn names_on(report: &Report, object: Sha256) -> Option<BTreeSet<String>> {
    let mut reached = false;
    let mut names = BTreeSet::new();
    for found in report.objects().filter(|found| found.sha256 == object) {
        reached = true;
        names.extend(found.detections.iter().cloned());
    }
    reached.then_some(names)
}

fn reaches(report: &Report, object: Sha256) -> bool {
    report.objects().any(|found| found.sha256 == object)
}

struct LoneProofs {
    exports: BTreeMap<Sha256, Result<PathBuf, Unconfirmed>>,
    extracted: BTreeMap<Sha256, BTreeSet<Sha256>>,
    probed: BTreeMap<Sha256, Report>,
    context_bound: BTreeSet<String>,
    alone: BTreeMap<Sha256, Report>,
}

impl LoneProofs {
    fn gather(
        work: &ProofWork,
        requests: &[&ProofRequest],
        whole_inputs: &BTreeMap<Sha256, Report>,
        reference: &impl ProofReference,
    ) -> Result<Self, ProofError> {
        let mut lone = Self {
            exports: BTreeMap::new(),
            extracted: BTreeMap::new(),
            probed: BTreeMap::new(),
            context_bound: BTreeSet::new(),
            alone: BTreeMap::new(),
        };
        if requests.is_empty() {
            return Ok(lone);
        }
        let mut sources = BTreeMap::new();
        for request in requests {
            let chain = request.detection.chain();
            for object in chain.iter().skip(1) {
                if !lone.exports.contains_key(object) {
                    let export = exported_object(&request.exported_objects, *object)?;
                    lone.exports.insert(*object, export);
                }
            }
            let Some(files) = lone.chain_files(request) else {
                continue;
            };
            let containers = chain.len().saturating_sub(1);
            for (container, file) in chain
                .iter()
                .zip(&files)
                .take(containers)
                .skip(first_unreached(&chain, whole_inputs).saturating_sub(1))
            {
                sources.insert(*container, file.clone());
            }
        }
        let extracted_directories = work.extract(&sources, |objects, extracted| {
            reference.extract_independently(objects, extracted)
        })?;
        for (container, directory) in extracted_directories {
            lone.extracted
                .insert(container, contents_under(&directory)?);
        }
        let mut to_probe = BTreeMap::new();
        let mut to_scan = BTreeMap::new();
        for request in requests {
            if lone.extraction_gap(request, whole_inputs).is_some() {
                continue;
            }
            let Some(files) = lone.chain_files(request) else {
                continue;
            };
            let chain = request.detection.chain();
            let ancestors = chain.len().saturating_sub(1);
            for (object, file) in chain.iter().zip(&files).take(ancestors) {
                to_probe.insert(*object, file.clone());
            }
            for (object, file) in chain.iter().zip(files).skip(1) {
                to_scan.insert(*object, file);
            }
        }
        if to_scan.is_empty() {
            return Ok(lone);
        }
        let borrowed: BTreeMap<Sha256, &Path> = to_probe
            .iter()
            .map(|(object, file)| (*object, file.as_path()))
            .collect();
        let probe = work.trust_probe(&borrowed)?;
        lone.probed = work.scan("trust", &borrowed, |objects, reports| {
            reference.probe_trust(objects, &probe, reports)
        })?;
        lone.context_bound = reference
            .context_bound_signatures()
            .map_err(ProofError::Observer)?;
        let borrowed: BTreeMap<Sha256, &Path> = to_scan
            .iter()
            .map(|(object, file)| (*object, file.as_path()))
            .collect();
        lone.alone = work.scan("alone", &borrowed, |objects, reports| {
            reference.scan_with_limits_raised(objects, reports)
        })?;
        Ok(lone)
    }

    fn untrusted(&self, chain: &[Sha256]) -> Result<(), Unconfirmed> {
        let ancestors = chain.len().saturating_sub(1);
        for ancestor in chain.iter().take(ancestors) {
            let probed = self
                .probed
                .get(ancestor)
                .ok_or(Unconfirmed::TrustNotShown {
                    ancestor: *ancestor,
                })?;
            if probed.verdict() == Verdict::Trusted {
                return Err(Unconfirmed::AncestorTrusted {
                    ancestor: *ancestor,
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

    fn chain_files(&self, request: &ProofRequest) -> Option<Vec<PathBuf>> {
        let mut files = vec![request.input_file.clone()];
        for object in &request.detection.debar_path.0 {
            files.push(self.exports.get(object)?.as_ref().ok()?.clone());
        }
        Some(files)
    }

    fn extraction_gap(
        &self,
        request: &ProofRequest,
        whole_inputs: &BTreeMap<Sha256, Report>,
    ) -> Option<Unconfirmed> {
        let chain = request.detection.chain();
        let first_unreached = first_unreached(&chain, whole_inputs);
        chain
            .windows(2)
            .skip(first_unreached.saturating_sub(1))
            .find_map(|link| {
                let (container, object) = (link.first()?, link.get(1)?);
                let found = self
                    .extracted
                    .get(container)
                    .is_some_and(|members| members.contains(object));
                (!found).then_some(Unconfirmed::NotIndependentlyExtracted {
                    container: *container,
                    object: *object,
                })
            })
    }

    fn proof(&self, request: &ProofRequest, whole_inputs: &BTreeMap<Sha256, Report>) -> Proof {
        match self.unconfirmed(request, whole_inputs) {
            Err(unconfirmed) => Proof::NotConfirmed(unconfirmed),
            Ok(confirmation) => Proof::Confirmed(confirmation),
        }
    }

    fn unconfirmed(
        &self,
        request: &ProofRequest,
        whole_inputs: &BTreeMap<Sha256, Report>,
    ) -> Result<Confirmation, Unconfirmed> {
        let detection = &request.detection;
        let object = detection.object();
        for step in &detection.debar_path.0 {
            if let Some(Err(unconfirmed)) = self.exports.get(step) {
                return Err(unconfirmed.clone());
            }
        }
        if let Some(gap) = self.extraction_gap(request, whole_inputs) {
            return Err(gap);
        }
        let scans: Vec<(Sha256, &Report)> = detection
            .debar_path
            .0
            .iter()
            .rev()
            .map(|scanned| {
                self.alone
                    .get(scanned)
                    .map(|report| (*scanned, report))
                    .ok_or(Unconfirmed::NoProofScan)
            })
            .collect::<Result<_, _>>()?;
        self.untrusted(&detection.chain())?;
        if let Some((ancestor, _)) = scans
            .iter()
            .skip(1)
            .find(|(_, report)| report.verdict() == Verdict::Trusted)
        {
            return Err(Unconfirmed::AncestorTrusted {
                ancestor: *ancestor,
            });
        }
        let bound_to_context = self.context_bound.contains(&detection.signature);
        let in_context = scans
            .iter()
            .skip(usize::from(bound_to_context))
            .filter(|(_, report)| report.verdict() != Verdict::Trusted && reaches(report, object));
        let mut confirmed_in = None;
        for (scanned_in, report) in in_context {
            let reported = names_on(report, object).unwrap_or_default();
            match (confirmed_in, reported.contains(&detection.signature)) {
                (None, true) => confirmed_in = Some(*scanned_in),
                (Some(_), false) => {
                    return Err(Unconfirmed::NotReportedInContext {
                        object,
                        scanned_in: *scanned_in,
                        reported,
                    });
                }
                (None, false) | (Some(_), true) => {}
            }
        }
        match confirmed_in {
            Some(scanned_in) => Ok(Confirmation::ExtractedAndScanned { object, scanned_in }),
            None if bound_to_context => Err(Unconfirmed::NeedsItsContext {
                object,
                signature: detection.signature.clone(),
            }),
            None => Err(Unconfirmed::NotReportedAlone {
                object,
                reported: self
                    .alone
                    .get(&object)
                    .and_then(|report| names_on(report, object))
                    .unwrap_or_default(),
            }),
        }
    }
}

fn first_unreached(chain: &[Sha256], whole_inputs: &BTreeMap<Sha256, Report>) -> usize {
    let whole = chain.first().and_then(|input| whole_inputs.get(input));
    let deepest_reached = chain
        .iter()
        .rposition(|object| whole.is_some_and(|report| reaches(report, *object)))
        .unwrap_or(0);
    deepest_reached.saturating_add(1)
}

fn exported_object(
    exported_objects: &Path,
    object: Sha256,
) -> Result<Result<PathBuf, Unconfirmed>, ProofError> {
    let path = exported_objects.join(object.to_string());
    let exported = match File::open(&path) {
        Ok(file) => content_of(file).map_err(|error| ProofError::Gathering {
            path: path.clone(),
            error,
        })?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Err(Unconfirmed::ObjectNotExported { object }));
        }
        Err(error) => return Err(ProofError::Gathering { path, error }),
    };
    if exported == object {
        Ok(Ok(path))
    } else {
        Ok(Err(Unconfirmed::ExportedContentDiffers {
            object,
            exported,
        }))
    }
}

fn content_of(file: File) -> io::Result<Sha256> {
    let mut hasher = Sha256Hasher::new();
    io::copy(&mut BufReader::new(file), &mut hasher)?;
    Ok(Sha256::from_digest(hasher.finalize().into()))
}

fn contents_under(directory: &Path) -> Result<BTreeSet<Sha256>, ProofError> {
    let mut contents = BTreeSet::new();
    if !directory.exists() {
        return Ok(contents);
    }
    let Ok(found) = Inputs::find(directory) else {
        return Ok(contents);
    };
    for relative in found.relative_paths() {
        let path = found.root().join(relative);
        let file = File::open(&path).map_err(|error| ProofError::Gathering {
            path: path.clone(),
            error,
        })?;
        contents.insert(content_of(file).map_err(|error| ProofError::Gathering { path, error })?);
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

    fn scan(
        &self,
        name: &str,
        files: &BTreeMap<Sha256, &Path>,
        scan: impl FnOnce(&Inputs, &Path) -> Result<Vec<PathBuf>, ObserverError>,
    ) -> Result<BTreeMap<Sha256, Report>, ProofError> {
        if files.is_empty() {
            return Ok(BTreeMap::new());
        }
        let gathered = self.gather(name, files)?;
        let reports = self.root.join(name).join("reports");
        fs::create_dir_all(&reports).map_err(|error| ProofError::Gathering {
            path: reports.clone(),
            error,
        })?;
        let objects = Inputs::find(&gathered).map_err(ProofError::Inputs)?;
        let written = scan(&objects, &reports).map_err(ProofError::Observer)?;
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
        Ok(by_object)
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
        let gathered = self.gather("extraction", &borrowed)?;
        let extracted = self.root.join("extraction").join("extracted");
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
        self.0
            .get(detection)
            .cloned()
            .unwrap_or(Proof::NotConfirmed(Unconfirmed::NoProofScan))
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

impl FromIterator<(AddedDetection, Proof)> for Proofs {
    fn from_iter<Pairs: IntoIterator<Item = (AddedDetection, Proof)>>(pairs: Pairs) -> Self {
        Self(pairs.into_iter().collect())
    }
}

impl Extend<(AddedDetection, Proof)> for Proofs {
    fn extend<Pairs: IntoIterator<Item = (AddedDetection, Proof)>>(&mut self, pairs: Pairs) {
        self.0.extend(pairs);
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

impl fmt::Display for Confirmation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InWholeInput { object } => write!(
                formatter,
                "the reference makes the same detection on the object {} in its own run over the whole input, with its limits raised",
                short_hash(object)
            ),
            Self::ExtractedAndScanned { object, scanned_in } => {
                write!(
                    formatter,
                    "an independent extractor finds the object {} in the input, no ancestor is trusted, and the reference makes the same detection on it ",
                    short_hash(object)
                )?;
                if object == scanned_in {
                    formatter.write_str("scanned alone")
                } else {
                    write!(
                        formatter,
                        "inside its ancestor {} scanned alone",
                        short_hash(scanned_in)
                    )
                }
            }
        }
    }
}

impl fmt::Display for Unconfirmed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoProofScan => formatter.write_str(
                "no proof was made: the reference never ran over the input with its limits raised",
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
            Self::ObjectNotExported { object } => write!(
                formatter,
                "the reference never reaches the object {}, and Debar did not export it",
                short_hash(object)
            ),
            Self::ExportedContentDiffers { object, exported } => write!(
                formatter,
                "the object Debar exported as {} holds other content, {}",
                short_hash(object),
                short_hash(exported)
            ),
            Self::NotIndependentlyExtracted { container, object } => write!(
                formatter,
                "the reference never reaches the object {}, and no independent extractor finds it in {}: its bytes are not shown to be in the input",
                short_hash(object),
                short_hash(container)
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
        }
    }
}

impl std::error::Error for ProofError {}
