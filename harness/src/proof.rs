use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};

use harness_report::{Report, ReportError, Sha256};
use sha2::{Digest as _, Sha256 as Sha256Hasher};

use crate::comparison::every_detection;
use crate::difference::{Difference, DifferenceKind, ObjectPath, short_hash};
use crate::inputs::{Inputs, InputsError};
use crate::observer::ObserverError;
use crate::run::ComparedInput;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AddedDetection {
    pub input: Sha256,
    pub path: ObjectPath,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofRequest {
    pub detection: AddedDetection,
    pub object: Sha256,
    pub found_at: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proof {
    Confirmed { object: Sha256 },
    NotConfirmed(Unconfirmed),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unconfirmed {
    NoProofScan,
    ObjectNotExported {
        object: Sha256,
    },
    ExportedContentDiffers {
        object: Sha256,
        exported: Sha256,
    },
    NotReportedByReference {
        object: Sha256,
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
        match &difference.kind {
            DifferenceKind::DetectionOnlyInDebar { path, signature } => Some(Self {
                input: difference.input,
                path: path.clone(),
                signature: signature.clone(),
            }),
            _ => None,
        }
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
        .filter_map(|detection| {
            let object = *compared.debar_content.get(&detection.path)?;
            let found_at = if detection.path.0.is_empty() {
                input_file.to_owned()
            } else {
                exported_objects.join(object.to_string())
            };
            Some(ProofRequest {
                detection,
                object,
                found_at,
            })
        })
        .collect()
}

pub fn prove(
    requests: &[ProofRequest],
    gathered: &Path,
    scan_alone: impl FnOnce(&Inputs) -> Result<Vec<PathBuf>, ObserverError>,
) -> Result<Proofs, ProofError> {
    let (unprovable, gathered_any) = gather_objects(requests, gathered)?;
    let reported = if gathered_any {
        detections_by_object(gathered, scan_alone)?
    } else {
        BTreeMap::new()
    };
    let proofs = requests
        .iter()
        .map(|request| {
            let proof = match (
                unprovable.get(&request.object),
                reported.get(&request.object),
            ) {
                (Some(unconfirmed), _) => Proof::NotConfirmed(unconfirmed.clone()),
                (None, Some(names)) if names.contains(&request.detection.signature) => {
                    Proof::Confirmed {
                        object: request.object,
                    }
                }
                (None, Some(names)) => Proof::NotConfirmed(Unconfirmed::NotReportedByReference {
                    object: request.object,
                    reported: names.clone(),
                }),
                (None, None) => Proof::NotConfirmed(Unconfirmed::NoProofScan),
            };
            (request.detection.clone(), proof)
        })
        .collect();
    Ok(proofs)
}

fn gather_objects(
    requests: &[ProofRequest],
    gathered: &Path,
) -> Result<(BTreeMap<Sha256, Unconfirmed>, bool), ProofError> {
    let failed = |path: &Path| {
        let path = path.to_owned();
        move |error| ProofError::Gathering { path, error }
    };
    if gathered.exists() {
        fs::remove_dir_all(gathered).map_err(failed(gathered))?;
    }
    fs::create_dir_all(gathered).map_err(failed(gathered))?;
    let mut unprovable = BTreeMap::new();
    let mut gathered_any = false;
    let mut seen = BTreeSet::new();
    for request in requests {
        if !seen.insert(request.object) {
            continue;
        }
        let exported = match File::open(&request.found_at) {
            Ok(file) => content_of(file).map_err(failed(&request.found_at))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                unprovable.insert(
                    request.object,
                    Unconfirmed::ObjectNotExported {
                        object: request.object,
                    },
                );
                continue;
            }
            Err(error) => return Err(failed(&request.found_at)(error)),
        };
        if exported != request.object {
            unprovable.insert(
                request.object,
                Unconfirmed::ExportedContentDiffers {
                    object: request.object,
                    exported,
                },
            );
            continue;
        }
        let destination = gathered.join(request.object.to_string());
        fs::copy(&request.found_at, &destination).map_err(failed(&destination))?;
        gathered_any = true;
    }
    Ok((unprovable, gathered_any))
}

fn content_of(file: File) -> io::Result<Sha256> {
    let mut hasher = Sha256Hasher::new();
    io::copy(&mut BufReader::new(file), &mut hasher)?;
    Ok(Sha256::from_digest(hasher.finalize().into()))
}

fn detections_by_object(
    gathered: &Path,
    scan_alone: impl FnOnce(&Inputs) -> Result<Vec<PathBuf>, ObserverError>,
) -> Result<BTreeMap<Sha256, BTreeSet<String>>, ProofError> {
    let inputs = Inputs::find(gathered).map_err(ProofError::Inputs)?;
    let reports = scan_alone(&inputs).map_err(ProofError::Observer)?;
    let mut detections = BTreeMap::new();
    for report_path in reports {
        let report = read_report(&report_path)?;
        detections.insert(report.top_level().sha256, every_detection(&report));
    }
    for relative in inputs.relative_paths() {
        let object = relative
            .to_str()
            .and_then(|name| name.parse::<Sha256>().ok());
        if let Some(object) = object
            && !detections.contains_key(&object)
        {
            return Err(ProofError::ReportMissing { object });
        }
    }
    Ok(detections)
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

impl fmt::Display for Unconfirmed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoProofScan => formatter
                .write_str("no proof scan was made: the reference never scanned the object alone"),
            Self::ObjectNotExported { object } => write!(
                formatter,
                "Debar did not export the object {} it detected, so the reference cannot scan it",
                short_hash(object)
            ),
            Self::ExportedContentDiffers { object, exported } => write!(
                formatter,
                "the object Debar exported as {} holds other content, {}",
                short_hash(object),
                short_hash(exported)
            ),
            Self::NotReportedByReference { object, reported } => {
                let reported: Vec<&str> = reported.iter().map(String::as_str).collect();
                write!(
                    formatter,
                    "the reference scanned the object {} alone with every limit raised and reported {}",
                    short_hash(object),
                    if reported.is_empty() {
                        "nothing".to_owned()
                    } else {
                        reported.join(", ")
                    }
                )
            }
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
