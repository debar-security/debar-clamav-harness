use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, BufReader};
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};

use harness_report::{Limit, Report, ReportError, Sha256};

use crate::clean::{CleanJudgement, judge_clean};
use crate::comparison::{
    DifferentInputs, compare_in_full, every_detection, limits_left_to_the_run,
};
use crate::coverage::{DebarScan, SampleCoverage, measure_sample};
use crate::debar_command::{DebarCommand, DebarCommandError, ScanAskedFor};
use crate::difference::Difference;
use crate::inputs::{Inputs, InputsError};
use crate::matching::Matching;
use crate::moment::Moment;
use crate::no_follow;
use crate::observer::{Observed, Observer, ObserverError, WayToMatch, observer_error_log};
use crate::printable_name::printable;
use crate::proof::{
    ObjectRequest, ProofError, ProofReference, ProofRequest, Proofs, TYPE_OF_DATA, Unconfirmed,
    find_objects, object_requests, proof_requests, prove, unprovable,
};
use crate::question::Databases;
use crate::ratchet;
use crate::ratchet::{Additions, Judgement, KnownDifferences};
use crate::scan_options::{ScanOptions, SizeLimitsInForce};
use crate::side_by_side::side_by_side;

pub struct RunSettings {
    pub input: PathBuf,
    pub debar_command: DebarCommand,
    pub observer: Observer,
    pub databases: Option<PathBuf>,
    pub matching: Matching,
    pub scan_options: ScanOptions,
    pub known_differences: KnownDifferences,
    pub additions: Additions,
    pub judging: Judging,
    pub work_directory: PathBuf,
    pub manifest: Option<PathBuf>,
    pub at_once: NonZeroUsize,
}

pub struct CoverageSettings {
    pub input: PathBuf,
    pub debar_command: DebarCommand,
    pub observer: Observer,
    pub work_directory: PathBuf,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Judging {
    #[default]
    Differences,
    CleanInputs,
}

pub struct ComparedInput {
    pub name: String,
    pub input: Sha256,
    pub differences: Vec<Difference>,
    pub reference_detections: BTreeSet<String>,
    pub debar_detections: BTreeSet<String>,
    pub debar_said_which_limits_it_reached: bool,
    pub limits_left_to_the_run: BTreeSet<Limit>,
}

pub struct Outcome {
    pub compared: Vec<ComparedInput>,
    pub judged: Judged,
    pub built_inputs: Option<BuiltInputs>,
}

pub enum Judged {
    Differences(Judgement),
    CleanInputs(CleanJudgement),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct BuiltInputs {
    pub inputs: usize,
    pub detected_by_reference: usize,
    pub detected_by_both: usize,
    pub detected_by_debar_only: usize,
}

#[derive(Debug)]
pub enum RunError {
    Inputs(InputsError),
    WorkDirectory {
        path: PathBuf,
        error: io::Error,
    },
    Observer(ObserverError),
    DebarCommand(DebarCommandError),
    Report {
        path: PathBuf,
        error: ReportError,
    },
    Manifest {
        path: PathBuf,
        error: io::Error,
    },
    DifferentInputs {
        name: String,
        error: DifferentInputs,
    },
    Results(String),
    Proof(ProofError),
}

struct WorkDirectory {
    databases: PathBuf,
    reference: PathBuf,
    reference_every_match: PathBuf,
    debar: PathBuf,
    debar_objects: PathBuf,
    proofs: PathBuf,
    found_objects: PathBuf,
}

pub fn run(settings: &RunSettings) -> Result<Outcome, RunError> {
    let built_for = settings
        .manifest
        .as_deref()
        .map(read_manifest)
        .transpose()?;
    let inputs = Inputs::find(&settings.input).map_err(RunError::Inputs)?;
    if let Some(given) = &settings.databases {
        refuse_databases_where_the_setup_deletes(&settings.work_directory, given)?;
    }
    let work = WorkDirectory::prepare(&settings.work_directory)?;
    match &settings.databases {
        Some(given) => copy_database_files(given, &work.databases)?,
        None => settings
            .observer
            .copy_databases(&work.databases)
            .map_err(RunError::Observer)?,
    }
    let databases = Databases::read(&work.databases).map_err(RunError::Inputs)?;
    let mut ways = vec![WayToMatch {
        matching: settings.matching,
        reports: &work.reference,
    }];
    if settings.matching == Matching::FirstMatch {
        ways.push(WayToMatch {
            matching: Matching::EveryMatch,
            reports: &work.reference_every_match,
        });
    }
    let observed = settings
        .observer
        .observe_in_each_way(&inputs, &ways, &databases, &settings.scan_options)
        .map_err(RunError::Observer)?;
    let given = inputs.relative_paths();
    let scanned = side_by_side(settings.at_once, given, |index, relative| {
        let mut of_this_input = observed.iter().map(|reports| reports.get(index));
        let reference = of_this_input.next().flatten().ok_or_else(|| {
            RunError::Results(format!(
                "the reference left no report of {}",
                relative.display()
            ))
        })?;
        let reference_every_match = of_this_input.next().flatten();
        scan_with_debar(
            settings,
            &work,
            index,
            &inputs.root().join(relative),
            relative.display().to_string(),
            reference,
            reference_every_match.map(|observed| observed.report.as_path()),
        )
    })?;
    let mut compared = Vec::with_capacity(scanned.len());
    let mut requests = Vec::new();
    let mut objects_to_find = Vec::new();
    for input in scanned {
        compared.push(input.compared);
        requests.extend(input.requests);
        objects_to_find.extend(input.objects_to_find);
    }
    let mut outcome = judge_the_run(
        settings,
        &work,
        &databases,
        &requests,
        &objects_to_find,
        compared,
    )?;
    settings
        .observer
        .write_answers()
        .map_err(RunError::Observer)?;
    outcome.built_inputs =
        built_for.map(|built_for| summarise_built_inputs(&built_for, &outcome.compared));
    Ok(outcome)
}

struct ScannedInput {
    compared: ComparedInput,
    requests: Vec<ProofRequest>,
    objects_to_find: Vec<ObjectRequest>,
}

fn scan_with_debar(
    settings: &RunSettings,
    work: &WorkDirectory,
    index: usize,
    input_file: &Path,
    name: String,
    reference: &Observed,
    reference_every_match: Option<&Path>,
) -> Result<ScannedInput, RunError> {
    let debar_report = work.debar.join(format!("{index}.jsonl"));
    let exported_objects = work.debar_objects.join(index.to_string());
    let unusable = |error| RunError::WorkDirectory {
        path: exported_objects.clone(),
        error,
    };
    fs::create_dir_all(&exported_objects).map_err(unusable)?;
    settings
        .debar_command
        .run(
            input_file,
            &work.databases,
            &debar_report,
            &ScanAskedFor {
                matching: settings.matching,
                scan_options: &settings.scan_options,
                judged_at: reference.asked_at,
            },
            &exported_objects,
        )
        .map_err(RunError::DebarCommand)?;
    let compared = compare_reports(
        name,
        &reference.report,
        reference_every_match,
        &debar_report,
        &settings.scan_options,
    )?;
    let requests = match settings.judging {
        Judging::Differences => proof_requests(&compared, input_file, &exported_objects),
        Judging::CleanInputs => Vec::new(),
    };
    let objects_to_find = if settings.judging == Judging::Differences
        && settings.additions.admit_only_what_an_extractor_finds()
    {
        object_requests(&compared, input_file, &exported_objects)
    } else {
        Vec::new()
    };
    if requests.is_empty() && objects_to_find.is_empty() {
        fs::remove_dir_all(&exported_objects).map_err(unusable)?;
    }
    Ok(ScannedInput {
        compared,
        requests,
        objects_to_find,
    })
}

fn refuse_databases_where_the_setup_deletes(
    work_directory: &Path,
    given: &Path,
) -> Result<(), RunError> {
    if lies_where_the_work_directory_setup_deletes(work_directory, given) {
        return Err(RunError::WorkDirectory {
            path: given.to_owned(),
            error: io::Error::new(
                io::ErrorKind::InvalidInput,
                "the given databases lie where the work directory's setup deletes",
            ),
        });
    }
    Ok(())
}

pub fn copy_database_files(given: &Path, destination: &Path) -> Result<(), RunError> {
    let failed = |path: &Path| {
        let path = path.to_owned();
        move |error| RunError::WorkDirectory { path, error }
    };
    let mut copied_any = false;
    for entry in fs::read_dir(given).map_err(failed(given))? {
        let entry = entry.map_err(failed(given))?;
        if entry.file_type().map_err(failed(&entry.path()))?.is_file() {
            fs::copy(entry.path(), destination.join(entry.file_name()))
                .map_err(failed(&entry.path()))?;
            copied_any = true;
        }
    }
    if !copied_any {
        return Err(RunError::WorkDirectory {
            path: given.to_owned(),
            error: io::Error::new(io::ErrorKind::NotFound, "the folder holds no database file"),
        });
    }
    Ok(())
}

pub fn measure_coverage(
    settings: &CoverageSettings,
    mut on_sample: impl FnMut(&SampleCoverage) -> Result<(), String>,
) -> Result<Vec<SampleCoverage>, RunError> {
    let inputs = Inputs::find(&settings.input).map_err(RunError::Inputs)?;
    let work = WorkDirectory::prepare(&settings.work_directory)?;
    settings
        .observer
        .copy_databases(&work.databases)
        .map_err(RunError::Observer)?;
    let databases = Databases::read(&work.databases).map_err(RunError::Inputs)?;
    let judged_at = Moment::now();
    let reference_reports = settings
        .observer
        .observe_each(
            &inputs,
            &work.reference,
            &databases,
            Matching::EveryMatch,
            &ScanOptions::default(),
        )
        .map_err(RunError::Observer)?;
    let mut samples = Vec::new();
    for ((index, relative), reference_report) in inputs
        .relative_paths()
        .iter()
        .enumerate()
        .zip(&reference_reports)
    {
        let debar_report = work.debar.join(format!("{index}.jsonl"));
        let scanned = settings.debar_command.run(
            &inputs.root().join(relative),
            &work.databases,
            &debar_report,
            &ScanAskedFor {
                matching: Matching::EveryMatch,
                scan_options: &ScanOptions::default(),
                judged_at,
            },
            &work.debar_objects.join(index.to_string()),
        );
        let debar = match scanned {
            Ok(()) => match read_report(&debar_report) {
                Ok(report) => DebarScan::Reported(Box::new(report)),
                Err(unreadable) => DebarScan::Failed(unreadable.to_string()),
            },
            Err(DebarCommandError::Failed { status, .. }) => DebarScan::Failed(status.to_string()),
            Err(DebarCommandError::TimedOut { time_limit, .. }) => DebarScan::Failed(format!(
                "the Debar command did not finish within {} s",
                time_limit.as_secs()
            )),
            Err(
                fatal @ (DebarCommandError::NotStarted { .. }
                | DebarCommandError::NotStopped { .. }
                | DebarCommandError::ContainersNotCleared { .. }),
            ) => {
                return Err(RunError::DebarCommand(fatal));
            }
        };
        let reference = reference_report
            .as_deref()
            .and_then(|path| read_report(path).ok());
        let sample = measure_sample(&relative.display().to_string(), reference.as_ref(), &debar);
        on_sample(&sample).map_err(RunError::Results)?;
        samples.push(sample);
    }
    Ok(samples)
}

fn prove_with_reference(
    settings: &RunSettings,
    work: &WorkDirectory,
    databases: &Databases,
    requests: &[ProofRequest],
    objects_to_find: &[ObjectRequest],
) -> Result<Proofs, RunError> {
    if requests.is_empty() && objects_to_find.is_empty() {
        return Ok(Proofs::default());
    }
    let Some(raised) = settings.scan_options.raised_for_proof() else {
        return Ok(unprovable(
            requests,
            &Unconfirmed::ProofScanCannotShowItFinished,
        ));
    };
    let reference = ReferenceWithLimitsRaised {
        observer: &settings.observer,
        databases,
        raised,
        size_limits_of_the_run: settings.scan_options.size_limits_in_force(),
    };
    let found =
        find_objects(objects_to_find, &work.found_objects, &reference).map_err(RunError::Proof)?;
    let proofs = prove(requests, &work.proofs, &reference).map_err(RunError::Proof)?;
    Ok(proofs.with_objects_found(found))
}

const TOLD_IT_IS_DATA: [&str; 2] = ["--input-type", TYPE_OF_DATA];

struct ReferenceWithLimitsRaised<'settings> {
    observer: &'settings Observer,
    databases: &'settings Databases,
    raised: Vec<String>,
    size_limits_of_the_run: SizeLimitsInForce,
}

impl ProofReference for ReferenceWithLimitsRaised<'_> {
    fn scan_with_limits_raised(
        &self,
        objects: &Inputs,
        reports: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        self.observer.observe_with(
            objects,
            reports,
            self.databases,
            Matching::EveryMatch,
            &self.raised,
        )
    }

    fn probe_trust(
        &self,
        objects: &Inputs,
        probe: &Path,
        reports: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        self.observer
            .observe_probing_trust(objects, reports, self.databases, &self.raised, probe)
    }

    fn scan_as_data(
        &self,
        objects: &Inputs,
        reports: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        let mut words = self.raised.clone();
        words.extend(TOLD_IT_IS_DATA.map(str::to_owned));
        self.observer.observe_with(
            objects,
            reports,
            self.databases,
            Matching::EveryMatch,
            &words,
        )
    }

    fn scan_without_start_up_programs(
        &self,
        objects: &Inputs,
        databases: &Path,
        reports: &Path,
    ) -> Result<Option<Vec<PathBuf>>, ObserverError> {
        self.databases
            .without_start_up_programs(databases)
            .map_err(ObserverError::Unreadable)?
            .map(|without_them| {
                self.observer.observe_with(
                    objects,
                    reports,
                    &without_them,
                    Matching::EveryMatch,
                    &self.raised,
                )
            })
            .transpose()
    }

    fn context_bound_signatures(&self) -> Result<BTreeSet<String>, ObserverError> {
        self.observer.context_bound_signatures(self.databases)
    }

    fn signatures_if_all_are_extended(&self) -> Result<Option<Vec<String>>, ObserverError> {
        self.databases
            .signatures_if_all_are_extended()
            .map_err(ObserverError::Unreadable)
    }

    fn extract_independently(
        &self,
        objects: &Inputs,
        extracted: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        self.observer
            .extract_independently(objects, extracted, self.size_limits_of_the_run)
    }
}

fn judge_the_run(
    settings: &RunSettings,
    work: &WorkDirectory,
    databases: &Databases,
    requests: &[ProofRequest],
    objects_to_find: &[ObjectRequest],
    compared: Vec<ComparedInput>,
) -> Result<Outcome, RunError> {
    Ok(match settings.judging {
        Judging::Differences => {
            let proofs =
                prove_with_reference(settings, work, databases, requests, objects_to_find)?;
            judge(
                &settings.known_differences,
                &settings.additions,
                &proofs,
                compared,
            )
        }
        Judging::CleanInputs => Outcome {
            judged: Judged::CleanInputs(judge_clean(&compared)),
            compared,
            built_inputs: None,
        },
    })
}

pub fn read_manifest(path: &Path) -> Result<BTreeMap<String, String>, RunError> {
    let text = fs::read_to_string(path).map_err(|error| RunError::Manifest {
        path: path.to_owned(),
        error,
    })?;
    Ok(built_for_signatures(&text))
}

#[must_use]
pub fn built_for_signatures(manifest: &str) -> BTreeMap<String, String> {
    manifest
        .lines()
        .filter_map(|row| {
            let mut fields = row.splitn(3, '\t');
            let file_name = fields.next()?;
            let line = fields.nth(1)?;
            let signature = line.split([':', ';']).next()?;
            Some((file_name.to_owned(), signature.to_owned()))
        })
        .collect()
}

#[must_use]
pub fn summarise_built_inputs(
    built_for: &BTreeMap<String, String>,
    compared: &[ComparedInput],
) -> BuiltInputs {
    let mut summary = BuiltInputs::default();
    for input in compared {
        let file_name = Path::new(&input.name)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&input.name);
        let Some(signature) = built_for.get(file_name) else {
            continue;
        };
        summary.inputs = summary.inputs.saturating_add(1);
        let by_reference = input.reference_detections.contains(signature);
        let by_debar = input.debar_detections.contains(signature);
        if by_reference {
            summary.detected_by_reference = summary.detected_by_reference.saturating_add(1);
        }
        match (by_reference, by_debar) {
            (true, true) => summary.detected_by_both = summary.detected_by_both.saturating_add(1),
            (false, true) => {
                summary.detected_by_debar_only = summary.detected_by_debar_only.saturating_add(1);
            }
            _ => {}
        }
    }
    summary
}

pub fn compare_reports(
    name: String,
    reference: &Path,
    reference_every_match: Option<&Path>,
    debar: &Path,
    scan_options: &ScanOptions,
) -> Result<ComparedInput, RunError> {
    let reference = read_report(reference)?;
    let reference_every_match = reference_every_match.map(read_report).transpose()?;
    let debar = read_report(debar)?;
    let run_limits = scan_options.run_limits();
    let differences = compare_in_full(
        &reference,
        reference_every_match.as_ref(),
        &debar,
        &run_limits,
    )
    .map_err(|error| RunError::DifferentInputs {
        name: name.clone(),
        error,
    })?;
    Ok(ComparedInput {
        name,
        input: reference.top_level().sha256,
        differences,
        reference_detections: every_detection(&reference),
        debar_detections: every_detection(&debar),
        debar_said_which_limits_it_reached: debar.limits_reached().is_some(),
        limits_left_to_the_run: limits_left_to_the_run(
            &reference,
            reference_every_match.as_ref(),
            &debar,
            &run_limits,
        ),
    })
}

#[must_use]
pub fn judge(
    known: &KnownDifferences,
    additions: &Additions,
    proofs: &Proofs,
    compared: Vec<ComparedInput>,
) -> Outcome {
    let inputs_compared: BTreeSet<Sha256> = compared.iter().map(|input| input.input).collect();
    let differences = compared
        .iter()
        .flat_map(|input| input.differences.iter().cloned())
        .collect();
    Outcome {
        judged: Judged::Differences(ratchet::judge(
            known,
            additions,
            proofs,
            &inputs_compared,
            differences,
        )),
        compared,
        built_inputs: None,
    }
}

fn read_report(path: &Path) -> Result<Report, RunError> {
    let failed = |error| RunError::Report {
        path: path.to_owned(),
        error,
    };
    let file = no_follow::open(path).map_err(|error| failed(ReportError::Io(error)))?;
    Report::read(BufReader::new(file)).map_err(failed)
}

const DIRECTORIES_THE_SETUP_DELETES: [&str; 7] = [
    "databases",
    "reference",
    "reference-every-match",
    "debar",
    "debar-objects",
    "proofs",
    "found-objects",
];

#[must_use]
pub fn lies_where_the_work_directory_setup_deletes(work_directory: &Path, path: &Path) -> bool {
    let (work_directory, path) = (resolved(work_directory), resolved(path));
    DIRECTORIES_THE_SETUP_DELETES.iter().any(|directory| {
        let owned = work_directory.join(directory);
        path.starts_with(&owned) || path == observer_error_log(&owned)
    })
}

fn resolved(path: &Path) -> PathBuf {
    let absolute =
        std::env::current_dir().map_or_else(|_| path.to_owned(), |current| current.join(path));
    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::CurDir => {}
            other => {
                resolved.push(other);
                if let Ok(canonical) = resolved.canonicalize() {
                    resolved = canonical;
                }
            }
        }
    }
    resolved
}

impl WorkDirectory {
    fn prepare(root: &Path) -> Result<Self, RunError> {
        let [
            databases,
            reference,
            reference_every_match,
            debar,
            debar_objects,
            proofs,
            found_objects,
        ] = DIRECTORIES_THE_SETUP_DELETES.map(|directory| root.join(directory));
        let work = Self {
            databases,
            reference,
            reference_every_match,
            debar,
            debar_objects,
            proofs,
            found_objects,
        };
        for directory in [
            &work.databases,
            &work.reference,
            &work.reference_every_match,
            &work.debar,
            &work.debar_objects,
            &work.proofs,
            &work.found_objects,
        ] {
            let unusable = |error| RunError::WorkDirectory {
                path: directory.clone(),
                error,
            };
            if directory.exists() {
                fs::remove_dir_all(directory).map_err(unusable)?;
            }
            fs::create_dir_all(directory).map_err(unusable)?;
        }
        Ok(work)
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inputs(error) => error.fmt(formatter),
            Self::WorkDirectory { path, error } => {
                write!(formatter, "cannot prepare {}: {error}", path.display())
            }
            Self::Observer(error) => error.fmt(formatter),
            Self::DebarCommand(error) => error.fmt(formatter),
            Self::Report { path, error } => write!(formatter, "{}: {error}", path.display()),
            Self::Manifest { path, error } => {
                write!(
                    formatter,
                    "cannot read the manifest {}: {error}",
                    path.display()
                )
            }
            Self::DifferentInputs { name, error } => {
                write!(formatter, "{}: {error}", printable(name))
            }
            Self::Results(error) => formatter.write_str(error),
            Self::Proof(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for RunError {}

impl Outcome {
    #[must_use]
    pub fn fails(&self) -> bool {
        match &self.judged {
            Judged::Differences(judgement) => judgement.fails(),
            Judged::CleanInputs(judgement) => judgement.fails(),
        }
    }
}
