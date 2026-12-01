use std::fmt;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::inputs::Inputs;
use crate::matching::Matching;
use crate::scan_options::ScanOptions;

pub const PINNED_IMAGE: &str = include_str!("../../observer-image");
const DATABASE_DIRECTORY_IN_IMAGE: &str = "/var/lib/clamav/.";
const DATABASE_MOUNT: &str = "/var/lib/clamav";
const INPUT_MOUNT: &str = "/input";
const REPORT_MOUNT: &str = "/reports";
const INPUTS_PER_CONTAINER: usize = 2000;
const FIRST_MATCH_OPTION: &str = "--first-match";
const DOCKER_COULD_NOT_RUN_THE_CONTAINER: [i32; 3] = [125, 126, 127];

#[derive(Debug)]
pub struct Observer {
    image: String,
}

#[derive(Debug)]
pub enum ObserverError {
    DockerNotStarted {
        step: &'static str,
        error: io::Error,
    },
    DockerFailed {
        step: &'static str,
        output: Output,
    },
    WorkDirectory {
        path: PathBuf,
        error: io::Error,
    },
    NothingObserved,
}

impl Observer {
    #[must_use]
    pub fn new(image: &str) -> Self {
        Self {
            image: image.trim().to_owned(),
        }
    }

    #[must_use]
    pub fn pinned() -> Self {
        Self::new(PINNED_IMAGE)
    }

    pub fn copy_databases(&self, destination: &Path) -> Result<(), ObserverError> {
        let created = docker(
            "create a container to copy the databases from",
            &["create", "--network", "none", &self.image],
        )?;
        let container = String::from_utf8_lossy(&created.stdout).trim().to_owned();
        let source = format!("{container}:{DATABASE_DIRECTORY_IN_IMAGE}");
        let copied = docker(
            "copy the databases out of the observer image",
            &["cp", &source, &destination.to_string_lossy()],
        );
        let removed = docker("remove the database container", &["rm", &container]);
        copied.and(removed).map(|_| ())
    }

    pub fn observe(
        &self,
        inputs: &Inputs,
        reports: &Path,
        databases: &Path,
        matching: Matching,
        scan_options: &ScanOptions,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        let every_input: Vec<usize> = (0..inputs.relative_paths().len()).collect();
        let outcome = self.observe_batch(
            inputs,
            reports,
            databases,
            matching,
            scan_options,
            &every_input,
        )?;
        match outcome {
            BatchOutcome::EveryInputObserved => Ok(every_input
                .iter()
                .map(|index| report_path(reports, *index))
                .collect()),
            BatchOutcome::SomeInputsNotObserved(output) => Err(ObserverError::DockerFailed {
                step: RUN_STEP,
                output,
            }),
        }
    }

    pub fn observe_each(
        &self,
        inputs: &Inputs,
        reports: &Path,
        databases: &Path,
        matching: Matching,
        scan_options: &ScanOptions,
    ) -> Result<Vec<Option<PathBuf>>, ObserverError> {
        let observed = observe_until_settled(
            inputs.relative_paths().len(),
            |batch| {
                self.observe_batch(inputs, reports, databases, matching, scan_options, batch)
                    .map(|_| ())
            },
            |index| report_path(reports, index).is_file(),
        )?;
        if !observed.iter().any(|observed| *observed) {
            return Err(ObserverError::NothingObserved);
        }
        Ok(observed
            .iter()
            .enumerate()
            .map(|(index, observed)| observed.then(|| report_path(reports, index)))
            .collect())
    }

    fn observe_batch(
        &self,
        inputs: &Inputs,
        reports: &Path,
        databases: &Path,
        matching: Matching,
        scan_options: &ScanOptions,
        batch: &[usize],
    ) -> Result<BatchOutcome, ObserverError> {
        let owner = owner_of(reports)?;
        let pairs: Vec<(String, String)> = batch
            .iter()
            .filter_map(|index| {
                let relative = inputs.relative_paths().get(*index)?;
                Some((
                    format!("{INPUT_MOUNT}/{}", relative.display()),
                    format!("{REPORT_MOUNT}/{}", report_name(*index)),
                ))
            })
            .collect();
        let mut outcome = BatchOutcome::EveryInputObserved;
        for chunk in pairs.chunks(INPUTS_PER_CONTAINER) {
            let mut arguments = observer_container_arguments(
                &self.image,
                &owner,
                inputs.root(),
                reports,
                databases,
            );
            if matching == Matching::FirstMatch {
                arguments.push(FIRST_MATCH_OPTION.to_owned());
            }
            arguments.extend(scan_options.words().iter().cloned());
            for (input, report) in chunk {
                arguments.push(input.clone());
                arguments.push(report.clone());
            }
            let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
            match docker(RUN_STEP, &borrowed) {
                Ok(_) => {}
                Err(ObserverError::DockerFailed { output, .. })
                    if output
                        .status
                        .code()
                        .is_none_or(|code| !DOCKER_COULD_NOT_RUN_THE_CONTAINER.contains(&code)) =>
                {
                    outcome = BatchOutcome::SomeInputsNotObserved(output);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(outcome)
    }
}

#[must_use]
pub fn observer_container_arguments(
    image: &str,
    owner: &str,
    inputs: &Path,
    reports: &Path,
    databases: &Path,
) -> Vec<String> {
    [
        "run".to_owned(),
        "--rm".to_owned(),
        "--network".to_owned(),
        "none".to_owned(),
        "--user".to_owned(),
        owner.to_owned(),
        "--volume".to_owned(),
        format!("{}:{INPUT_MOUNT}:ro", inputs.display()),
        "--volume".to_owned(),
        format!("{}:{REPORT_MOUNT}", reports.display()),
        "--volume".to_owned(),
        format!("{}:{DATABASE_MOUNT}:ro", databases.display()),
        image.to_owned(),
    ]
    .to_vec()
}

enum BatchOutcome {
    EveryInputObserved,
    SomeInputsNotObserved(Output),
}

const RUN_STEP: &str = "run the reference observer";

fn report_name(index: usize) -> String {
    format!("{index}.jsonl")
}

fn report_path(reports: &Path, index: usize) -> PathBuf {
    reports.join(report_name(index))
}

pub fn observe_until_settled<E>(
    count: usize,
    mut observe: impl FnMut(&[usize]) -> Result<(), E>,
    reported: impl Fn(usize) -> bool,
) -> Result<Vec<bool>, E> {
    let mut pending: Vec<usize> = (0..count).collect();
    let mut first_round = true;
    while !pending.is_empty() {
        observe(&pending)?;
        let unreported: Vec<usize> = pending
            .iter()
            .copied()
            .filter(|input| !reported(*input))
            .collect();
        if first_round && unreported.len() == pending.len() {
            break;
        }
        first_round = false;
        pending = unreported.into_iter().skip(1).collect();
    }
    Ok((0..count).map(reported).collect())
}

fn owner_of(directory: &Path) -> Result<String, ObserverError> {
    let metadata = directory
        .metadata()
        .map_err(|error| ObserverError::WorkDirectory {
            path: directory.to_owned(),
            error,
        })?;
    Ok(format!("{}:{}", metadata.uid(), metadata.gid()))
}

fn docker(step: &'static str, arguments: &[&str]) -> Result<Output, ObserverError> {
    let output = Command::new("docker")
        .args(arguments)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .output()
        .map_err(|error| ObserverError::DockerNotStarted { step, error })?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(ObserverError::DockerFailed { step, output })
    }
}

impl fmt::Display for ObserverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DockerNotStarted { step, error } => {
                write!(formatter, "cannot start docker to {step}: {error}")
            }
            Self::DockerFailed { step, output } => write!(
                formatter,
                "docker failed to {step} ({}):\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ),
            Self::WorkDirectory { path, error } => {
                write!(
                    formatter,
                    "cannot use the work directory {}: {error}",
                    path.display()
                )
            }
            Self::NothingObserved => {
                formatter.write_str("the reference observer reported on none of the inputs")
            }
        }
    }
}

impl std::error::Error for ObserverError {}
