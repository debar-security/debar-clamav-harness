use std::fmt;
use std::fs;
use std::io;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::inputs::Inputs;
use crate::matching::Matching;
use crate::no_follow;
use crate::scan_options::ScanOptions;

pub const PINNED_IMAGE: &str = include_str!("../../observer-image");
const DATABASE_DIRECTORY_IN_IMAGE: &str = "/var/lib/clamav/.";
const DATABASE_MOUNT: &str = "/var/lib/clamav";
const INPUT_MOUNT: &str = "/input";
const REPORT_MOUNT: &str = "/reports";
const INPUTS_PER_CONTAINER: usize = 2000;
const FIRST_MATCH_OPTION: &str = "--first-match";
const DOCKER_COULD_NOT_RUN_THE_CONTAINER: [i32; 3] = [125, 126, 127];
pub const CONTAINER_LABEL: &str = "debar-clamav-harness";
const OBSERVER_TEMPORARY_SPACE: &str = "/tmp:size=4g";
const OBSERVER_MEMORY: &str = "8g";
const OBSERVER_PROCESSES: &str = "256";
const STALL_CHECK_INTERVAL: Duration = Duration::from_millis(200);
const TIME_LIMIT_TO_STOP: Duration = Duration::from_secs(60);
const OBSERVER_ERROR_LOG_SUFFIX: &str = ".observer-errors.log";

static CONTAINERS_STARTED: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
pub struct Observer {
    image: String,
    time_limit_per_input: Option<Duration>,
}

pub enum RunUntilStalled {
    Finished(ExitStatus),
    Stalled,
    NotStopped,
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
    NotStopped {
        container: String,
    },
}

impl Observer {
    #[must_use]
    pub fn new(image: &str) -> Self {
        Self {
            image: image.trim().to_owned(),
            time_limit_per_input: None,
        }
    }

    #[must_use]
    pub fn with_time_limit_per_input(self, time_limit_per_input: Duration) -> Self {
        Self {
            time_limit_per_input: Some(time_limit_per_input),
            ..self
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
        let pairs: Vec<(String, String, PathBuf)> = batch
            .iter()
            .filter_map(|index| {
                let relative = inputs.relative_paths().get(*index)?;
                Some((
                    format!("{INPUT_MOUNT}/{}", relative.display()),
                    format!("{REPORT_MOUNT}/{}", report_name(*index)),
                    report_path(reports, *index),
                ))
            })
            .collect();
        let mut interrupted = None;
        run_chunks_until_one_fails(&pairs, INPUTS_PER_CONTAINER, |chunk| {
            let name = format!(
                "harness-observer-{}-{}",
                std::process::id(),
                CONTAINERS_STARTED.fetch_add(1, Ordering::Relaxed)
            );
            let mut arguments = observer_container_arguments(
                &self.image,
                &name,
                &owner,
                inputs.root(),
                reports,
                databases,
            );
            if matching == Matching::FirstMatch {
                arguments.push(FIRST_MATCH_OPTION.to_owned());
            }
            arguments.extend(scan_options.words().iter().cloned());
            for (input, report, _) in chunk {
                arguments.push(input.clone());
                arguments.push(report.clone());
            }
            let chunk_reports: Vec<&Path> = chunk
                .iter()
                .map(|(_, _, report)| report.as_path())
                .collect();
            match self.run_container(&name, &arguments, reports, &chunk_reports) {
                Ok(()) => Ok(true),
                Err(ObserverError::DockerFailed { output, .. })
                    if output
                        .status
                        .code()
                        .is_none_or(|code| !DOCKER_COULD_NOT_RUN_THE_CONTAINER.contains(&code)) =>
                {
                    interrupted = Some(output);
                    Ok(false)
                }
                Err(error) => Err(error),
            }
        })?;
        Ok(interrupted.map_or(
            BatchOutcome::EveryInputObserved,
            BatchOutcome::SomeInputsNotObserved,
        ))
    }

    fn run_container(
        &self,
        name: &str,
        arguments: &[String],
        reports: &Path,
        chunk_reports: &[&Path],
    ) -> Result<(), ObserverError> {
        let Some(time_limit_per_input) = self.time_limit_per_input else {
            let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
            return docker(RUN_STEP, &borrowed).map(|_| ());
        };
        let error_log_path = observer_error_log(reports);
        let not_started = |error| ObserverError::DockerNotStarted {
            step: RUN_STEP,
            error,
        };
        let error_log = no_follow::create(&error_log_path).map_err(not_started)?;
        let mut command = Command::new("docker");
        command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(error_log);
        let outcome = run_until_stalled(
            command,
            || {
                chunk_reports
                    .iter()
                    .filter(|report| report.is_file())
                    .count()
            },
            time_limit_per_input,
            TIME_LIMIT_TO_STOP,
            |_| stop_container(name),
        )
        .map_err(not_started)?;
        let mut stderr = read_error_log(&error_log_path).unwrap_or_else(|unreadable| {
            format!("cannot read the observer's errors: {unreadable}\n").into_bytes()
        });
        let _ = fs::remove_file(&error_log_path);
        let status = match outcome {
            RunUntilStalled::Finished(status) if status.success() => return Ok(()),
            RunUntilStalled::Finished(status) => status,
            RunUntilStalled::NotStopped => {
                let _ = fs::remove_file(&error_log_path);
                return Err(ObserverError::NotStopped {
                    container: name.to_owned(),
                });
            }
            RunUntilStalled::Stalled => {
                stderr.extend_from_slice(
                    format!(
                        "the observer reported on no further input within {} s and was stopped\n",
                        time_limit_per_input.as_secs()
                    )
                    .as_bytes(),
                );
                stalled_status()
            }
        };
        Err(ObserverError::DockerFailed {
            step: RUN_STEP,
            output: Output {
                status,
                stdout: Vec::new(),
                stderr,
            },
        })
    }
}

#[must_use]
pub fn observer_error_log(reports: &Path) -> PathBuf {
    let mut name = reports.file_name().unwrap_or_default().to_os_string();
    name.push(OBSERVER_ERROR_LOG_SUFFIX);
    reports.with_file_name(name)
}

fn read_error_log(path: &Path) -> io::Result<Vec<u8>> {
    let mut errors = Vec::new();
    no_follow::open(path)?.read_to_end(&mut errors)?;
    Ok(errors)
}

pub fn run_chunks_until_one_fails<T, E>(
    items: &[T],
    chunk_size: usize,
    mut run_chunk: impl FnMut(&[T]) -> Result<bool, E>,
) -> Result<bool, E> {
    for chunk in items.chunks(chunk_size) {
        if !run_chunk(chunk)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn stop_container(name: &str) -> bool {
    let killed = Command::new("docker")
        .args(["kill", name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    killed || !container_is_running(name)
}

fn container_is_running(name: &str) -> bool {
    Command::new("docker")
        .args([
            "container",
            "inspect",
            "--format",
            "{{.State.Running}}",
            name,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|output| output.status.success() && output.stdout.starts_with(b"true"))
}

pub fn run_until_stalled(
    mut command: Command,
    progress: impl Fn() -> usize,
    time_limit_without_progress: Duration,
    time_limit_to_stop: Duration,
    stop: impl FnOnce(&mut Child) -> bool,
) -> io::Result<RunUntilStalled> {
    let mut child = command.spawn()?;
    let mut last_progress = progress();
    let mut last_progress_at = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(RunUntilStalled::Finished(status));
        }
        let now_reported = progress();
        if now_reported != last_progress {
            last_progress = now_reported;
            last_progress_at = Instant::now();
        } else if last_progress_at.elapsed() > time_limit_without_progress {
            let stop_confirmed = stop(&mut child);
            let stopped = wait_for(&mut child, time_limit_to_stop)?.is_some();
            if stop_confirmed && stopped {
                return Ok(RunUntilStalled::Stalled);
            }
            if !stopped {
                child.kill()?;
                child.wait()?;
            }
            return Ok(RunUntilStalled::NotStopped);
        }
        std::thread::sleep(STALL_CHECK_INTERVAL);
    }
}

fn wait_for(child: &mut Child, time_limit: Duration) -> io::Result<Option<ExitStatus>> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if started.elapsed() >= time_limit {
            return Ok(None);
        }
        std::thread::sleep(STALL_CHECK_INTERVAL);
    }
}

fn stalled_status() -> ExitStatus {
    ExitStatus::from_raw(WAIT_STATUS_OF_EXIT_CODE_124)
}

const WAIT_STATUS_OF_EXIT_CODE_124: i32 = 0x7c00;

#[must_use]
pub fn observer_container_arguments(
    image: &str,
    name: &str,
    owner: &str,
    inputs: &Path,
    reports: &Path,
    databases: &Path,
) -> Vec<String> {
    [
        "run".to_owned(),
        "--rm".to_owned(),
        "--name".to_owned(),
        name.to_owned(),
        "--label".to_owned(),
        CONTAINER_LABEL.to_owned(),
        "--network".to_owned(),
        "none".to_owned(),
        "--read-only".to_owned(),
        "--tmpfs".to_owned(),
        OBSERVER_TEMPORARY_SPACE.to_owned(),
        "--cap-drop".to_owned(),
        "ALL".to_owned(),
        "--security-opt".to_owned(),
        "no-new-privileges".to_owned(),
        "--memory".to_owned(),
        OBSERVER_MEMORY.to_owned(),
        "--memory-swap".to_owned(),
        OBSERVER_MEMORY.to_owned(),
        "--pids-limit".to_owned(),
        OBSERVER_PROCESSES.to_owned(),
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
    let mut rounds_without_any_report = 0_usize;
    while !pending.is_empty() {
        observe(&pending)?;
        let last_reported = pending.iter().rposition(|input| reported(*input));
        if last_reported.is_none() && (0..count).all(|input| !reported(input)) {
            rounds_without_any_report = rounds_without_any_report.saturating_add(1);
            if rounds_without_any_report >= ROUNDS_WITHOUT_ANY_REPORT_BEFORE_GIVING_UP {
                break;
            }
        }
        let crashed_on = last_reported.map_or(0, |last| last.saturating_add(1));
        pending = pending
            .get(crashed_on.saturating_add(1)..)
            .unwrap_or_default()
            .to_vec();
    }
    Ok((0..count).map(reported).collect())
}

const ROUNDS_WITHOUT_ANY_REPORT_BEFORE_GIVING_UP: usize = 2;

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
            Self::NotStopped { container } => write!(
                formatter,
                "the stalled reference observer {container} could not be confirmed stopped; the run stops rather than scan beside it"
            ),
        }
    }
}

impl std::error::Error for ObserverError {}
