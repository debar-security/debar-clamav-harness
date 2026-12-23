use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::io::Read;
use std::num::NonZeroUsize;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::inputs::Inputs;
use crate::matching::Matching;
use crate::no_follow;
use crate::scan_options::{ScanOptions, SizeLimitsInForce};
use crate::side_by_side::side_by_side;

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
const OBSERVER_LOCALE: &str = "LC_ALL=C";
const STALL_CHECK_INTERVAL: Duration = Duration::from_millis(200);
const TIME_LIMIT_TO_STOP: Duration = Duration::from_secs(60);
const TIME_LIMIT_PER_DOCKER_CALL: Duration = Duration::from_secs(20);
const OBSERVER_ERROR_LOG_SUFFIX: &str = ".observer-errors.log";

static CONTAINERS_STARTED: AtomicUsize = AtomicUsize::new(0);
static FIRST_CONTAINER_NAMED_AT: LazyLock<SystemTime> = LazyLock::new(SystemTime::now);
const INDEPENDENT_EXTRACTOR_IN_IMAGE: &str = "/usr/local/bin/independent-extract";
const EXTRACTED_MOUNT: &str = "/extracted";
const EXTRACTOR_MAX_FILE_SIZE_VARIABLE: &str = "INDEPENDENT_EXTRACT_REFERENCE_MAX_FILE_SIZE";
const EXTRACTOR_MAX_SCAN_SIZE_VARIABLE: &str = "INDEPENDENT_EXTRACT_REFERENCE_MAX_SCAN_SIZE";
const TRUST_PROBE_MOUNT: &str = "/trust-probe.hsb";
const TRUST_PROBE_OPTION: &str = "--trust-probe";
const CONTEXT_BOUND_SIGNATURES_IN_IMAGE: &str = "/usr/local/bin/context-bound-signatures";

#[derive(Debug)]
pub struct Observer {
    image: String,
    time_limit_per_input: Option<Duration>,
    run_labels: Vec<String>,
    containers_at_once: NonZeroUsize,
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
            run_labels: Vec::new(),
            containers_at_once: NonZeroUsize::MIN,
        }
    }

    #[must_use]
    pub fn with_run_label(mut self, label: String) -> Self {
        self.run_labels.push(label);
        self
    }

    #[must_use]
    pub fn with_containers_at_once(mut self, containers_at_once: NonZeroUsize) -> Self {
        self.containers_at_once = containers_at_once;
        self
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
        let arguments = database_copy_arguments(&self.image, &self.run_labels);
        let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let created = docker("create a container to copy the databases from", &borrowed)?;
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
        self.observe_with(inputs, reports, databases, matching, scan_options.words())
    }

    pub fn observe_with(
        &self,
        inputs: &Inputs,
        reports: &Path,
        databases: &Path,
        matching: Matching,
        scan_words: &[String],
    ) -> Result<Vec<PathBuf>, ObserverError> {
        self.observe_every_input(
            inputs,
            &Observation {
                reports,
                databases,
                matching,
                scan_words,
                trust_probe: None,
            },
        )
    }

    pub fn observe_probing_trust(
        &self,
        inputs: &Inputs,
        reports: &Path,
        databases: &Path,
        scan_words: &[String],
        trust_probe: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        self.observe_every_input(
            inputs,
            &Observation {
                reports,
                databases,
                matching: Matching::EveryMatch,
                scan_words,
                trust_probe: Some(trust_probe),
            },
        )
    }

    pub fn context_bound_signatures(
        &self,
        databases: &Path,
    ) -> Result<BTreeSet<String>, ObserverError> {
        let mut arguments = vec!["run".to_owned(), "--rm".to_owned()];
        arguments.extend(labels(&self.run_labels));
        arguments.extend(
            [
                "--network",
                "none",
                "--volume",
                &format!("{}:{DATABASE_MOUNT}:ro", databases.display()),
                "--entrypoint",
                CONTEXT_BOUND_SIGNATURES_IN_IMAGE,
                &self.image,
            ]
            .map(str::to_owned),
        );
        let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let listed = docker(
            "list the signatures that carry a container condition",
            &borrowed,
        )?;
        Ok(String::from_utf8_lossy(&listed.stdout)
            .lines()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect())
    }

    fn observe_every_input(
        &self,
        inputs: &Inputs,
        scan: &Observation<'_>,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        let every_input: Vec<usize> = (0..inputs.relative_paths().len()).collect();
        let batches: Vec<&[usize]> = every_input.chunks(INPUTS_PER_CONTAINER).collect();
        side_by_side(self.containers_at_once, batches.len(), |number| {
            let batch = batches.get(number).copied().unwrap_or_default();
            match self.observe_batch(inputs, scan, batch)? {
                BatchOutcome::EveryInputObserved => Ok(()),
                BatchOutcome::SomeInputsNotObserved(output) => Err(ObserverError::DockerFailed {
                    step: RUN_STEP,
                    output,
                }),
            }
        })?;
        Ok(every_input
            .iter()
            .map(|index| report_path(scan.reports, *index))
            .collect())
    }

    pub fn observe_each(
        &self,
        inputs: &Inputs,
        reports: &Path,
        databases: &Path,
        matching: Matching,
        scan_options: &ScanOptions,
    ) -> Result<Vec<Option<PathBuf>>, ObserverError> {
        let scan = Observation {
            reports,
            databases,
            matching,
            scan_words: scan_options.words(),
            trust_probe: None,
        };
        let observed = observe_until_settled(
            inputs.relative_paths().len(),
            |batch| self.observe_batch(inputs, &scan, batch).map(|_| ()),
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
        scan: &Observation<'_>,
        batch: &[usize],
    ) -> Result<BatchOutcome, ObserverError> {
        let Observation {
            reports,
            databases,
            matching,
            scan_words,
            trust_probe,
        } = *scan;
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
            let name = observer_container_name(
                std::process::id(),
                *FIRST_CONTAINER_NAMED_AT,
                CONTAINERS_STARTED.fetch_add(1, Ordering::Relaxed),
            );
            let mut arguments = observer_container_arguments(
                &self.image,
                &name,
                &self.run_labels,
                &owner,
                inputs.root(),
                reports,
                databases,
            );
            if let Some(trust_probe) = trust_probe {
                let image = arguments.pop().unwrap_or_default();
                arguments.push("--volume".to_owned());
                arguments.push(format!("{}:{TRUST_PROBE_MOUNT}:ro", trust_probe.display()));
                arguments.push(image);
                arguments.push(TRUST_PROBE_OPTION.to_owned());
                arguments.push(TRUST_PROBE_MOUNT.to_owned());
            }
            if matching == Matching::FirstMatch {
                arguments.push(FIRST_MATCH_OPTION.to_owned());
            }
            arguments.extend(scan_words.iter().cloned());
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
            || reports_written(chunk_reports),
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
            RunUntilStalled::Finished(status) => {
                if !container_has_stopped(name) {
                    return Err(ObserverError::NotStopped {
                        container: name.to_owned(),
                    });
                }
                status
            }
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
    for step in [vec!["kill", name], vec!["rm", "--force", name]] {
        let mut command = Command::new("docker");
        command.args(step);
        let _ = output_within(command, TIME_LIMIT_PER_DOCKER_CALL);
    }
    let started = Instant::now();
    while started.elapsed() < TIME_LIMIT_TO_STOP {
        if container_is_gone(name) {
            return true;
        }
        std::thread::sleep(STALL_CHECK_INTERVAL);
    }
    false
}

fn container_has_stopped(name: &str) -> bool {
    let mut command = Command::new("docker");
    command.args([
        "container",
        "inspect",
        "--format",
        "{{.State.Running}}",
        name,
    ]);
    output_within(command, TIME_LIMIT_PER_DOCKER_CALL).is_ok_and(|answer| {
        answer.is_some_and(|output| {
            if output.status.success() {
                output.stdout.trim_ascii() == b"false"
            } else {
                String::from_utf8_lossy(&output.stderr).contains("No such container")
            }
        })
    })
}

fn container_is_gone(name: &str) -> bool {
    let mut command = Command::new("docker");
    command.args(["container", "inspect", name]);
    output_within(command, TIME_LIMIT_PER_DOCKER_CALL).is_ok_and(|answer| {
        answer.is_some_and(|output| {
            !output.status.success()
                && String::from_utf8_lossy(&output.stderr).contains("No such container")
        })
    })
}

pub fn output_within(mut command: Command, time_limit: Duration) -> io::Result<Option<Output>> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if wait_for(&mut child, time_limit)?.is_none() {
        child.kill()?;
        child.wait()?;
        return Ok(None);
    }
    child.wait_with_output().map(Some)
}

fn reports_written(reports: &[&Path]) -> io::Result<usize> {
    let mut written = 0_usize;
    for report in reports {
        match fs::symlink_metadata(report) {
            Ok(_) => written = written.saturating_add(1),
            Err(missing) if missing.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(written)
}

pub fn run_until_stalled(
    mut command: Command,
    progress: impl Fn() -> io::Result<usize>,
    time_limit_without_progress: Duration,
    time_limit_to_stop: Duration,
    stop: impl FnOnce(&mut Child) -> bool,
) -> io::Result<RunUntilStalled> {
    let mut child = command.spawn()?;
    match watch(&mut child, progress, time_limit_without_progress) {
        Ok(Watched::Finished(status)) => Ok(RunUntilStalled::Finished(status)),
        Ok(Watched::Stalled) => stop_within(&mut child, time_limit_to_stop, stop),
        Err(watch_failed) => match stop_within(&mut child, time_limit_to_stop, stop)? {
            RunUntilStalled::NotStopped => Err(io::Error::other(format!(
                "{watch_failed}; the observer may still be alive: its stop could not be confirmed"
            ))),
            RunUntilStalled::Finished(_) | RunUntilStalled::Stalled => Err(watch_failed),
        },
    }
}

enum Watched {
    Finished(ExitStatus),
    Stalled,
}

fn watch(
    child: &mut Child,
    progress: impl Fn() -> io::Result<usize>,
    time_limit_without_progress: Duration,
) -> io::Result<Watched> {
    let mut last_progress = progress()?;
    let mut last_progress_at = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Watched::Finished(status));
        }
        let now_reported = progress()?;
        if now_reported != last_progress {
            last_progress = now_reported;
            last_progress_at = Instant::now();
        } else if last_progress_at.elapsed() > time_limit_without_progress {
            return Ok(Watched::Stalled);
        }
        std::thread::sleep(STALL_CHECK_INTERVAL);
    }
}

fn stop_within(
    child: &mut Child,
    time_limit_to_stop: Duration,
    stop: impl FnOnce(&mut Child) -> bool,
) -> io::Result<RunUntilStalled> {
    let stop_confirmed = stop(child);
    let stopped = wait_for(child, time_limit_to_stop)?.is_some();
    if stop_confirmed && stopped {
        return Ok(RunUntilStalled::Stalled);
    }
    if !stopped {
        child.kill()?;
        child.wait()?;
    }
    Ok(RunUntilStalled::NotStopped)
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
pub fn observer_container_name(
    process: u32,
    first_named_at: SystemTime,
    containers_before: usize,
) -> String {
    let nanoseconds = first_named_at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    format!("harness-observer-{process}-{nanoseconds}-{containers_before}")
}

#[must_use]
pub fn observer_container_arguments(
    image: &str,
    name: &str,
    run_labels: &[String],
    owner: &str,
    inputs: &Path,
    reports: &Path,
    databases: &Path,
) -> Vec<String> {
    let mut arguments = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "--name".to_owned(),
        name.to_owned(),
    ];
    arguments.extend(labels(run_labels));
    arguments.extend([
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
        "--env".to_owned(),
        OBSERVER_LOCALE.to_owned(),
        "--volume".to_owned(),
        format!("{}:{INPUT_MOUNT}:ro", inputs.display()),
        "--volume".to_owned(),
        format!("{}:{REPORT_MOUNT}", reports.display()),
        "--volume".to_owned(),
        format!("{}:{DATABASE_MOUNT}:ro", databases.display()),
        image.to_owned(),
    ]);
    arguments
}

#[must_use]
pub fn database_copy_arguments(image: &str, run_labels: &[String]) -> Vec<String> {
    let mut arguments = vec!["create".to_owned()];
    arguments.extend(labels(run_labels));
    arguments.extend(["--network".to_owned(), "none".to_owned(), image.to_owned()]);
    arguments
}

fn labels(run_labels: &[String]) -> Vec<String> {
    std::iter::once(CONTAINER_LABEL)
        .chain(run_labels.iter().map(String::as_str))
        .flat_map(|label| ["--label".to_owned(), label.to_owned()])
        .collect()
}

#[derive(Clone, Copy)]
struct Observation<'scan> {
    reports: &'scan Path,
    databases: &'scan Path,
    matching: Matching,
    scan_words: &'scan [String],
    trust_probe: Option<&'scan Path>,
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

impl Observer {
    pub fn extract_independently(
        &self,
        objects: &Inputs,
        extracted: &Path,
        size_limits_of_the_run: SizeLimitsInForce,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        let [file_size_limit, scan_size_limit] =
            extractor_size_limit_environment(size_limits_of_the_run);
        let owner = owner_of(extracted)?;
        let input_volume = format!("{}:{INPUT_MOUNT}:ro", objects.root().display());
        let extracted_volume = format!("{}:{EXTRACTED_MOUNT}", extracted.display());
        let directories: Vec<String> = (0..objects.relative_paths().len())
            .map(|index| index.to_string())
            .collect();
        let pairs: Vec<(String, &String)> = objects
            .relative_paths()
            .iter()
            .map(|relative| format!("{INPUT_MOUNT}/{}", relative.display()))
            .zip(&directories)
            .collect();
        for batch in pairs.chunks(INPUTS_PER_CONTAINER) {
            let mut arguments: Vec<String> = [
                "run",
                "--rm",
                "--network",
                "none",
                "--user",
                &owner,
                "--volume",
                &input_volume,
                "--volume",
                &extracted_volume,
                "--env",
                &file_size_limit,
                "--env",
                &scan_size_limit,
                "--entrypoint",
                INDEPENDENT_EXTRACTOR_IN_IMAGE,
                &self.image,
            ]
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect();
            for (object, directory) in batch {
                arguments.push(object.clone());
                arguments.push(format!("{EXTRACTED_MOUNT}/{directory}"));
            }
            let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
            docker(
                "extract the objects independently of the reference",
                &borrowed,
            )?;
        }
        Ok(directories
            .iter()
            .map(|directory| extracted.join(directory))
            .collect())
    }
}

#[must_use]
pub fn extractor_size_limit_environment(size_limits_of_the_run: SizeLimitsInForce) -> [String; 2] {
    let in_force = |limit: Option<u64>| limit.map_or_else(String::new, |bytes| bytes.to_string());
    [
        format!(
            "{EXTRACTOR_MAX_FILE_SIZE_VARIABLE}={}",
            in_force(size_limits_of_the_run.file_size)
        ),
        format!(
            "{EXTRACTOR_MAX_SCAN_SIZE_VARIABLE}={}",
            in_force(size_limits_of_the_run.scan_size)
        ),
    ]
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
            Self::NotStopped { container } => write!(
                formatter,
                "the stalled reference observer {container} could not be confirmed stopped; the run stops rather than scan beside it"
            ),
        }
    }
}

impl std::error::Error for ObserverError {}
