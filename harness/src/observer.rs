use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::answers::{
    About, Answer, AnswerBook, AnswersByQuestion, AnswersError, Asking, is_whole,
    times_of_scans_run_one_after_another,
};
use crate::inputs::{Inputs, InputsError};
use crate::matching::Matching;
use crate::moment::Moment;
use crate::no_follow;
use crate::question::{ContainerRun, Databases, Handed, Question, Unseen, content_of_file};
use crate::scan_options::{ScanOptions, SizeLimitsInForce};
use crate::side_by_side::side_by_side;

pub const PINNED_IMAGE: &str = include_str!("../../observer-image");
const DATABASE_DIRECTORY_IN_IMAGE: &str = "/var/lib/clamav/.";
const DATABASE_MOUNT: &str = "/var/lib/clamav";
const INPUT_MOUNT: &str = "/input";
const REPORT_MOUNT: &str = "/reports";
const INPUTS_PER_CONTAINER: usize = 2000;
const TIMES_ASKED_BEFORE_AN_ANSWER_IS_KEPT: usize = 2;
const FIRST_MATCH_OPTION: &str = "--first-match";
const CLEAN_CACHE_OFF: &str = "--disable-cache";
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
    answers: AnswerBook,
}

#[derive(Debug)]
pub struct Observed {
    pub report: PathBuf,
    pub asked_at: Moment,
}

#[derive(Clone, Copy)]
pub struct WayToMatch<'reports> {
    pub matching: Matching,
    pub reports: &'reports Path,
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
    Unreadable(InputsError),
    Report {
        path: PathBuf,
        error: io::Error,
    },
    Answers(AnswersError),
}

impl Observer {
    #[must_use]
    pub fn new(image: &str) -> Self {
        Self {
            image: image.trim().to_owned(),
            time_limit_per_input: None,
            run_labels: Vec::new(),
            containers_at_once: NonZeroUsize::MIN,
            answers: AnswerBook::new(None, Asking::default(), Moment::now(), None),
        }
    }

    #[must_use]
    pub fn with_answers(mut self, answers: AnswerBook) -> Self {
        self.answers = answers;
        self
    }

    pub fn write_answers(&self) -> Result<(), ObserverError> {
        self.answers.write().map_err(ObserverError::Answers)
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

    pub fn observe_in_each_way(
        &self,
        inputs: &Inputs,
        ways: &[WayToMatch<'_>],
        databases: &Databases,
        scan_options: &ScanOptions,
    ) -> Result<Vec<Vec<Observed>>, ObserverError> {
        let observations: Vec<Observation<'_>> = ways
            .iter()
            .map(|way| Observation {
                reports: way.reports,
                databases,
                matching: way.matching,
                scan_words: scan_options.words(),
                trust_probe: None,
            })
            .collect();
        self.observe_every_input(inputs, &observations)
    }

    pub fn observe_with(
        &self,
        inputs: &Inputs,
        reports: &Path,
        databases: &Databases,
        matching: Matching,
        scan_words: &[String],
    ) -> Result<Vec<PathBuf>, ObserverError> {
        self.reports_of(
            inputs,
            Observation {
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
        databases: &Databases,
        scan_words: &[String],
        trust_probe: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        self.reports_of(
            inputs,
            Observation {
                reports,
                databases,
                matching: Matching::EveryMatch,
                scan_words,
                trust_probe: Some(trust_probe),
            },
        )
    }

    fn reports_of(
        &self,
        inputs: &Inputs,
        observation: Observation<'_>,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        Ok(self
            .observe_every_input(inputs, &[observation])?
            .into_iter()
            .flatten()
            .map(|observed| observed.report)
            .collect())
    }

    pub fn context_bound_signatures(
        &self,
        databases: &Databases,
    ) -> Result<BTreeSet<String>, ObserverError> {
        let question = question_of_the_context_bound_signatures(&self.image, databases);
        let kept = self.kept_answers(&question, |about| *about == About::Databases)?;
        let (listed, whole) = match kept.get(&About::Databases) {
            Some(answer) if self.answers.asking() == Asking::WhatIsNotKept => {
                (answer.text.clone(), Some(answer.clone()))
            }
            kept => {
                let mut lists = Vec::new();
                for _ in 0..self.times_asked(&question) {
                    let started = SystemTime::now();
                    let list = self.list_context_bound_signatures(&question)?;
                    lists.push((list, started.elapsed().ok()));
                }
                (
                    lists.first().map_or_default(|(list, _)| list.clone()),
                    self.whole_answer(&question, &About::Databases, kept, lists)?,
                )
            }
        };
        self.answers
            .use_answers(
                &question,
                whole
                    .map(|answer| (About::Databases, answer))
                    .into_iter()
                    .collect(),
            )
            .map_err(ObserverError::Answers)?;
        Ok(listed
            .lines()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect())
    }

    fn times_asked(&self, question: &Question) -> usize {
        if self.answers.writes(question) {
            TIMES_ASKED_BEFORE_AN_ANSWER_IS_KEPT
        } else {
            1
        }
    }

    fn whole_answer(
        &self,
        question: &Question,
        about: &About,
        kept: Option<&Answer>,
        answers: Vec<(String, Option<Duration>)>,
    ) -> Result<Option<Answer>, ObserverError> {
        for (answer, _) in &answers {
            refuse_another_answer(about, kept, answer)?;
        }
        if !self.answers.writes(question) {
            return Ok(None);
        }
        if !is_whole(&answers) {
            eprintln!(
                "harness: the reference's answer on {about} is not kept: it differed the second time, or neither time was shown to end well within its time limits"
            );
            return Ok(None);
        }
        Ok(answers.into_iter().next().map(|(text, _)| Answer {
            asked_at: self.answers.asked_at(),
            text,
        }))
    }

    fn list_context_bound_signatures(&self, question: &Question) -> Result<String, ObserverError> {
        let arguments = question.container_arguments(&ContainerRun {
            name: "",
            labels: &every_label(&self.run_labels),
            owner: "",
            inputs: Path::new(""),
            reports: Path::new(""),
        });
        let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let listed = docker(
            "list the signatures that carry a container condition",
            &borrowed,
        )?;
        Ok(String::from_utf8_lossy(&listed.stdout).into_owned())
    }

    fn kept_answers(
        &self,
        question: &Question,
        wanted: impl Fn(&About) -> bool,
    ) -> Result<AnswersByQuestion, ObserverError> {
        if self.answers.takes_part_in(question) {
            self.answers
                .kept(question, wanted)
                .map_err(ObserverError::Answers)
        } else {
            Ok(AnswersByQuestion::new())
        }
    }

    fn observe_every_input(
        &self,
        inputs: &Inputs,
        observations: &[Observation<'_>],
    ) -> Result<Vec<Vec<Observed>>, ObserverError> {
        let questions = observations
            .iter()
            .map(|observation| question_of(&self.image, observation))
            .collect::<Result<Vec<_>, _>>()?;
        let about = if questions
            .iter()
            .any(|question| self.answers.takes_part_in(question))
        {
            each_input(inputs)?
        } else {
            Vec::new()
        };
        let wanted: BTreeSet<&About> = about.iter().collect();
        let kept = questions
            .iter()
            .map(|question| self.kept_answers(question, |about| wanted.contains(about)))
            .collect::<Result<Vec<_>, _>>()?;
        let (answered, to_ask): (Vec<usize>, Vec<usize>) = (0..inputs.relative_paths().len())
            .partition(|index| {
                self.answers.asking() == Asking::WhatIsNotKept
                    && about
                        .get(*index)
                        .is_some_and(|about| answered_at_one_moment(&kept, about))
            });
        if !about.is_empty() {
            eprintln!(
                "harness: the reference is asked on {} of {} inputs; its answers on the others are kept ones",
                to_ask.len(),
                about.len()
            );
        }
        observations
            .iter()
            .zip(&questions)
            .zip(&kept)
            .map(|((observation, question), kept)| {
                let observing = Observing {
                    inputs,
                    about: &about,
                    reports: observation.reports,
                    question,
                    kept,
                };
                self.answer(&observing, &answered, &to_ask)
            })
            .collect()
    }

    fn answer(
        &self,
        observing: &Observing<'_>,
        answered: &[usize],
        to_ask: &[usize],
    ) -> Result<Vec<Observed>, ObserverError> {
        let mut observed = BTreeMap::new();
        let mut used = AnswersByQuestion::new();
        for index in answered {
            let Some((about, answer)) = observing
                .about
                .get(*index)
                .and_then(|about| observing.kept.get_key_value(about))
            else {
                continue;
            };
            let report = report_path(observing.reports, *index);
            no_follow::create(&report)
                .and_then(|mut file| file.write_all(answer.text.as_bytes()))
                .map_err(|error| ObserverError::Report {
                    path: report.clone(),
                    error,
                })?;
            observed.insert(*index, answer.asked_at);
            used.insert(about.clone(), answer.clone());
        }
        let scans_an_input = self.times_asked(observing.question);
        let batches: Vec<&[usize]> = to_ask
            .chunks(INPUTS_PER_CONTAINER.div_euclid(scans_an_input))
            .collect();
        for whole in side_by_side(self.containers_at_once, &batches, |_, batch| {
            self.ask(observing, batch, scans_an_input)
        })? {
            used.extend(whole);
        }
        observed.extend(to_ask.iter().map(|index| (*index, self.answers.asked_at())));
        self.answers
            .use_answers(observing.question, used)
            .map_err(ObserverError::Answers)?;
        Ok(observed
            .into_iter()
            .map(|(index, asked_at)| Observed {
                report: report_path(observing.reports, index),
                asked_at,
            })
            .collect())
    }

    fn ask(
        &self,
        observing: &Observing<'_>,
        batch: &[usize],
        scans_an_input: usize,
    ) -> Result<AnswersByQuestion, ObserverError> {
        let scans: Vec<Scan> = (0..scans_an_input)
            .flat_map(|round| {
                let in_turn = batch.iter().map(move |input| Scan {
                    input: *input,
                    round,
                });
                let turns: Vec<Scan> = if round == 0 {
                    in_turn.collect()
                } else {
                    in_turn.rev().collect()
                };
                turns
            })
            .collect();
        let started = SystemTime::now();
        match self.observe_batch(
            observing.inputs,
            observing.question,
            observing.reports,
            &scans,
        )? {
            BatchOutcome::EveryInputObserved => {}
            BatchOutcome::SomeInputsNotObserved(output) => {
                return Err(ObserverError::DockerFailed {
                    step: RUN_STEP,
                    output,
                });
            }
        }
        if observing.about.is_empty() {
            return Ok(AnswersByQuestion::new());
        }
        self.whole_answers(observing, started, &scans)
    }

    fn whole_answers(
        &self,
        observing: &Observing<'_>,
        started: SystemTime,
        scans: &[Scan],
    ) -> Result<AnswersByQuestion, ObserverError> {
        let ended: Vec<Option<SystemTime>> = scans
            .iter()
            .map(|scan| {
                fs::symlink_metadata(scan.report(observing.reports))
                    .and_then(|report| report.modified())
                    .ok()
            })
            .collect();
        let times = times_of_scans_run_one_after_another(started, &ended);
        let mut answers: BTreeMap<usize, Vec<(String, Option<Duration>)>> = BTreeMap::new();
        for (scan, time) in scans.iter().zip(times) {
            let path = scan.report(observing.reports);
            let read = read_report_text(&path).and_then(|text| {
                if scan.round > 0 {
                    fs::remove_file(&path)?;
                }
                Ok(text)
            });
            let text = read.map_err(|error| ObserverError::Report { path, error })?;
            answers.entry(scan.input).or_default().push((text, time));
        }
        let mut whole = AnswersByQuestion::new();
        for (input, answers) in answers {
            let Some(about) = observing.about.get(input) else {
                continue;
            };
            whole.extend(
                self.whole_answer(
                    observing.question,
                    about,
                    observing.kept.get(about),
                    answers,
                )?
                .map(|answer| (about.clone(), answer)),
            );
        }
        Ok(whole)
    }

    pub fn observe_each(
        &self,
        inputs: &Inputs,
        reports: &Path,
        databases: &Databases,
        matching: Matching,
        scan_options: &ScanOptions,
    ) -> Result<Vec<Option<PathBuf>>, ObserverError> {
        let question = question_of(
            &self.image,
            &Observation {
                reports,
                databases,
                matching,
                scan_words: scan_options.words(),
                trust_probe: None,
            },
        )?;
        let observed = observe_until_settled(
            inputs.relative_paths().len(),
            |batch| {
                let scans: Vec<Scan> = batch
                    .iter()
                    .map(|input| Scan {
                        input: *input,
                        round: 0,
                    })
                    .collect();
                self.observe_batch(inputs, &question, reports, &scans)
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
        question: &Question,
        reports: &Path,
        batch: &[Scan],
    ) -> Result<BatchOutcome, ObserverError> {
        let owner = owner_of(reports)?;
        let labels = every_label(&self.run_labels);
        let pairs: Vec<(String, String, PathBuf)> = batch
            .iter()
            .filter_map(|scan| {
                let relative = inputs.relative_paths().get(scan.input)?;
                Some((
                    input_in_the_container(relative),
                    format!("{REPORT_MOUNT}/{}", scan.report_name()),
                    scan.report(reports),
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
            let mut arguments = question.container_arguments(&ContainerRun {
                name: &name,
                labels: &labels,
                owner: &owner,
                inputs: inputs.root(),
                reports,
            });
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
pub fn database_copy_arguments(image: &str, run_labels: &[String]) -> Vec<String> {
    let mut arguments = vec!["create".to_owned()];
    arguments.extend(labels(run_labels));
    arguments.extend(["--network".to_owned(), "none".to_owned(), image.to_owned()]);
    arguments
}

fn labels(run_labels: &[String]) -> Vec<String> {
    every_label(run_labels)
        .into_iter()
        .flat_map(|label| ["--label".to_owned(), label])
        .collect()
}

pub fn question_of(image: &str, observation: &Observation<'_>) -> Result<Question, ObserverError> {
    let word = |word: &str| Handed::Word(word.to_owned());
    let mut handed: Vec<Handed> = vec![
        word("run"),
        word("--rm"),
        Handed::Unseen(Unseen::ContainerName),
        Handed::Unseen(Unseen::Labels),
    ];
    handed.extend(
        [
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            OBSERVER_TEMPORARY_SPACE,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--memory",
            OBSERVER_MEMORY,
            "--memory-swap",
            OBSERVER_MEMORY,
            "--pids-limit",
            OBSERVER_PROCESSES,
        ]
        .map(word),
    );
    handed.extend([
        Handed::Unseen(Unseen::ReportsOwner),
        word("--env"),
        word(OBSERVER_LOCALE),
        Handed::EachInputAt(INPUT_MOUNT),
        Handed::Unseen(Unseen::ReportsAt(REPORT_MOUNT)),
        observation.databases.handed_at(DATABASE_MOUNT),
    ]);
    if let Some(trust_probe) = observation.trust_probe {
        handed.push(Handed::Content {
            path: trust_probe.to_owned(),
            mounted_at: TRUST_PROBE_MOUNT,
            content: content_of_file(trust_probe).map_err(|error| ObserverError::Report {
                path: trust_probe.to_owned(),
                error,
            })?,
        });
    }
    handed.push(Handed::Image(image.to_owned()));
    if observation.trust_probe.is_some() {
        handed.extend([TRUST_PROBE_OPTION, TRUST_PROBE_MOUNT].map(word));
    }
    if observation.matching == Matching::FirstMatch {
        handed.push(word(FIRST_MATCH_OPTION));
    }
    handed.extend(observation.scan_words.iter().map(|given| word(given)));
    if !observation
        .scan_words
        .iter()
        .any(|given| given == CLEAN_CACHE_OFF)
    {
        handed.push(word(CLEAN_CACHE_OFF));
    }
    Ok(Question::new(handed))
}

fn question_of_the_context_bound_signatures(image: &str, databases: &Databases) -> Question {
    let word = |word: &str| Handed::Word(word.to_owned());
    Question::new(vec![
        word("run"),
        word("--rm"),
        Handed::Unseen(Unseen::Labels),
        word("--network"),
        word("none"),
        databases.handed_at(DATABASE_MOUNT),
        word("--entrypoint"),
        word(CONTEXT_BOUND_SIGNATURES_IN_IMAGE),
        Handed::Image(image.to_owned()),
    ])
}

fn each_input(inputs: &Inputs) -> Result<Vec<About>, ObserverError> {
    inputs
        .relative_paths()
        .iter()
        .map(|relative| {
            let path = inputs.root().join(relative);
            let content = content_of_file(&path).map_err(|error| {
                ObserverError::Unreadable(InputsError::Unreadable { path, error })
            })?;
            Ok(About::Input {
                name: input_in_the_container(relative),
                content,
            })
        })
        .collect()
}

fn input_in_the_container(relative: &Path) -> String {
    format!("{INPUT_MOUNT}/{}", relative.display())
}

fn answered_at_one_moment(kept: &[AnswersByQuestion], about: &About) -> bool {
    let moments: Option<BTreeSet<Moment>> = kept
        .iter()
        .map(|answers| answers.get(about).map(|answer| answer.asked_at))
        .collect();
    moments.is_some_and(|moments| moments.len() == 1)
}

fn refuse_another_answer(
    about: &About,
    kept: Option<&Answer>,
    answer: &str,
) -> Result<(), ObserverError> {
    match kept {
        Some(kept) if kept.text != answer => {
            Err(ObserverError::Answers(AnswersError::AnsweredOtherwise {
                about: about.clone(),
                kept_at: kept.asked_at,
            }))
        }
        _ => Ok(()),
    }
}

fn read_report_text(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    no_follow::open(path)?.read_to_string(&mut text)?;
    Ok(text)
}

fn every_label(run_labels: &[String]) -> Vec<String> {
    std::iter::once(CONTAINER_LABEL.to_owned())
        .chain(run_labels.iter().cloned())
        .collect()
}

#[derive(Clone, Copy)]
pub struct Observation<'scan> {
    pub reports: &'scan Path,
    pub databases: &'scan Databases,
    pub matching: Matching,
    pub scan_words: &'scan [String],
    pub trust_probe: Option<&'scan Path>,
}

struct Observing<'scan> {
    inputs: &'scan Inputs,
    about: &'scan [About],
    reports: &'scan Path,
    question: &'scan Question,
    kept: &'scan AnswersByQuestion,
}

struct Scan {
    input: usize,
    round: usize,
}

impl Scan {
    fn report_name(&self) -> String {
        if self.round == 0 {
            report_name(self.input)
        } else {
            format!("{}.{}.jsonl", self.input, self.round)
        }
    }

    fn report(&self, reports: &Path) -> PathBuf {
        reports.join(self.report_name())
    }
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
                "--memory",
                OBSERVER_MEMORY,
                "--memory-swap",
                OBSERVER_MEMORY,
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
            Self::Unreadable(error) => error.fmt(formatter),
            Self::Report { path, error } => {
                write!(formatter, "cannot use {}: {error}", path.display())
            }
            Self::Answers(error) => error.fmt(formatter),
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
