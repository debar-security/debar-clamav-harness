use std::fmt;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::matching::{MATCHING_VARIABLE, Matching};
use crate::printable_name::printable_path;
use crate::scan_options::{SCAN_OPTIONS_VARIABLE, ScanOptions};

pub const INPUT_VARIABLE: &str = "HARNESS_INPUT";
pub const REPORT_VARIABLE: &str = "HARNESS_REPORT";
pub const DATABASES_VARIABLE: &str = "HARNESS_DATABASES";
pub const OBJECTS_VARIABLE: &str = "HARNESS_OBJECTS";
pub const STARTED_AT_VARIABLE: &str = "HARNESS_STARTED_AT";
const GRACE_BEFORE_KILL: Duration = Duration::from_secs(10);
const COMPLETION_CHECK_INTERVAL: Duration = Duration::from_millis(50);
const OWN_PROCESS_GROUP: i32 = 0;
pub const CONTAINERS_NOT_CLEARED_STATUS: i32 = 86;

#[derive(Debug)]
pub struct DebarCommand {
    shell_command: String,
    time_limit: Option<Duration>,
    started_at: SecondsSinceTheEpoch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SecondsSinceTheEpoch(u64);

impl SecondsSinceTheEpoch {
    fn now() -> Self {
        Self(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
        )
    }
}

#[derive(Debug)]
pub enum DebarCommandError {
    NotStarted {
        error: io::Error,
    },
    Failed {
        input: PathBuf,
        status: ExitStatus,
    },
    TimedOut {
        input: PathBuf,
        time_limit: Duration,
    },
    NotStopped {
        input: PathBuf,
        error: io::Error,
    },
    ContainersNotCleared {
        input: PathBuf,
    },
}

impl DebarCommand {
    #[must_use]
    pub fn new(shell_command: String) -> Self {
        Self {
            shell_command,
            time_limit: None,
            started_at: SecondsSinceTheEpoch::now(),
        }
    }

    #[must_use]
    pub fn with_time_limit(shell_command: String, time_limit: Duration) -> Self {
        Self {
            shell_command,
            time_limit: Some(time_limit),
            started_at: SecondsSinceTheEpoch::now(),
        }
    }

    pub fn run(
        &self,
        input: &Path,
        databases: &Path,
        report: &Path,
        matching: Matching,
        scan_options: &ScanOptions,
        exported_objects: &Path,
    ) -> Result<(), DebarCommandError> {
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg(&self.shell_command)
            .env(INPUT_VARIABLE, input)
            .env(DATABASES_VARIABLE, databases)
            .env(REPORT_VARIABLE, report)
            .env(MATCHING_VARIABLE, matching.word())
            .env(SCAN_OPTIONS_VARIABLE, scan_options.as_text())
            .env(OBJECTS_VARIABLE, exported_objects)
            .env(STARTED_AT_VARIABLE, self.started_at.0.to_string())
            .stdout(io::stderr());
        let not_started = |error| DebarCommandError::NotStarted { error };
        let status = match self.time_limit {
            None => command.status().map_err(not_started)?,
            Some(time_limit) => {
                let child = command
                    .process_group(OWN_PROCESS_GROUP)
                    .spawn()
                    .map_err(not_started)?;
                let finished = finish_within(child, time_limit).map_err(|error| {
                    DebarCommandError::NotStopped {
                        input: input.to_owned(),
                        error,
                    }
                })?;
                match finished {
                    Some(status) => status,
                    None => {
                        return Err(DebarCommandError::TimedOut {
                            input: input.to_owned(),
                            time_limit,
                        });
                    }
                }
            }
        };
        if status.success() {
            Ok(())
        } else if status.code() == Some(CONTAINERS_NOT_CLEARED_STATUS) {
            Err(DebarCommandError::ContainersNotCleared {
                input: input.to_owned(),
            })
        } else {
            Err(DebarCommandError::Failed {
                input: input.to_owned(),
                status,
            })
        }
    }
}

fn finish_within(mut child: Child, time_limit: Duration) -> io::Result<Option<ExitStatus>> {
    if let Some(status) = wait_for(&mut child, time_limit)? {
        return Ok(Some(status));
    }
    signal_process_group(&mut child, "TERM")?;
    let status_on_term = wait_for(&mut child, GRACE_BEFORE_KILL)?;
    signal_process_group(&mut child, "KILL")?;
    match status_on_term {
        Some(status) if status.code() == Some(CONTAINERS_NOT_CLEARED_STATUS) => {
            Err(io::Error::other(
                "the timed-out Debar command reported that it could not stop what it started",
            ))
        }
        None if wait_for(&mut child, GRACE_BEFORE_KILL)?.is_none() => Err(io::Error::other(
            "the timed-out Debar command did not exit after KILL",
        )),
        Some(_) | None => Ok(None),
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
        std::thread::sleep(COMPLETION_CHECK_INTERVAL);
    }
}

fn signal_process_group(child: &mut Child, signal: &str) -> io::Result<()> {
    let delivered = Command::new("sh")
        .arg("-c")
        .arg(r#"kill -s "$0" -- "-$1""#)
        .arg(signal)
        .arg(child.id().to_string())
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    if delivered.status.success() || child.try_wait()?.is_some() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "cannot send {signal} to the timed-out Debar command's processes: {}",
        String::from_utf8_lossy(&delivered.stderr).trim()
    )))
}

impl fmt::Display for DebarCommandError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotStarted { error } => {
                write!(formatter, "cannot start the Debar command: {error}")
            }
            Self::Failed { input, status } => write!(
                formatter,
                "the Debar command failed on {} with {status}",
                printable_path(input)
            ),
            Self::NotStopped { input, error } => write!(
                formatter,
                "the Debar command on {} timed out and could not be confirmed stopped: {error}",
                printable_path(input)
            ),
            Self::ContainersNotCleared { input } => write!(
                formatter,
                "the Debar command could not clear the run's containers before scanning {}; the run stops rather than scan beside one that may still be running",
                printable_path(input)
            ),
            Self::TimedOut { input, time_limit } => write!(
                formatter,
                "the Debar command did not finish {} within {} s",
                printable_path(input),
                time_limit.as_secs()
            ),
        }
    }
}

impl std::error::Error for DebarCommandError {}
