use std::fmt;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::matching::{MATCHING_VARIABLE, Matching};
use crate::scan_options::{SCAN_OPTIONS_VARIABLE, ScanOptions};

pub const INPUT_VARIABLE: &str = "HARNESS_INPUT";
pub const REPORT_VARIABLE: &str = "HARNESS_REPORT";
pub const DATABASES_VARIABLE: &str = "HARNESS_DATABASES";
const GRACE_BEFORE_KILL: Duration = Duration::from_secs(10);
const COMPLETION_CHECK_INTERVAL: Duration = Duration::from_millis(50);
const OWN_PROCESS_GROUP: i32 = 0;

#[derive(Debug)]
pub struct DebarCommand {
    shell_command: String,
    time_limit: Option<Duration>,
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
}

impl DebarCommand {
    #[must_use]
    pub fn new(shell_command: String) -> Self {
        Self {
            shell_command,
            time_limit: None,
        }
    }

    #[must_use]
    pub fn with_time_limit(shell_command: String, time_limit: Duration) -> Self {
        Self {
            shell_command,
            time_limit: Some(time_limit),
        }
    }

    pub fn run(
        &self,
        input: &Path,
        databases: &Path,
        report: &Path,
        matching: Matching,
        scan_options: &ScanOptions,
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
            .stdout(io::stderr());
        let status = match self.time_limit {
            None => command.status(),
            Some(time_limit) => {
                let child = command.process_group(OWN_PROCESS_GROUP).spawn();
                match child.and_then(|child| finish_within(child, time_limit)) {
                    Ok(Some(status)) => Ok(status),
                    Ok(None) => {
                        return Err(DebarCommandError::TimedOut {
                            input: input.to_owned(),
                            time_limit,
                        });
                    }
                    Err(error) => Err(error),
                }
            }
        }
        .map_err(|error| DebarCommandError::NotStarted { error })?;
        if status.success() {
            Ok(())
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
    signal_process_group(&child, "TERM")?;
    if wait_for(&mut child, GRACE_BEFORE_KILL)?.is_none() {
        signal_process_group(&child, "KILL")?;
        child.wait()?;
    } else {
        signal_process_group(&child, "KILL")?;
    }
    Ok(None)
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

fn signal_process_group(child: &Child, signal: &str) -> io::Result<()> {
    Command::new("sh")
        .arg("-c")
        .arg(r#"kill -s "$0" -- "-$1" 2>/dev/null || true"#)
        .arg(signal)
        .arg(child.id().to_string())
        .stdin(Stdio::null())
        .status()
        .map(|_| ())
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
                input.display()
            ),
            Self::TimedOut { input, time_limit } => write!(
                formatter,
                "the Debar command did not finish {} within {} s",
                input.display(),
                time_limit.as_secs()
            ),
        }
    }
}

impl std::error::Error for DebarCommandError {}
