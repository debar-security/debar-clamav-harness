use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::Duration;

use crate::matching::{MATCHING_VARIABLE, Matching};
use crate::scan_options::{SCAN_OPTIONS_VARIABLE, ScanOptions};

pub const INPUT_VARIABLE: &str = "HARNESS_INPUT";
pub const REPORT_VARIABLE: &str = "HARNESS_REPORT";
pub const DATABASES_VARIABLE: &str = "HARNESS_DATABASES";
const TIMED_OUT_STATUS: i32 = 124;
const KILLED_AFTER_TIME_LIMIT_STATUS: i32 = 137;
const GRACE_BEFORE_KILL: &str = "--kill-after=10s";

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
        let mut command = match self.time_limit {
            Some(time_limit) => {
                let mut limited = Command::new("timeout");
                limited
                    .arg(GRACE_BEFORE_KILL)
                    .arg(format!("{}s", time_limit.as_secs().max(1)))
                    .arg("sh");
                limited
            }
            None => Command::new("sh"),
        };
        let status = command
            .arg("-c")
            .arg(&self.shell_command)
            .env(INPUT_VARIABLE, input)
            .env(DATABASES_VARIABLE, databases)
            .env(REPORT_VARIABLE, report)
            .env(MATCHING_VARIABLE, matching.word())
            .env(SCAN_OPTIONS_VARIABLE, scan_options.as_text())
            .status()
            .map_err(|error| DebarCommandError::NotStarted { error })?;
        let timed_out = self.time_limit.filter(|_| {
            matches!(
                status.code(),
                Some(TIMED_OUT_STATUS | KILLED_AFTER_TIME_LIMIT_STATUS)
            )
        });
        if status.success() {
            Ok(())
        } else if let Some(time_limit) = timed_out {
            Err(DebarCommandError::TimedOut {
                input: input.to_owned(),
                time_limit,
            })
        } else {
            Err(DebarCommandError::Failed {
                input: input.to_owned(),
                status,
            })
        }
    }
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
