use std::collections::BTreeSet;
use std::fmt;

use harness_report::Limit;

pub const SCAN_OPTIONS_VARIABLE: &str = "HARNESS_SCAN_OPTIONS";

const OPTIONS_WITH_A_NUMBER: [&str; 4] = [MAX_FILES, MAX_SCAN_SIZE, MAX_FILE_SIZE, MAX_RECURSION];
const MAX_FILES: &str = "--max-files";
const MAX_SCAN_SIZE: &str = "--max-scan-size";
const MAX_FILE_SIZE: &str = "--max-file-size";
const MAX_RECURSION: &str = "--max-recursion";
const SWITCHED_OFF_OR_LEFT_AT_ITS_DEFAULT: u64 = 0;
const RAW_ONLY: &str = "--raw-only";
const ALERT_EXCEEDS_MAX: &str = "--alert-exceeds-max";
const OPTIONS_ALONE: [&str; 2] = [RAW_ONLY, ALERT_EXCEEDS_MAX];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanOptions {
    words: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ScanOptionsError {
    Unknown { option: String },
    NeedsANumber { option: String },
    GivenTwice { option: String },
    RawOnlyRaisesNoAlerts,
}

impl ScanOptions {
    pub fn parse(text: &str) -> Result<Self, ScanOptionsError> {
        let mut words = Vec::new();
        let mut remaining = text.split_whitespace();
        while let Some(option) = remaining.next() {
            if OPTIONS_ALONE.contains(&option) {
                words.push(option.to_owned());
            } else if OPTIONS_WITH_A_NUMBER.contains(&option) {
                let number = remaining
                    .next()
                    .filter(|value| value.parse::<u64>().is_ok())
                    .ok_or_else(|| ScanOptionsError::NeedsANumber {
                        option: option.to_owned(),
                    })?;
                if words.iter().any(|word| word == option) {
                    return Err(ScanOptionsError::GivenTwice {
                        option: option.to_owned(),
                    });
                }
                words.push(option.to_owned());
                words.push(number.to_owned());
            } else {
                return Err(ScanOptionsError::Unknown {
                    option: option.to_owned(),
                });
            }
        }
        if words.iter().any(|word| word == RAW_ONLY)
            && words.iter().any(|word| word == ALERT_EXCEEDS_MAX)
        {
            return Err(ScanOptionsError::RawOnlyRaisesNoAlerts);
        }
        Ok(Self { words })
    }

    #[must_use]
    pub fn words(&self) -> &[String] {
        &self.words
    }

    #[must_use]
    pub fn limits_set(&self) -> BTreeSet<Limit> {
        self.words
            .windows(2)
            .filter_map(|pair| {
                let [option, number] = pair else {
                    return None;
                };
                let limit = match option.as_str() {
                    MAX_FILES => Limit::Files,
                    MAX_SCAN_SIZE => Limit::ScanSize,
                    MAX_FILE_SIZE => Limit::FileSize,
                    MAX_RECURSION => Limit::Recursion,
                    _ => return None,
                };
                let unset = number.parse::<u64>() == Ok(SWITCHED_OFF_OR_LEFT_AT_ITS_DEFAULT);
                (!unset).then_some(limit)
            })
            .collect()
    }

    #[must_use]
    pub fn as_text(&self) -> String {
        self.words.join(" ")
    }
}

impl fmt::Display for ScanOptionsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown { option } => write!(
                formatter,
                "unknown scan option {option}: the scan options are {} with a number, and {}",
                OPTIONS_WITH_A_NUMBER.join(", "),
                OPTIONS_ALONE.join(", ")
            ),
            Self::NeedsANumber { option } => {
                write!(formatter, "the scan option {option} needs a number")
            }
            Self::GivenTwice { option } => write!(
                formatter,
                "the scan option {option} is given twice: give each limit once, so both scanners run with the one value"
            ),
            Self::RawOnlyRaisesNoAlerts => write!(
                formatter,
                "{RAW_ONLY} cannot be given with {ALERT_EXCEEDS_MAX}: a raw-only scan raises no heuristic alert"
            ),
        }
    }
}

impl std::error::Error for ScanOptionsError {}
