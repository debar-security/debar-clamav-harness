use std::collections::BTreeSet;
use std::fmt;

use harness_report::Limit;

use crate::comparison::RunLimits;

pub const SCAN_OPTIONS_VARIABLE: &str = "HARNESS_SCAN_OPTIONS";

const OPTIONS_WITH_A_NUMBER: [&str; 4] = [MAX_FILES, MAX_SCAN_SIZE, MAX_FILE_SIZE, MAX_RECURSION];
const MAX_FILES: &str = "--max-files";
const MAX_SCAN_SIZE: &str = "--max-scan-size";
const MAX_FILE_SIZE: &str = "--max-file-size";
const MAX_RECURSION: &str = "--max-recursion";
const SWITCHED_OFF_OR_LEFT_AT_ITS_DEFAULT: u64 = 0;
const LIMIT_OFF: &str = "0";
const LIMIT_OFF_NUMBER: u64 = 0;
const LARGEST_SIZE: &str = "9223372036854775807";
const LARGEST_COUNT: &str = "4294967295";
const DEEPEST_RECURSION_THE_REFERENCE_ACCEPTS: &str = "100";
const PROOF_SCAN_TIME_MILLISECONDS: &str = "600000";
const PROOF_WALL_CLOCK_SECONDS: &str = "900";
const PROOF_PCRE_MATCH_LIMIT: &str = "100000000";
const PROOF_PCRE_RECURSION_LIMIT: &str = "1000000";
const LIMITS_RAISED_FOR_PROOF: [(&str, &str); 16] = [
    (MAX_FILES, LIMIT_OFF),
    (MAX_SCAN_SIZE, LIMIT_OFF),
    (MAX_FILE_SIZE, LIMIT_OFF),
    (MAX_RECURSION, DEEPEST_RECURSION_THE_REFERENCE_ACCEPTS),
    ("--max-scan-time", PROOF_SCAN_TIME_MILLISECONDS),
    ("--max-embedded-pe", LARGEST_SIZE),
    ("--max-html-normalize", LARGEST_SIZE),
    ("--max-html-no-tags", LARGEST_SIZE),
    ("--max-script-normalize", LARGEST_SIZE),
    ("--max-zip-type-rcg", LARGEST_SIZE),
    ("--max-partitions", LARGEST_COUNT),
    ("--max-icons-pe", LARGEST_COUNT),
    ("--pcre-match-limit", PROOF_PCRE_MATCH_LIMIT),
    ("--pcre-recmatch-limit", PROOF_PCRE_RECURSION_LIMIT),
    ("--pcre-max-file-size", LIMIT_OFF),
    ("--wall-clock-limit", PROOF_WALL_CLOCK_SECONDS),
];
const PROOF_FLAGS: [&str; 1] = ["--disable-cache"];
const REFERENCE_DEFAULT_MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;
const REFERENCE_DEFAULT_MAX_SCAN_SIZE: u64 = 400 * 1024 * 1024;
const REFERENCE_LARGEST_MAX_FILE_SIZE: u64 = 2_147_483_645;
const RAW_ONLY: &str = "--raw-only";
const ALERT_EXCEEDS_MAX: &str = "--alert-exceeds-max";
const UNSIGNED_PROGRAMS: &str = "--unsigned-programs";
const OPTIONS_ALONE: [&str; 3] = [RAW_ONLY, ALERT_EXCEEDS_MAX, UNSIGNED_PROGRAMS];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanOptions {
    words: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizeLimitsInForce {
    pub file_size: Option<u64>,
    pub scan_size: Option<u64>,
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
    pub fn size_limits_in_force(&self) -> SizeLimitsInForce {
        let in_force = |option: &str, default: u64| {
            let given = self.words.windows(2).find_map(|pair| match pair {
                [named, number] if named == option => number.parse::<u64>().ok(),
                _ => None,
            });
            Some(given.unwrap_or(default)).filter(|limit| *limit != LIMIT_OFF_NUMBER)
        };
        SizeLimitsInForce {
            file_size: in_force(MAX_FILE_SIZE, REFERENCE_DEFAULT_MAX_FILE_SIZE)
                .map(|limit| limit.min(REFERENCE_LARGEST_MAX_FILE_SIZE)),
            scan_size: in_force(MAX_SCAN_SIZE, REFERENCE_DEFAULT_MAX_SCAN_SIZE),
        }
    }

    #[must_use]
    pub fn run_limits(&self) -> RunLimits {
        RunLimits {
            set_by_the_run: self.limits_set(),
            alerts_on_limits: self.words.iter().any(|word| word == ALERT_EXCEEDS_MAX),
        }
    }

    #[must_use]
    pub fn raised_for_proof(&self) -> Option<Vec<String>> {
        if self.words.iter().any(|word| word == RAW_ONLY) {
            return None;
        }
        let mut words = vec![ALERT_EXCEEDS_MAX.to_owned()];
        for (option, raised) in LIMITS_RAISED_FOR_PROOF {
            words.push(option.to_owned());
            words.push(raised.to_owned());
        }
        words.extend(PROOF_FLAGS.iter().map(|flag| (*flag).to_owned()));
        words.extend(
            self.words
                .iter()
                .filter(|word| *word == UNSIGNED_PROGRAMS)
                .cloned(),
        );
        Some(words)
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
