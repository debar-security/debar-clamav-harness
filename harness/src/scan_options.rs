use std::fmt;

pub const SCAN_OPTIONS_VARIABLE: &str = "HARNESS_SCAN_OPTIONS";

const OPTIONS_WITH_A_NUMBER: [&str; 4] = [
    "--max-files",
    "--max-scan-size",
    "--max-file-size",
    "--max-recursion",
];
const LIMIT_OFF: &str = "0";
const LARGEST_SIZE: &str = "9223372036854775807";
const LARGEST_COUNT: &str = "4294967295";
const DEEPEST_RECURSION_THE_REFERENCE_ACCEPTS: &str = "100";
const PROOF_SCAN_TIME_MILLISECONDS: &str = "600000";
const PROOF_WALL_CLOCK_SECONDS: &str = "900";
const PROOF_PCRE_MATCH_LIMIT: &str = "100000000";
const PROOF_PCRE_RECURSION_LIMIT: &str = "1000000";
const LIMITS_RAISED_FOR_PROOF: [(&str, &str); 16] = [
    ("--max-files", LIMIT_OFF),
    ("--max-scan-size", LIMIT_OFF),
    ("--max-file-size", LIMIT_OFF),
    ("--max-recursion", DEEPEST_RECURSION_THE_REFERENCE_ACCEPTS),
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
            Self::RawOnlyRaisesNoAlerts => write!(
                formatter,
                "{RAW_ONLY} cannot be given with {ALERT_EXCEEDS_MAX}: a raw-only scan raises no heuristic alert"
            ),
        }
    }
}

impl std::error::Error for ScanOptionsError {}
