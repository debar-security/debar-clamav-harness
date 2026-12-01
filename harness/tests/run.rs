#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use harness::debar_command::{DebarCommand, DebarCommandError};
use harness::inputs::Inputs;
use harness::matching::Matching;
use harness::scan_options::{ScanOptions, ScanOptionsError};

struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let directory =
            std::env::temp_dir().join(format!("harness-run-test-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        Self(directory.canonicalize().unwrap())
    }

    fn file(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn relative_names(inputs: &Inputs) -> Vec<String> {
    inputs
        .relative_paths()
        .iter()
        .map(|path| path.display().to_string())
        .collect()
}

#[test]
fn every_file_under_an_input_directory_is_an_input_in_name_order() {
    let scratch = Scratch::new("directory");
    scratch.file("b.txt", b"b");
    scratch.file("a/z.bin", b"z");
    scratch.file("a/c.txt", b"c");

    let inputs = Inputs::find(&scratch.0).unwrap();

    assert_eq!(inputs.root(), scratch.0.as_path());
    assert_eq!(relative_names(&inputs), ["a/c.txt", "a/z.bin", "b.txt"]);
}

#[test]
fn a_single_input_file_is_found_beside_its_directory() {
    let scratch = Scratch::new("single");
    let file = scratch.file("only.txt", b"only");

    let inputs = Inputs::find(&file).unwrap();

    assert_eq!(inputs.root(), scratch.0.as_path());
    assert_eq!(relative_names(&inputs), ["only.txt"]);
}

#[test]
fn a_directory_without_files_is_refused() {
    let scratch = Scratch::new("empty");
    fs::create_dir_all(scratch.0.join("nothing")).unwrap();

    assert!(Inputs::find(&scratch.0.join("nothing")).is_err());
}

#[test]
fn the_debar_command_is_told_its_input_report_and_databases_through_the_environment() {
    let scratch = Scratch::new("environment");
    let input = scratch.file("input.txt", b"input");
    let databases = scratch.0.join("databases");
    let report = scratch.0.join("report.jsonl");
    let command = DebarCommand::new(
        r#"printf '%s|%s|%s' "$HARNESS_INPUT" "$HARNESS_DATABASES" "$HARNESS_REPORT" > "$HARNESS_REPORT""#
            .to_owned(),
    );

    command
        .run(
            &input,
            &databases,
            &report,
            Matching::EveryMatch,
            &ScanOptions::default(),
            &scratch.0.join("objects"),
        )
        .unwrap();

    assert_eq!(
        fs::read_to_string(&report).unwrap(),
        format!(
            "{}|{}|{}",
            input.display(),
            databases.display(),
            report.display()
        )
    );
}

#[test]
fn a_failing_debar_command_stops_the_run() {
    let scratch = Scratch::new("failing");
    let input = scratch.file("input.txt", b"input");
    let command = DebarCommand::new("exit 3".to_owned());

    let outcome = command.run(
        &input,
        Path::new("/databases"),
        &scratch.0.join("report"),
        Matching::EveryMatch,
        &ScanOptions::default(),
        Path::new("/objects"),
    );

    assert!(matches!(outcome, Err(DebarCommandError::Failed { .. })));
}

#[test]
fn the_debar_command_is_told_whether_the_reference_stopped_at_its_first_match() {
    let scratch = Scratch::new("matching");
    let input = scratch.file("input.txt", b"input");
    let report = scratch.0.join("report.txt");
    let command =
        DebarCommand::new(r#"printf '%s' "$HARNESS_MATCHING" > "$HARNESS_REPORT""#.to_owned());

    command
        .run(
            &input,
            Path::new("/databases"),
            &report,
            Matching::FirstMatch,
            &ScanOptions::default(),
            Path::new("/objects"),
        )
        .unwrap();

    assert_eq!(fs::read_to_string(&report).unwrap(), "first");
}

#[test]
fn the_debar_command_is_told_the_scan_options_both_scanners_run_with() {
    let scratch = Scratch::new("scan-options");
    let input = scratch.file("input.txt", b"input");
    let report = scratch.0.join("report.txt");
    let command =
        DebarCommand::new(r#"printf '%s' "$HARNESS_SCAN_OPTIONS" > "$HARNESS_REPORT""#.to_owned());
    let scan_options = ScanOptions::parse("--raw-only  --max-recursion 2 --max-files 3").unwrap();

    command
        .run(
            &input,
            Path::new("/databases"),
            &report,
            Matching::EveryMatch,
            &scan_options,
            Path::new("/objects"),
        )
        .unwrap();

    assert_eq!(
        fs::read_to_string(&report).unwrap(),
        "--raw-only --max-recursion 2 --max-files 3"
    );
}

#[test]
fn a_scan_option_the_observer_does_not_take_is_refused() {
    assert_eq!(
        ScanOptions::parse("--max-files 3 --max-scantime 10"),
        Err(ScanOptionsError::Unknown {
            option: "--max-scantime".to_owned()
        })
    );
}

#[test]
fn a_limit_without_a_number_is_refused() {
    assert_eq!(
        ScanOptions::parse("--max-files many"),
        Err(ScanOptionsError::NeedsANumber {
            option: "--max-files".to_owned()
        })
    );
}

#[test]
fn a_raw_only_scan_cannot_be_asked_to_alert_on_limits() {
    assert_eq!(
        ScanOptions::parse("--alert-exceeds-max --raw-only"),
        Err(ScanOptionsError::RawOnlyRaisesNoAlerts)
    );
}

#[test]
fn the_debar_command_is_told_where_to_export_the_objects_it_reached() {
    let scratch = Scratch::new("objects");
    let input = scratch.file("input.txt", b"input");
    let report = scratch.0.join("report.txt");
    let objects = scratch.0.join("objects");
    let command =
        DebarCommand::new(r#"printf '%s' "$HARNESS_OBJECTS" > "$HARNESS_REPORT""#.to_owned());

    command
        .run(
            &input,
            Path::new("/databases"),
            &report,
            Matching::EveryMatch,
            &ScanOptions::default(),
            &objects,
        )
        .unwrap();

    assert_eq!(
        fs::read_to_string(&report).unwrap(),
        objects.display().to_string()
    );
}

#[test]
fn the_proof_scan_raises_every_limit_whatever_the_job_set_and_alerts_on_any_limit_it_reaches() {
    let job = ScanOptions::parse("--max-files 3 --max-recursion 2 --alert-exceeds-max").unwrap();

    assert_eq!(
        job.raised_for_proof().unwrap(),
        [
            "--alert-exceeds-max",
            "--max-files",
            "0",
            "--max-scan-size",
            "0",
            "--max-file-size",
            "0",
            "--max-recursion",
            "100",
            "--max-scan-time",
            "600000",
            "--max-embedded-pe",
            "9223372036854775807",
            "--max-html-normalize",
            "9223372036854775807",
            "--max-html-no-tags",
            "9223372036854775807",
            "--max-script-normalize",
            "9223372036854775807",
            "--max-zip-type-rcg",
            "9223372036854775807",
            "--max-partitions",
            "4294967295",
            "--max-icons-pe",
            "4294967295",
            "--pcre-match-limit",
            "100000000",
            "--pcre-recmatch-limit",
            "1000000",
            "--pcre-max-file-size",
            "0",
            "--wall-clock-limit",
            "900",
            "--disable-cache",
        ]
    );
}

#[test]
fn no_proof_scan_is_made_with_a_raw_only_job_s_settings_because_it_cannot_show_that_it_finished() {
    let job = ScanOptions::parse("--raw-only --max-files 3").unwrap();

    assert_eq!(job.raised_for_proof(), None);
}

#[test]
fn every_proof_scan_is_bounded_in_time_so_a_raised_limit_cannot_hang_the_run() {
    let words = ScanOptions::default().raised_for_proof().unwrap();

    let value_of = |option: &str| {
        words
            .iter()
            .position(|word| word == option)
            .and_then(|position| words.get(position + 1))
            .map(String::as_str)
    };
    assert_eq!(value_of("--max-scan-time"), Some("600000"));
    assert_eq!(value_of("--wall-clock-limit"), Some("900"));
}

#[test]
fn the_proof_scan_raises_the_recursion_limit_to_the_most_the_reference_accepts() {
    let words = ScanOptions::default().raised_for_proof().unwrap();

    let recursion = words
        .iter()
        .position(|word| word == "--max-recursion")
        .and_then(|position| words.get(position + 1));
    assert_eq!(recursion.map(String::as_str), Some("100"));
}

#[test]
fn a_limit_only_the_proof_scan_raises_is_not_a_scan_option_of_a_job() {
    assert_eq!(
        ScanOptions::parse("--max-html-normalize 10"),
        Err(ScanOptionsError::Unknown {
            option: "--max-html-normalize".to_owned()
        })
    );
}

#[test]
fn every_proof_scan_raises_each_limit_the_job_lowered_and_alerts_on_any_limit_it_still_reaches() {
    let words = ScanOptions::parse("--max-files 3 --max-recursion 2")
        .unwrap()
        .raised_for_proof()
        .unwrap();

    let value_of = |option: &str| {
        words
            .iter()
            .position(|word| word == option)
            .and_then(|position| words.get(position + 1))
            .map(String::as_str)
    };
    assert_eq!(value_of("--max-files"), Some("0"));
    assert_eq!(value_of("--max-recursion"), Some("100"));
    assert!(words.iter().any(|word| word == "--alert-exceeds-max"));
}
