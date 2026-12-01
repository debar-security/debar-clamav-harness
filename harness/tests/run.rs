#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use harness::debar_command::{DebarCommand, DebarCommandError};
use harness::inputs::Inputs;
use harness::matching::Matching;
use harness::observer::{observe_until_settled, observer_container_arguments};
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
fn a_debar_command_that_outlives_its_time_limit_is_stopped_with_everything_it_started() {
    let scratch = Scratch::new("time-limit");
    let input = scratch.file("input.txt", b"input");
    let report = scratch.0.join("report.txt");
    let command = DebarCommand::with_time_limit(
        r#"(sleep 3; touch "$HARNESS_REPORT") & wait"#.to_owned(),
        Duration::from_secs(1),
    );

    let outcome = command.run(
        &input,
        Path::new("/databases"),
        &report,
        Matching::EveryMatch,
        &ScanOptions::default(),
    );

    assert!(matches!(outcome, Err(DebarCommandError::TimedOut { .. })));
    std::thread::sleep(Duration::from_secs(4));
    assert!(!report.exists());
}

#[test]
fn a_debar_command_within_its_time_limit_runs_as_without_one() {
    let scratch = Scratch::new("within-time-limit");
    let input = scratch.file("input.txt", b"input");
    let report = scratch.0.join("report.txt");
    let command = DebarCommand::with_time_limit(
        r#"printf done > "$HARNESS_REPORT""#.to_owned(),
        Duration::from_secs(30),
    );

    command
        .run(
            &input,
            Path::new("/databases"),
            &report,
            Matching::EveryMatch,
            &ScanOptions::default(),
        )
        .unwrap();

    assert_eq!(fs::read_to_string(&report).unwrap(), "done");
}

#[test]
fn an_input_the_observer_fails_on_is_unreported_and_every_other_input_is_still_observed() {
    let failing = [3, 7];
    let mut batches = Vec::new();

    let reported = observe_until_settled(
        10,
        |batch: &[usize]| {
            batches.push(batch.to_vec());
            Ok::<(), ()>(())
        },
        |input| !failing.contains(&input),
    )
    .unwrap();

    assert_eq!(
        reported,
        [true, true, true, false, true, true, true, false, true, true]
    );
    assert_eq!(batches, [vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9], vec![7]]);
}

#[test]
fn an_observer_crash_part_way_through_is_retried_after_the_input_it_crashed_on() {
    let crash_on = 2;
    let mut written = std::collections::BTreeSet::new();
    let mut batches = Vec::new();

    let reported = {
        let written_cell = std::cell::RefCell::new(&mut written);
        observe_until_settled(
            5,
            |batch: &[usize]| {
                batches.push(batch.to_vec());
                for &input in batch {
                    if input == crash_on {
                        break;
                    }
                    written_cell.borrow_mut().insert(input);
                }
                Ok::<(), ()>(())
            },
            |input| written_cell.borrow().contains(&input),
        )
        .unwrap()
    };

    assert_eq!(reported, [true, true, false, true, true]);
    assert_eq!(batches, [vec![0, 1, 2, 3, 4], vec![3, 4]]);
}

#[test]
fn an_observer_that_reports_on_no_input_at_all_is_not_retried() {
    let mut runs = 0;

    let reported = observe_until_settled(
        4,
        |_: &[usize]| {
            runs += 1;
            Ok::<(), ()>(())
        },
        |_| false,
    )
    .unwrap();

    assert_eq!(reported, [false; 4]);
    assert_eq!(runs, 1);
}

#[test]
fn the_observer_container_runs_as_the_reports_owner_without_a_network_and_reads_the_harness_databases_read_only()
 {
    let arguments = observer_container_arguments(
        "observer-image",
        "1001:1001",
        Path::new("/work/inputs"),
        Path::new("/work/reports"),
        Path::new("/work/databases"),
    );

    assert_eq!(
        arguments,
        [
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "1001:1001",
            "--volume",
            "/work/inputs:/input:ro",
            "--volume",
            "/work/reports:/reports",
            "--volume",
            "/work/databases:/var/lib/clamav:ro",
            "observer-image",
        ]
    );
}
