#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use harness::comparison::DifferentInputs;
use harness::debar_command::{DebarCommand, DebarCommandError};
use harness::difference::DifferenceKind;
use harness::inputs::{Inputs, InputsError};
use harness::matching::Matching;
use harness::run::{RunError, compare_reports};
use harness::scan_options::{ScanOptions, ScanOptionsError};
use harness_report::{Limit, Sha256};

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

#[test]
fn the_limits_a_run_sets_are_those_its_scan_options_give_a_number() {
    let scan_options = ScanOptions::parse(
        "--max-files 3 --max-scan-size 1500000 --max-file-size 2000000 --max-recursion 2 --alert-exceeds-max",
    )
    .unwrap();
    assert_eq!(
        scan_options.limits_set(),
        BTreeSet::from([
            Limit::Files,
            Limit::ScanSize,
            Limit::FileSize,
            Limit::Recursion
        ])
    );
    assert_eq!(ScanOptions::default().limits_set(), BTreeSet::new());
}

#[test]
fn a_limit_switched_off_or_left_at_its_default_by_zero_is_not_set() {
    let scan_options =
        ScanOptions::parse("--max-files 0 --max-scan-size 0 --max-file-size 0 --max-recursion 0")
            .unwrap();
    assert_eq!(scan_options.limits_set(), BTreeSet::new());
}

#[test]
fn a_limit_option_given_twice_is_refused() {
    assert_eq!(
        ScanOptions::parse("--max-files 3 --raw-only --max-files 0"),
        Err(ScanOptionsError::GivenTwice {
            option: "--max-files".to_owned()
        })
    );
}

#[test]
fn a_run_compares_each_input_against_the_limits_its_own_scan_options_set() {
    let scratch = Scratch::new("compare-limits");
    let reference = scratch.file("reference.jsonl", top_level_line(None).as_bytes());
    let debar = scratch.file(
        "debar.jsonl",
        top_level_line(Some(r#"["files","scan-time"]"#)).as_bytes(),
    );

    let compared = compare_reports(
        "input".to_owned(),
        &reference,
        None,
        &debar,
        &ScanOptions::parse("--max-files 3 --alert-exceeds-max").unwrap(),
    )
    .unwrap();

    assert_eq!(
        compared
            .differences
            .into_iter()
            .map(|difference| difference.kind)
            .collect::<Vec<_>>(),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::ScanTime
        }]
    );
    assert_eq!(
        compared.limits_left_to_the_run,
        BTreeSet::from([Limit::Files])
    );
    assert!(compared.debar_said_which_limits_it_reached);
}

#[test]
fn a_debar_report_without_limits_is_counted_as_not_saying() {
    let scratch = Scratch::new("compare-unsaying");
    let reference = scratch.file("reference.jsonl", top_level_line(None).as_bytes());
    let debar = scratch.file("debar.jsonl", top_level_line(None).as_bytes());

    let compared = compare_reports(
        "input".to_owned(),
        &reference,
        None,
        &debar,
        &ScanOptions::default(),
    )
    .unwrap();

    assert!(!compared.debar_said_which_limits_it_reached);
    assert_eq!(compared.differences, []);
}

fn top_level_line(limits: Option<&str>) -> String {
    let limits = limits.map_or_else(String::new, |limits| format!(r#""limits":{limits},"#));
    format!(
        r#"{{"schema":1,"id":0,"parent":null,"depth":0,"type":null,"size":1,"sha256":"{}","detections":[],{limits}"verdict":"nothing_found","scanner":{{"name":"test","version":"0","databases":[]}}}}"#,
        "ab".repeat(32)
    )
}

#[test]
fn a_run_cannot_move_debars_vba_module_size_limit_off_the_references_cap() {
    assert_eq!(
        ScanOptions::parse("--max-vba-module-size 8192"),
        Err(ScanOptionsError::Unknown {
            option: "--max-vba-module-size".to_owned()
        })
    );
}

#[test]
fn no_scan_option_sets_the_decoded_script_size_or_held_bytes_limit() {
    for option in ["--max-decoded-script-size", "--max-held-bytes"] {
        assert_eq!(
            ScanOptions::parse(&format!("{option} 1")),
            Err(ScanOptionsError::Unknown {
                option: option.to_owned()
            })
        );
    }
    let every_option = ScanOptions::parse(
        "--max-files 1 --max-scan-size 1 --max-file-size 1 --max-recursion 1 --alert-exceeds-max",
    )
    .unwrap();
    let set = every_option.limits_set();
    assert!(!set.contains(&Limit::DecodedScriptSize));
    assert!(!set.contains(&Limit::HeldBytes));
}

#[test]
fn reports_of_different_inputs_name_the_input_escaped() {
    let error = RunError::DifferentInputs {
        name: "evil\u{1b}[2J\nname".to_owned(),
        error: DifferentInputs {
            reference: Sha256::from_digest([1; 32]),
            debar: Sha256::from_digest([2; 32]),
        },
    };
    let message = error.to_string();
    assert!(message.starts_with(r"evil\u{1b}[2J\nname: "), "{message}");
    assert!(!message.contains('\u{1b}'), "{message}");
}

#[test]
fn a_failing_debar_command_names_its_input_escaped() {
    use std::os::unix::process::ExitStatusExt as _;
    let error = DebarCommandError::Failed {
        input: PathBuf::from("inputs/evil\u{1b}]0;title\u{7}.bin"),
        status: std::process::ExitStatus::from_raw(256),
    };
    let message = error.to_string();
    assert!(
        message.contains(r"inputs/evil\u{1b}]0;title\u{7}.bin"),
        "{message}"
    );
    assert!(!message.contains('\u{1b}'), "{message}");
}

#[test]
fn an_unreadable_input_is_named_escaped() {
    let error = InputsError::Unreadable {
        path: PathBuf::from("inputs/evil\rname"),
        error: std::io::Error::other("denied"),
    };
    let message = error.to_string();
    assert!(message.contains(r"inputs/evil\rname"), "{message}");
    assert!(!message.contains('\r'), "{message}");
}

#[test]
fn no_scan_option_sets_a_mail_limit() {
    let every_option = ScanOptions::parse(
        "--max-files 1 --max-scan-size 1 --max-file-size 1 --max-recursion 1 --alert-exceeds-max",
    )
    .unwrap();
    let set = every_option.limits_set();
    for limit in [
        Limit::EmailLineFolds,
        Limit::EmailHeaderBytes,
        Limit::EmailHeaders,
        Limit::EmailMimeArguments,
        Limit::EmailMimeParts,
    ] {
        assert!(!set.contains(&limit), "{limit}");
    }
}

#[test]
fn a_run_without_limit_alerts_leaves_debars_shared_limits_to_the_run_and_judges_its_own_bounds() {
    let scratch = Scratch::new("compare-default-limits");
    let reference = scratch.file("reference.jsonl", top_level_line(None).as_bytes());
    let debar = scratch.file(
        "debar.jsonl",
        top_level_line(Some(r#"["email-headers","scan-time","held-bytes"]"#)).as_bytes(),
    );

    let compared = compare_reports(
        "input".to_owned(),
        &reference,
        None,
        &debar,
        &ScanOptions::default(),
    )
    .unwrap();

    assert_eq!(
        compared
            .differences
            .into_iter()
            .map(|difference| difference.kind)
            .collect::<Vec<_>>(),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::HeldBytes
        }]
    );
    assert_eq!(
        compared.limits_left_to_the_run,
        BTreeSet::from([Limit::EmailHeaders, Limit::ScanTime])
    );
}

#[test]
fn a_run_alerts_on_limits_only_when_its_scan_options_say_so() {
    assert!(
        ScanOptions::parse("--max-files 3 --alert-exceeds-max")
            .unwrap()
            .run_limits()
            .alerts_on_limits
    );
    let quiet = ScanOptions::parse("--max-files 3").unwrap().run_limits();
    assert!(!quiet.alerts_on_limits);
    assert_eq!(quiet.set_by_the_run, BTreeSet::from([Limit::Files]));
}
