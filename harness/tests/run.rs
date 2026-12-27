#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use harness::comparison::DifferentInputs;
use harness::debar_command::{DebarCommand, DebarCommandError, ScanAskedFor};
use harness::difference::DifferenceKind;
use harness::inputs::{Inputs, InputsError};
use harness::matching::Matching;
use harness::moment::Moment;
use harness::no_follow;
use harness::observer::{
    Observation, RunUntilStalled, database_copy_arguments, extractor_size_limit_environment,
    observe_until_settled, observer_container_name, observer_error_log, output_within, question_of,
    run_chunks_until_one_fails, run_until_stalled,
};
use harness::question::{ContainerRun, Databases};
use harness::run::{RunError, compare_reports, copy_database_files};
use harness::scan_options::{ScanOptions, ScanOptionsError, SizeLimitsInForce};
use harness::start_up_programs::is_a_start_up_program;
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
            &ScanAskedFor {
                matching: Matching::EveryMatch,
                scan_options: &ScanOptions::default(),
                judged_at: Moment::now(),
            },
            Path::new("/objects"),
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
        &ScanAskedFor {
            matching: Matching::EveryMatch,
            scan_options: &ScanOptions::default(),
            judged_at: Moment::now(),
        },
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
            &ScanAskedFor {
                matching: Matching::FirstMatch,
                scan_options: &ScanOptions::default(),
                judged_at: Moment::now(),
            },
            Path::new("/objects"),
        )
        .unwrap();

    assert_eq!(fs::read_to_string(&report).unwrap(), "first");
}

#[test]
fn the_debar_command_is_told_the_moment_to_judge_an_input_at() {
    let scratch = Scratch::new("judged-at");
    let input = scratch.file("input.txt", b"input");
    let report = scratch.0.join("report.txt");
    let command =
        DebarCommand::new(r#"printf '%s' "$HARNESS_JUDGED_AT" > "$HARNESS_REPORT""#.to_owned());

    command
        .run(
            &input,
            Path::new("/databases"),
            &report,
            &ScanAskedFor {
                matching: Matching::EveryMatch,
                scan_options: &ScanOptions::default(),
                judged_at: "1798186398".parse().unwrap(),
            },
            Path::new("/objects"),
        )
        .unwrap();

    assert_eq!(fs::read_to_string(&report).unwrap(), "1798186398");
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
            &ScanAskedFor {
                matching: Matching::EveryMatch,
                scan_options: &scan_options,
                judged_at: Moment::now(),
            },
            Path::new("/objects"),
        )
        .unwrap();

    assert_eq!(
        fs::read_to_string(&report).unwrap(),
        "--raw-only --max-recursion 2 --max-files 3"
    );
}

#[test]
fn a_proof_scan_runs_the_unsigned_programs_the_run_ran() {
    let runs_them = |options: &str| {
        ScanOptions::parse(options)
            .unwrap()
            .raised_for_proof()
            .unwrap()
            .contains(&"--unsigned-programs".to_owned())
    };
    assert!(runs_them("--unsigned-programs --max-files 3"));
    assert!(!runs_them("--max-files 3"));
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
        &ScanAskedFor {
            matching: Matching::EveryMatch,
            scan_options: &ScanOptions::default(),
            judged_at: Moment::now(),
        },
        Path::new("/objects"),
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
            &ScanAskedFor {
                matching: Matching::EveryMatch,
                scan_options: &ScanOptions::default(),
                judged_at: Moment::now(),
            },
            Path::new("/objects"),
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
    assert_eq!(batches, [vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]]);
}

#[test]
fn after_a_crash_the_inputs_unreported_before_the_last_report_are_failures_and_the_crash_is_the_first_unreported_after_it()
 {
    let failing = 1;
    let crash_on = 3;
    let mut written = std::collections::BTreeSet::new();
    let mut batches = Vec::new();

    let reported = {
        let written_cell = std::cell::RefCell::new(&mut written);
        observe_until_settled(
            6,
            |batch: &[usize]| {
                batches.push(batch.to_vec());
                for &input in batch {
                    if input == crash_on {
                        break;
                    }
                    if input != failing {
                        written_cell.borrow_mut().insert(input);
                    }
                }
                Ok::<(), ()>(())
            },
            |input| written_cell.borrow().contains(&input),
        )
        .unwrap()
    };

    assert_eq!(reported, [true, false, true, false, true, true]);
    assert_eq!(batches, [vec![0, 1, 2, 3, 4, 5], vec![4, 5]]);
}

#[test]
fn an_observer_that_stops_reporting_for_longer_than_the_limit_per_input_is_stopped() {
    let scratch = Scratch::new("observer-stalls");
    let reports = scratch.0.clone();
    let mut command = std::process::Command::new("sh");
    command
        .arg("-c")
        .arg(r#"touch "$0/0.jsonl"; exec sleep 30"#)
        .arg(&reports);
    let started = std::time::Instant::now();

    let outcome = run_until_stalled(
        command,
        || Ok(fs::read_dir(&reports).unwrap().count()),
        Duration::from_secs(2),
        Duration::from_secs(5),
        |child| {
            child.kill().unwrap();
            true
        },
    )
    .unwrap();

    assert!(matches!(outcome, RunUntilStalled::Stalled));
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn an_observer_that_keeps_reporting_within_the_limit_per_input_runs_past_it_in_total() {
    let scratch = Scratch::new("observer-progresses");
    let reports = scratch.0.clone();
    let mut command = std::process::Command::new("sh");
    command
        .arg("-c")
        .arg(r#"for input in 0 1 2 3; do sleep 1; touch "$0/$input.jsonl"; done"#)
        .arg(&reports);

    let outcome = run_until_stalled(
        command,
        || Ok(fs::read_dir(&reports).unwrap().count()),
        Duration::from_secs(2),
        Duration::from_secs(5),
        |child| {
            child.kill().unwrap();
            true
        },
    )
    .unwrap();

    assert!(matches!(outcome, RunUntilStalled::Finished(status) if status.success()));
    assert_eq!(fs::read_dir(&reports).unwrap().count(), 4);
}

#[test]
fn a_debar_command_killed_within_its_time_limit_failed_and_did_not_time_out() {
    let scratch = Scratch::new("killed-within-time-limit");
    let input = scratch.file("input.txt", b"input");
    let command = DebarCommand::with_time_limit("exit 137".to_owned(), Duration::from_secs(30));

    let outcome = command.run(
        &input,
        Path::new("/databases"),
        &scratch.0.join("report"),
        &ScanAskedFor {
            matching: Matching::EveryMatch,
            scan_options: &ScanOptions::default(),
            judged_at: Moment::now(),
        },
        Path::new("/objects"),
    );

    assert!(
        matches!(outcome, Err(DebarCommandError::Failed { .. })),
        "{outcome:?}"
    );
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
fn an_observer_that_reports_on_no_input_at_all_is_retried_once_after_the_first_input_and_then_given_up()
 {
    let mut batches = Vec::new();

    let reported = observe_until_settled(
        4,
        |batch: &[usize]| {
            batches.push(batch.to_vec());
            Ok::<(), ()>(())
        },
        |_| false,
    )
    .unwrap();

    assert_eq!(reported, [false; 4]);
    assert_eq!(batches, [vec![0, 1, 2, 3], vec![1, 2, 3]]);
}

#[test]
fn an_observer_crash_on_the_first_input_is_retried_from_the_second() {
    let crash_on = 0;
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

    assert_eq!(reported, [false, true, true, true, true]);
    assert_eq!(batches, [vec![0, 1, 2, 3, 4], vec![1, 2, 3, 4]]);
}

#[test]
fn the_debar_command_output_never_reaches_the_harness_output() {
    const CHILD: &str = "HARNESS_TEST_DEBAR_COMMAND_OUTPUT_CHILD";
    const FORGED_ROW: &str = "| CL_TYPE_FORGED | 1 | 1 | 1 | 100.0% of 1 |";
    if std::env::var_os(CHILD).is_some() {
        let scratch = Scratch::new("output-child");
        let input = scratch.file("input.txt", b"input");
        for command in [
            DebarCommand::new(format!("printf '%s\\n' '{FORGED_ROW}'")),
            DebarCommand::with_time_limit(
                format!("printf '%s\\n' '{FORGED_ROW}'"),
                Duration::from_secs(30),
            ),
        ] {
            command
                .run(
                    &input,
                    Path::new("/databases"),
                    &scratch.0.join("report"),
                    &ScanAskedFor {
                        matching: Matching::EveryMatch,
                        scan_options: &ScanOptions::default(),
                        judged_at: Moment::now(),
                    },
                    Path::new("/objects"),
                )
                .unwrap();
        }
        return;
    }

    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "the_debar_command_output_never_reaches_the_harness_output",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();

    assert!(child.status.success(), "{child:?}");
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(!stdout.contains(FORGED_ROW), "{stdout}");
    assert_eq!(
        String::from_utf8_lossy(&child.stderr)
            .matches(FORGED_ROW)
            .count(),
        2
    );
}

#[test]
fn runs_that_each_have_the_same_process_number_in_a_container_of_their_own_name_no_container_alike()
{
    let started = SystemTime::now();
    let a_moment_later = started + Duration::from_nanos(1);

    let names = BTreeSet::from([
        observer_container_name(1, started, 0),
        observer_container_name(1, started, 1),
        observer_container_name(1, a_moment_later, 0),
        observer_container_name(2, started, 0),
    ]);

    assert_eq!(names.len(), 4);
    assert!(
        names
            .iter()
            .all(|name| name.starts_with("harness-observer-"))
    );
}

#[test]
fn the_observer_container_is_named_labelled_and_locked_down_and_runs_in_the_posix_locale_as_the_reports_owner_reading_the_harness_databases_read_only()
 {
    let scratch = Scratch::new("container-arguments");
    scratch.file("databases/main.cvd", b"database");
    let databases = scratch.0.join("databases");
    let arguments = question_of(
        "observer-image",
        &Observation {
            reports: Path::new("/work/reports"),
            databases: &Databases::read(&databases).unwrap(),
            matching: Matching::FirstMatch,
            scan_words: &["--raw-only".to_owned()],
            trust_probe: None,
        },
    )
    .unwrap()
    .container_arguments(&ContainerRun {
        name: "harness-observer-7",
        labels: &[
            "debar-clamav-harness".to_owned(),
            "debar-malware-coverage-run=/runs/7".to_owned(),
        ],
        owner: "1001:1001",
        inputs: Path::new("/work/inputs"),
        reports: Path::new("/work/reports"),
    });

    assert_eq!(
        arguments,
        [
            "run",
            "--rm",
            "--name",
            "harness-observer-7",
            "--label",
            "debar-clamav-harness",
            "--label",
            "debar-malware-coverage-run=/runs/7",
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp:size=4g",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--memory",
            "8g",
            "--memory-swap",
            "8g",
            "--pids-limit",
            "256",
            "--user",
            "1001:1001",
            "--env",
            "LC_ALL=C",
            "--volume",
            "/work/inputs:/input:ro",
            "--volume",
            "/work/reports:/reports",
            "--volume",
            &format!("{}:/var/lib/clamav:ro", databases.display()),
            "observer-image",
            "--first-match",
            "--raw-only",
            "--disable-cache",
        ]
    );
}

#[test]
fn a_report_reached_through_a_symbolic_link_is_refused() {
    let scratch = Scratch::new("linked-report");
    let report = b"{\"schema\":1}\n";
    let real = scratch.file("real.jsonl", report);
    let linked = scratch.0.join("linked.jsonl");
    std::os::unix::fs::symlink(&real, &linked).unwrap();

    let compared = compare_reports(
        "linked".to_owned(),
        &linked,
        None,
        &real,
        &ScanOptions::default(),
    );

    assert!(
        matches!(&compared, Err(error) if error.to_string().contains("symbolic link")),
        "{:?}",
        compared.err()
    );
}

#[test]
fn a_file_opened_or_created_through_a_symbolic_link_is_refused_and_its_target_is_untouched() {
    let scratch = Scratch::new("linked-log");
    let target = scratch.file("elsewhere.txt", b"not the harness's");
    let linked = scratch.0.join("observer-errors.log");
    std::os::unix::fs::symlink(&target, &linked).unwrap();

    assert!(no_follow::create(&linked).is_err());
    assert!(no_follow::open(&linked).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"not the harness's");
    assert!(no_follow::create(&scratch.0.join("plain.log")).is_ok());
}

#[test]
fn the_observer_error_log_lies_outside_the_directory_the_observer_can_write() {
    let reports = Path::new("/work/run/reference");

    let log = observer_error_log(reports);

    assert!(!log.starts_with(reports), "{}", log.display());
    assert_eq!(log.parent(), reports.parent());
}

#[test]
fn an_observer_whose_stop_fails_is_not_waited_for_without_a_bound() {
    for stop_confirmed in [false, true] {
        let mut command = std::process::Command::new("sh");
        command.arg("-c").arg("exec sleep 30");
        let started = std::time::Instant::now();

        let outcome = run_until_stalled(
            command,
            || Ok(0),
            Duration::from_secs(1),
            Duration::from_secs(1),
            |_| stop_confirmed,
        )
        .unwrap();

        assert!(
            matches!(outcome, RunUntilStalled::NotStopped),
            "{stop_confirmed}"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}

#[test]
fn after_a_chunk_of_inputs_is_interrupted_no_later_chunk_runs_until_it_is_recovered() {
    let mut chunks = Vec::new();

    let every_chunk_observed = run_chunks_until_one_fails(&[0, 1, 2, 3, 4, 5], 2, |chunk| {
        chunks.push(chunk.to_vec());
        Ok::<bool, ()>(chunk != [2, 3])
    })
    .unwrap();

    assert!(!every_chunk_observed);
    assert_eq!(chunks, [vec![0, 1], vec![2, 3]]);
}

#[test]
fn a_results_file_inside_a_directory_the_work_directory_setup_deletes_is_refused() {
    let scratch = Scratch::new("results-in-work");
    scratch.file("inputs/a.txt", b"a");
    let work = scratch.0.join("work");
    fs::create_dir_all(work.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(&work, scratch.0.join("link-to-work")).unwrap();

    for (results, refused) in [
        (work.join("debar/results.jsonl"), true),
        (work.join("reference/results.jsonl"), true),
        (work.join("reference.observer-errors.log"), true),
        (work.join("reference-every-match.observer-errors.log"), true),
        (work.join("elsewhere/../debar/results.jsonl"), true),
        (scratch.0.join("link-to-work/proofs/results.jsonl"), true),
        (work.join("debar/../results.jsonl"), false),
        (work.join("results.jsonl"), false),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_harness"))
            .arg("coverage")
            .arg("--input")
            .arg(scratch.0.join("inputs"))
            .arg("--debar-command")
            .arg("true")
            .arg("--observer-image")
            .arg("no-such-image-the-test-never-runs")
            .arg("--work-directory")
            .arg(&work)
            .arg("--results")
            .arg(&results)
            .env("PATH", "/nonexistent")
            .output()
            .unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);

        assert_eq!(
            errors.contains("the work directory's setup deletes"),
            refused,
            "{}: {errors}",
            results.display()
        );
        assert!(!output.status.success());
    }
}

#[test]
fn an_observer_whose_watch_fails_is_stopped_before_the_failure_is_reported() {
    let mut command = std::process::Command::new("sh");
    command.arg("-c").arg("exec sleep 30");
    let stopped = std::cell::Cell::new(false);
    let started = std::time::Instant::now();

    let outcome = run_until_stalled(
        command,
        || Err(std::io::Error::other("the reports directory went away")),
        Duration::from_secs(60),
        Duration::from_secs(1),
        |child| {
            stopped.set(true);
            child.kill().unwrap();
            true
        },
    );

    assert!(outcome.is_err());
    assert!(stopped.get());
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn the_container_the_databases_are_copied_from_carries_the_harness_label_and_the_run_s() {
    assert_eq!(
        database_copy_arguments(
            "observer-image",
            &["debar-malware-coverage-run=/runs/7".to_owned()]
        ),
        [
            "create",
            "--label",
            "debar-clamav-harness",
            "--label",
            "debar-malware-coverage-run=/runs/7",
            "--network",
            "none",
            "observer-image",
        ]
    );
}

#[test]
fn every_container_a_coverage_run_starts_carries_the_label_it_is_given() {
    let scratch = Scratch::new("container-label");
    scratch.file("inputs/a.txt", b"a");
    let calls = scratch.0.join("calls");
    let fake_docker = scratch.file(
        "bin/docker",
        format!("#!/bin/sh\necho \"$*\" >> '{}'\nexit 1\n", calls.display()).as_bytes(),
    );
    let mut permissions = fs::metadata(&fake_docker).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    fs::set_permissions(&fake_docker, permissions).unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_harness"))
        .arg("coverage")
        .arg("--input")
        .arg(scratch.0.join("inputs"))
        .arg("--debar-command")
        .arg("true")
        .arg("--work-directory")
        .arg(scratch.0.join("work"))
        .arg("--container-label")
        .arg("debar-malware-coverage-run=/runs/7")
        .env("PATH", scratch.0.join("bin"))
        .output()
        .unwrap();

    assert!(!output.status.success());
    let calls = fs::read_to_string(&calls).unwrap();
    assert!(
        calls.starts_with(
            "create --label debar-clamav-harness --label debar-malware-coverage-run=/runs/7 "
        ),
        "{calls}"
    );
}

#[test]
fn a_timed_out_debar_command_whose_cleanup_reports_failure_is_not_stopped_rather_than_timed_out() {
    let scratch = Scratch::new("cleanup-failed");
    let input = scratch.file("input.txt", b"input");
    let command = DebarCommand::with_time_limit(
        r"trap 'exit 86' TERM; sleep 30 & wait".to_owned(),
        Duration::from_secs(1),
    );

    let outcome = command.run(
        &input,
        Path::new("/databases"),
        &scratch.0.join("report"),
        &ScanAskedFor {
            matching: Matching::EveryMatch,
            scan_options: &ScanOptions::default(),
            judged_at: Moment::now(),
        },
        Path::new("/objects"),
    );

    assert!(
        matches!(outcome, Err(DebarCommandError::NotStopped { .. })),
        "{outcome:?}"
    );
}

#[test]
fn a_docker_call_that_does_not_answer_in_time_is_stopped_and_counts_as_no_answer() {
    let mut hanging = std::process::Command::new("sh");
    hanging.arg("-c").arg("exec sleep 30");
    let started = std::time::Instant::now();

    let answer = output_within(hanging, Duration::from_secs(1)).unwrap();

    assert!(answer.is_none());
    assert!(started.elapsed() < Duration::from_secs(5));
    let mut answering = std::process::Command::new("sh");
    answering.arg("-c").arg("echo gone >&2; exit 1");
    let answer = output_within(answering, Duration::from_secs(5))
        .unwrap()
        .unwrap();
    assert_eq!(answer.stderr, b"gone\n");
    assert!(!answer.status.success());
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
            &ScanAskedFor {
                matching: Matching::EveryMatch,
                scan_options: &ScanOptions::default(),
                judged_at: Moment::now(),
            },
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
fn the_size_limits_in_force_are_the_reference_s_defaults_where_the_job_sets_none() {
    assert_eq!(
        ScanOptions::default().size_limits_in_force(),
        SizeLimitsInForce {
            file_size: Some(104_857_600),
            scan_size: Some(419_430_400),
        }
    );
}

#[test]
fn the_size_limits_in_force_are_the_job_s_own_with_zero_switching_one_off() {
    assert_eq!(
        ScanOptions::parse("--max-file-size 417 --max-scan-size 0")
            .unwrap()
            .size_limits_in_force(),
        SizeLimitsInForce {
            file_size: Some(417),
            scan_size: None,
        }
    );
}

#[test]
fn a_file_size_limit_above_what_the_reference_accepts_is_in_force_at_its_largest() {
    assert_eq!(
        ScanOptions::parse("--max-file-size 9000000000")
            .unwrap()
            .size_limits_in_force()
            .file_size,
        Some(2_147_483_645)
    );
}

#[test]
fn the_independent_extractor_is_told_each_size_limit_in_force_and_none_where_one_is_off() {
    assert_eq!(
        extractor_size_limit_environment(SizeLimitsInForce {
            file_size: Some(417),
            scan_size: None,
        }),
        [
            "INDEPENDENT_EXTRACT_REFERENCE_MAX_FILE_SIZE=417".to_owned(),
            "INDEPENDENT_EXTRACT_REFERENCE_MAX_SCAN_SIZE=".to_owned(),
        ]
    );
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
fn a_debar_command_that_cannot_clear_the_run_s_containers_stops_the_run_whenever_it_exits() {
    let scratch = Scratch::new("containers-not-cleared");
    let input = scratch.file("input.txt", b"input");
    for command in [
        DebarCommand::new("exit 86".to_owned()),
        DebarCommand::with_time_limit("exit 86".to_owned(), Duration::from_secs(30)),
    ] {
        let started = std::time::Instant::now();

        let outcome = command.run(
            &input,
            Path::new("/databases"),
            &scratch.0.join("report"),
            &ScanAskedFor {
                matching: Matching::EveryMatch,
                scan_options: &ScanOptions::default(),
                judged_at: Moment::now(),
            },
            Path::new("/objects"),
        );

        assert!(
            matches!(outcome, Err(DebarCommandError::ContainersNotCleared { .. })),
            "{outcome:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}

#[test]
fn a_failed_watch_followed_by_a_stop_that_cannot_be_confirmed_says_the_observer_may_still_be_alive()
{
    let mut command = std::process::Command::new("sh");
    command.arg("-c").arg("exec sleep 30");

    let outcome = run_until_stalled(
        command,
        || Err(std::io::Error::other("the reports directory went away")),
        Duration::from_secs(60),
        Duration::from_secs(1),
        |_| false,
    );

    let error = outcome.err().unwrap().to_string();
    assert!(error.contains("the reports directory went away"), "{error}");
    assert!(error.contains("may still be alive"), "{error}");
}

#[test]
fn an_observer_whose_client_failed_while_its_container_still_runs_stops_the_run() {
    let scratch = Scratch::new("client-failed");
    scratch.file("inputs/a.txt", b"a");
    let fake_docker = scratch.file(
        "bin/docker",
        b"#!/bin/sh\ncase \"$1\" in\n  create) echo copy-container ;;\n  cp) mkdir -p \"$3\" && touch \"$3/main.cvd\" ;;\n  rm) ;;\n  run) exit 2 ;;\n  kill) exit 1 ;;\n  container) echo true ;;\nesac\n",
    );
    let mut permissions = fs::metadata(&fake_docker).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    fs::set_permissions(&fake_docker, permissions).unwrap();
    let started = std::time::Instant::now();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_harness"))
        .arg("coverage")
        .arg("--input")
        .arg(scratch.0.join("inputs"))
        .arg("--debar-command")
        .arg("true")
        .arg("--work-directory")
        .arg(scratch.0.join("work"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", scratch.0.join("bin").display()),
        )
        .output()
        .unwrap();

    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        errors.contains("could not be confirmed stopped"),
        "{errors}"
    );
    assert!(started.elapsed() < Duration::from_secs(30));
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

#[test]
fn the_databases_a_run_is_given_are_copied_as_files_and_nothing_else() {
    let scratch = Scratch::new("given-databases");
    scratch.file("given/main.cvd", b"main");
    scratch.file("given/daily.cvd", b"daily");
    scratch.file("given/folder/inside.cvd", b"inside");
    fs::create_dir_all(scratch.0.join("copied")).unwrap();

    copy_database_files(&scratch.0.join("given"), &scratch.0.join("copied")).unwrap();

    let mut copied: Vec<String> = fs::read_dir(scratch.0.join("copied"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    copied.sort();
    assert_eq!(copied, ["daily.cvd", "main.cvd"]);
    assert_eq!(
        fs::read(scratch.0.join("copied/main.cvd")).unwrap(),
        b"main"
    );
}

#[test]
fn a_folder_of_given_databases_that_is_missing_or_empty_is_refused() {
    let scratch = Scratch::new("no-given-databases");
    fs::create_dir_all(scratch.0.join("empty")).unwrap();
    fs::create_dir_all(scratch.0.join("copied")).unwrap();

    assert!(copy_database_files(&scratch.0.join("missing"), &scratch.0.join("copied")).is_err());
    assert!(copy_database_files(&scratch.0.join("empty"), &scratch.0.join("copied")).is_err());
}

#[test]
fn signatures_are_read_only_from_databases_that_hold_extended_signatures_and_nothing_else() {
    let directory = std::env::temp_dir().join(format!(
        "harness-extended-signatures-{}",
        std::process::id()
    ));
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("a.ndb"), "One:0:*:4142\n").unwrap();
    fs::write(directory.join("b.ndb"), "Two:0:*:4344\n").unwrap();
    let read = || {
        Databases::read(&directory)
            .unwrap()
            .signatures_if_all_are_extended()
            .unwrap()
    };

    let mut both = read().unwrap();
    both.sort();
    assert_eq!(
        both,
        vec!["One:0:*:4142".to_owned(), "Two:0:*:4344".to_owned()]
    );
    for other in ["own.sfp", "own.ftm", "own.ign2", "own.cvd", "own"] {
        let other = directory.join(other);
        fs::write(&other, "").unwrap();
        assert_eq!(read(), None, "{}", other.display());
        fs::remove_file(&other).unwrap();
    }
    std::os::unix::fs::symlink("a.ndb", directory.join("own.sfp")).unwrap();
    assert_eq!(read(), None);
    fs::remove_file(directory.join("own.sfp")).unwrap();
    fs::create_dir(directory.join("more.ndb")).unwrap();
    assert_eq!(read(), None);
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn databases_that_hold_a_folder_are_not_copied_without_their_start_up_programs() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let scratch = Scratch::new("start-up-programs-beside-a-folder");
    let directory = scratch.0.join("databases");
    fs::create_dir_all(directory.join("folder")).unwrap();
    fs::copy(
        fixtures.join("start-up-program-databases/start-up.cbc"),
        directory.join("start-up.cbc"),
    )
    .unwrap();
    fs::write(directory.join("folder/inside.ndb"), "A:0:*:41424344\n").unwrap();
    let destination = scratch.0.join("without");

    let without = Databases::read(&directory)
        .unwrap()
        .without_start_up_programs(&destination)
        .unwrap();

    assert!(without.is_none());
    assert!(!destination.exists());
}

#[test]
fn the_databases_without_their_start_up_programs_are_the_others_byte_for_byte() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let scratch = Scratch::new("without-start-up-programs");
    let given = Databases::read(&fixtures.join("start-up-program-databases")).unwrap();
    let destination = scratch.0.join("without");

    let without = given
        .without_start_up_programs(&destination)
        .unwrap()
        .unwrap();

    assert_eq!(without.directory(), destination);
    let mut kept: Vec<String> = fs::read_dir(&destination)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    kept.sort();
    assert_eq!(kept, ["beside.cbc", "beside.ndb"]);
    for name in &kept {
        assert_eq!(
            fs::read(destination.join(name)).unwrap(),
            fs::read(given.directory().join(name)).unwrap(),
            "{name}"
        );
    }
    let nowhere = scratch.0.join("nowhere");
    assert_eq!(without.without_start_up_programs(&nowhere).unwrap(), None);
    assert!(!nowhere.exists());
}

#[test]
fn only_a_program_that_runs_as_the_databases_load_is_a_start_up_program() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let mut start_up = Vec::new();
    for directory in [
        "program-answers-databases",
        "programs-in-elf-and-macho-databases",
        "programs-that-never-run-databases",
        "start-up-program-databases",
    ] {
        for entry in fs::read_dir(fixtures.join(directory)).unwrap() {
            let path = entry.unwrap().path();
            if is_a_start_up_program(&fs::read(&path).unwrap()) {
                start_up.push(path.file_name().unwrap().to_str().unwrap().to_owned());
            }
        }
    }
    start_up.sort();
    assert_eq!(
        start_up,
        ["start-up-turning-nothing-off.cbc", "start-up.cbc"]
    );
    for damaged in [
        &b""[..],
        b"ClamBC",
        b"ClamBCag",
        b"ClamBCag`|",
        b"ClamBCag`|ahaa",
        b"ClamBCag`|`p",
        b"ClamBCag`|`\xff",
        b"ClamBCag`|pppppppppppppppppp",
    ] {
        assert!(!is_a_start_up_program(damaged), "{damaged:?}");
    }
}
