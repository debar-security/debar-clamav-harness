#![allow(clippy::unwrap_used)]

use harness::coverage::{DebarScan, MissingReason, ResultsFile, SampleCoverage, tabulate};
use harness_report::{DatabaseVersion, Object, ObjectId, Report, Scanner, Sha256, Verdict};

fn sha(fill: u8) -> Sha256 {
    Sha256::from_digest([fill; 32])
}

fn object(id: u64, parent: Option<u64>, file_type: Option<&str>, content: u8) -> Object {
    Object {
        id: ObjectId(id),
        parent: parent.map(ObjectId),
        depth: u32::from(parent.is_some()),
        file_type: file_type.map(str::to_owned),
        size: u64::from(content).saturating_mul(10),
        sha256: sha(content),
        detections: Vec::new(),
    }
}

fn at_depth(mut object: Object, depth: u32) -> Object {
    object.depth = depth;
    object
}

fn detected(mut object: Object, names: &[&str]) -> Object {
    object.detections = names.iter().map(|name| (*name).to_owned()).collect();
    object
}

fn report(objects: Vec<Object>) -> Report {
    report_with_daily_version(objects, 1)
}

fn report_with_daily_version(objects: Vec<Object>, daily_version: u32) -> Report {
    let any_detection = objects.iter().any(|object| !object.detections.is_empty());
    let verdict = if any_detection {
        Verdict::StrongIndicator
    } else {
        Verdict::NothingFound
    };
    let scanner = Scanner {
        name: "test".to_owned(),
        version: "0".to_owned(),
        databases: vec![DatabaseVersion {
            name: "daily".to_owned(),
            version: daily_version,
        }],
    };
    Report::from_parts(scanner, verdict, objects).unwrap()
}

fn executable(names: &[&str]) -> Report {
    report(vec![detected(
        object(0, None, Some("CL_TYPE_MSEXE"), 1),
        names,
    )])
}

fn reported(report: Report) -> DebarScan {
    DebarScan::Reported(Box::new(report))
}

fn measure_sample(reference: &Report, debar: &DebarScan) -> SampleCoverage {
    harness::coverage::measure_sample("sample", Some(reference), debar)
}

#[test]
fn a_sample_is_of_the_kind_the_reference_typed_its_top_level_object() {
    let sample = measure_sample(&executable(&[]), &reported(executable(&[])));
    assert_eq!(sample.kind, "CL_TYPE_MSEXE");

    let untyped = report(vec![object(0, None, None, 1)]);
    let sample = measure_sample(&untyped, &reported(untyped.clone()));
    assert_eq!(sample.kind, "untyped");
}

#[test]
fn debar_matches_when_it_reports_a_name_the_reference_reports_anywhere_in_the_sample() {
    let reference = executable(&["Win.Trojan.Agent-1", "Win.Trojan.Agent-2"]);
    let debar = executable(&["Win.Trojan.Agent-2"]);

    let sample = measure_sample(&reference, &reported(debar));

    assert!(sample.detected_by_reference());
    assert!(sample.debar_reports_a_reference_name());
    assert!(!sample.debar_reports_every_reference_name());
    assert_eq!(sample.missing, None);
}

#[test]
fn a_name_only_debar_reports_is_counted_apart_and_is_not_a_match() {
    let reference = executable(&["Win.Trojan.Agent-1"]);
    let debar = executable(&["Win.Trojan.Other-9"]);

    let sample = measure_sample(&reference, &reported(debar));

    assert!(!sample.debar_reports_a_reference_name());
    assert_eq!(sample.debar_only, ["Win.Trojan.Other-9"]);
}

#[test]
fn a_sample_debar_failed_to_scan_is_missed_because_debar_failed() {
    let failed = DebarScan::Failed("exit status: 101".to_owned());

    let sample = measure_sample(&executable(&["Win.Trojan.Agent-1"]), &failed);

    assert!(!sample.debar_reports_a_reference_name());
    assert_eq!(sample.missing, Some(MissingReason::DebarFailed));
}

#[test]
fn a_detection_inside_an_object_debar_never_reached_is_missed_as_not_reached() {
    let reference = report(vec![
        object(0, None, Some("CL_TYPE_MSEXE"), 1),
        object(1, Some(0), Some("CL_TYPE_ZIP"), 2),
        detected(
            at_depth(object(2, Some(1), Some("CL_TYPE_MSEXE"), 3), 2),
            &["Win.Trojan.Agent-1"],
        ),
    ]);
    let debar = report(vec![object(0, None, Some("CL_TYPE_MSEXE"), 1)]);

    let sample = measure_sample(&reference, &reported(debar));

    assert_eq!(
        sample.missing,
        Some(MissingReason::NotReached {
            file_type: Some("CL_TYPE_ZIP".to_owned()),
            inside: Some("CL_TYPE_MSEXE".to_owned()),
        })
    );
}

#[test]
fn a_detection_on_an_object_debar_typed_otherwise_is_missed_as_typed_differently() {
    let reference = executable(&["Win.Trojan.Agent-1"]);
    let debar = report(vec![object(0, None, None, 1)]);

    let sample = measure_sample(&reference, &reported(debar));

    assert_eq!(
        sample.missing,
        Some(MissingReason::TypedDifferently {
            reference: Some("CL_TYPE_MSEXE".to_owned()),
            debar: None,
        })
    );
}

#[test]
fn a_reference_heuristic_debar_does_not_report_is_missed_by_its_name() {
    let reference = executable(&["Heuristics.Broken.Executable"]);

    let sample = measure_sample(&reference, &reported(executable(&[])));

    assert_eq!(
        sample.missing,
        Some(MissingReason::ReferenceHeuristic {
            signature: "Heuristics.Broken.Executable".to_owned(),
        })
    );
}

#[test]
fn a_signature_debar_does_not_match_on_an_object_both_reached_is_missed_as_not_matched() {
    let reference = executable(&["Win.Trojan.Agent-1"]);

    let sample = measure_sample(&reference, &reported(executable(&[])));

    assert_eq!(
        sample.missing,
        Some(MissingReason::NotMatched {
            file_type: Some("CL_TYPE_MSEXE".to_owned()),
        })
    );
}

#[test]
fn a_sample_the_reference_does_not_detect_has_no_missing_reason() {
    let sample = measure_sample(&executable(&[]), &reported(executable(&[])));

    assert!(!sample.detected_by_reference());
    assert_eq!(sample.missing, None);
}

#[test]
fn the_table_counts_each_kind_and_the_overall_share_of_reference_detections_debar_makes() {
    let pdf = report(vec![detected(
        object(0, None, Some("CL_TYPE_PDF"), 9),
        &["Pdf.Exploit.Agent-1"],
    )]);
    let samples = [
        measure_sample(
            &executable(&["Win.Trojan.Agent-1"]),
            &reported(executable(&["Win.Trojan.Agent-1"])),
        ),
        measure_sample(
            &executable(&["Win.Trojan.Agent-1"]),
            &reported(executable(&[])),
        ),
        measure_sample(&executable(&[]), &reported(executable(&["Win.Extra-1"]))),
        measure_sample(&pdf, &DebarScan::Failed("signal: 11".to_owned())),
    ];

    let table = tabulate(&samples).to_string();

    assert!(
        table.contains("| CL_TYPE_MSEXE | 3 | 2 | 1 | 50.0% of 2 | 1 | 1 | 0 | 0 | 0 |"),
        "{table}"
    );
    assert!(
        table.contains("| CL_TYPE_PDF | 1 | 1 | 0 | 0.0% of 1 | 0 | 0 | 1 | 0 | 0 |"),
        "{table}"
    );
    assert!(
        table.contains("| All | 4 | 3 | 1 | 33.3% of 3 | 1 | 1 | 1 | 0 | 0 |"),
        "{table}"
    );
    assert!(
        table.contains("| 1 | 0 | signature not matched on a CL_TYPE_MSEXE both reached |"),
        "{table}"
    );
    assert!(
        table.contains("| 1 | 0 | Debar failed to scan the sample |"),
        "{table}"
    );
}

#[test]
fn a_sample_the_reference_failed_to_scan_is_counted_apart_and_left_out_of_the_share() {
    let reference_failed = harness::coverage::measure_sample(
        "unscannable",
        None,
        &reported(executable(&["Win.Trojan.Agent-1"])),
    );
    assert!(!reference_failed.detected_by_reference());
    assert_eq!(reference_failed.debar_only, Vec::<String>::new());
    assert_eq!(
        reference_failed.debar_where_reference_failed,
        ["Win.Trojan.Agent-1"]
    );
    assert_eq!(reference_failed.missing, None);
    let samples = [
        measure_sample(
            &executable(&["Win.Trojan.Agent-1"]),
            &reported(executable(&["Win.Trojan.Agent-1"])),
        ),
        reference_failed,
    ];

    let table = tabulate(&samples).to_string();

    assert!(
        table.contains(
            "| Debar only | Debar failed | Reference failed | Debar detects, reference failed |"
        ),
        "{table}"
    );
    assert!(
        table.contains("| All | 2 | 1 | 1 | 100.0% of 1 | 1 | 0 | 0 | 1 | 1 |"),
        "{table}"
    );
    assert!(
        table.contains("across 2 samples, 1 of which the reference failed to scan"),
        "{table}"
    );
}

#[test]
fn the_outermost_difference_on_the_path_to_a_detection_is_the_reason_it_was_missed() {
    let reference = report(vec![
        object(0, None, Some("CL_TYPE_MSEXE"), 1),
        object(1, Some(0), Some("CL_TYPE_ZIP"), 2),
        detected(
            at_depth(object(2, Some(1), Some("CL_TYPE_MSEXE"), 3), 2),
            &["Win.Trojan.Agent-1"],
        ),
    ]);
    let debar = report(vec![object(0, None, None, 1)]);

    let sample = measure_sample(&reference, &reported(debar));

    assert_eq!(
        sample.missing,
        Some(MissingReason::TypedDifferently {
            reference: Some("CL_TYPE_MSEXE".to_owned()),
            debar: None,
        })
    );
}

#[test]
fn a_reference_name_debar_misses_beside_one_it_reports_has_a_reason_of_its_own() {
    let reference = report(vec![
        detected(
            object(0, None, Some("CL_TYPE_MSEXE"), 1),
            &["Win.Trojan.Agent-1"],
        ),
        detected(
            object(1, Some(0), Some("CL_TYPE_ZIP"), 2),
            &["Win.Trojan.Agent-2"],
        ),
    ]);
    let debar = report(vec![detected(
        object(0, None, Some("CL_TYPE_MSEXE"), 1),
        &["Win.Trojan.Agent-1"],
    )]);

    let sample = measure_sample(&reference, &reported(debar));

    assert_eq!(sample.missing, None);
    assert_eq!(
        sample.partly_missing,
        Some(MissingReason::NotReached {
            file_type: Some("CL_TYPE_ZIP".to_owned()),
            inside: Some("CL_TYPE_MSEXE".to_owned()),
        })
    );
    let table = tabulate(&[sample]).to_string();
    assert!(
        table.contains("| 0 | 1 | a CL_TYPE_ZIP inside a CL_TYPE_MSEXE not reached |"),
        "{table}"
    );
}

#[test]
fn the_share_is_rounded_to_the_nearest_tenth_of_a_percent() {
    let detected_and_matched = || {
        measure_sample(
            &executable(&["Win.Trojan.Agent-1"]),
            &reported(executable(&["Win.Trojan.Agent-1"])),
        )
    };
    let samples = [
        detected_and_matched(),
        detected_and_matched(),
        measure_sample(
            &executable(&["Win.Trojan.Agent-1"]),
            &reported(executable(&[])),
        ),
    ];

    let table = tabulate(&samples).to_string();

    assert!(table.contains("66.7%"), "{table}");
}

#[test]
fn a_debar_report_of_other_content_is_a_debar_failure_on_that_sample_and_the_run_goes_on() {
    let reference = executable(&["Win.Trojan.Agent-1"]);
    let other_content = report(vec![object(0, None, Some("CL_TYPE_MSEXE"), 2)]);

    let sample = measure_sample(&reference, &reported(other_content));

    assert!(
        sample
            .debar_failure
            .as_deref()
            .is_some_and(|failure| failure.contains("different inputs")),
        "{sample:?}"
    );
    assert_eq!(sample.debar, None);
    assert_eq!(sample.missing, Some(MissingReason::DebarFailed));
    let table = tabulate(&[sample]).to_string();
    assert!(
        table.contains("| All | 1 | 1 | 0 | 0.0% of 1 | 0 | 0 | 1 | 0 | 0 |"),
        "{table}"
    );
}

#[test]
fn a_sample_debar_scanned_with_other_databases_is_flagged_and_the_table_says_the_run_is_not_comparable()
 {
    let reference = executable(&["Win.Trojan.Agent-1"]);
    let debar = report_with_daily_version(
        vec![detected(
            object(0, None, Some("CL_TYPE_MSEXE"), 1),
            &["Win.Trojan.Agent-1"],
        )],
        2,
    );

    let sample = measure_sample(&reference, &reported(debar));

    assert!(sample.databases_differ);
    let table = tabulate(&[sample]);
    assert_eq!(table.samples_with_other_databases(), 1);
    assert!(
        table
            .to_string()
            .contains("Debar loaded other databases than the reference on 1 sample"),
        "{table}"
    );
}

#[test]
fn a_sample_scanned_with_the_same_databases_is_not_flagged() {
    let sample = measure_sample(
        &executable(&["Win.Trojan.Agent-1"]),
        &reported(executable(&["Win.Trojan.Agent-1"])),
    );

    assert!(!sample.databases_differ);
    assert_eq!(tabulate(&[sample]).samples_with_other_databases(), 0);
}

#[test]
fn each_sample_is_on_disk_as_a_json_line_as_soon_as_it_is_recorded() {
    let path = std::env::temp_dir().join(format!(
        "harness-coverage-results-{}.jsonl",
        std::process::id()
    ));
    let mut results = ResultsFile::create(&path).unwrap();

    results
        .record(&measure_sample(
            &executable(&["Win.Trojan.Agent-1"]),
            &reported(executable(&["Win.Trojan.Agent-1"])),
        ))
        .unwrap();
    let written = std::fs::read_to_string(&path).unwrap();
    results
        .record(&measure_sample(
            &executable(&[]),
            &reported(executable(&[])),
        ))
        .unwrap();
    let written_after_two = std::fs::read_to_string(&path).unwrap();
    drop(results);
    std::fs::remove_file(&path).unwrap();

    assert_eq!(written.lines().count(), 1, "{written}");
    assert!(written.contains("Win.Trojan.Agent-1"), "{written}");
    assert_eq!(written_after_two.lines().count(), 2, "{written_after_two}");
}

#[test]
fn a_limit_debar_reached_is_recorded_and_printed_but_does_not_change_the_coverage() {
    let reference = executable(&["Win.Trojan.Agent"]);
    let debar =
        executable(&["Win.Trojan.Agent"]).with_limits_reached(std::collections::BTreeSet::from([
            harness_report::Limit::ScanTime,
            harness_report::Limit::HeldBytes,
        ]));

    let sample = harness::coverage::measure_sample(
        "sample.exe",
        Some(&reference),
        &DebarScan::Reported(Box::new(debar)),
    );

    assert_eq!(
        sample.debar_limits,
        Some(std::collections::BTreeSet::from([
            harness_report::Limit::ScanTime,
            harness_report::Limit::HeldBytes,
        ]))
    );
    assert!(sample.debar_reports_every_reference_name());
    assert_eq!(sample.missing, None);
    let table = tabulate(&[sample]);
    assert_eq!(table.all.debar_reports_every_reference_name, 1);
    let printed = table.to_string();
    assert!(
        printed.contains("Debar reached a limit on 1 sample: scan-time on 1, held-bytes on 1."),
        "{printed}"
    );
}

#[test]
fn a_debar_report_that_does_not_say_which_limits_it_reached_records_none() {
    let sample = harness::coverage::measure_sample(
        "sample.exe",
        Some(&executable(&[])),
        &DebarScan::Reported(Box::new(executable(&[]))),
    );
    assert_eq!(sample.debar_limits, None);
    assert!(!tabulate(&[sample]).to_string().contains("limit"));
}
