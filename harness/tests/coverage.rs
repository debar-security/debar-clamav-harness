#![allow(clippy::unwrap_used)]

use harness::coverage::{DebarScan, MissingReason, SampleCoverage, tabulate};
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
            version: 1,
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
    DebarScan::Reported(report)
}

fn measure_sample(
    reference: &Report,
    debar: &DebarScan,
) -> Result<SampleCoverage, harness::comparison::DifferentInputs> {
    harness::coverage::measure_sample("sample", Some(reference), debar)
}

#[test]
fn a_sample_is_of_the_kind_the_reference_typed_its_top_level_object() {
    let sample = measure_sample(&executable(&[]), &reported(executable(&[]))).unwrap();
    assert_eq!(sample.kind, "CL_TYPE_MSEXE");

    let untyped = report(vec![object(0, None, None, 1)]);
    let sample = measure_sample(&untyped, &reported(untyped.clone())).unwrap();
    assert_eq!(sample.kind, "untyped");
}

#[test]
fn debar_matches_when_it_reports_a_name_the_reference_reports_anywhere_in_the_sample() {
    let reference = executable(&["Win.Trojan.Agent-1", "Win.Trojan.Agent-2"]);
    let debar = executable(&["Win.Trojan.Agent-2"]);

    let sample = measure_sample(&reference, &reported(debar)).unwrap();

    assert!(sample.detected_by_reference());
    assert!(sample.debar_reports_a_reference_name());
    assert!(!sample.debar_reports_every_reference_name());
    assert_eq!(sample.missing, None);
}

#[test]
fn a_name_only_debar_reports_is_counted_apart_and_is_not_a_match() {
    let reference = executable(&["Win.Trojan.Agent-1"]);
    let debar = executable(&["Win.Trojan.Other-9"]);

    let sample = measure_sample(&reference, &reported(debar)).unwrap();

    assert!(!sample.debar_reports_a_reference_name());
    assert_eq!(sample.debar_only, ["Win.Trojan.Other-9"]);
}

#[test]
fn a_sample_debar_failed_to_scan_is_missed_because_debar_failed() {
    let failed = DebarScan::Failed("exit status: 101".to_owned());

    let sample = measure_sample(&executable(&["Win.Trojan.Agent-1"]), &failed).unwrap();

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

    let sample = measure_sample(&reference, &reported(debar)).unwrap();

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

    let sample = measure_sample(&reference, &reported(debar)).unwrap();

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

    let sample = measure_sample(&reference, &reported(executable(&[]))).unwrap();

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

    let sample = measure_sample(&reference, &reported(executable(&[]))).unwrap();

    assert_eq!(
        sample.missing,
        Some(MissingReason::NotMatched {
            file_type: Some("CL_TYPE_MSEXE".to_owned()),
        })
    );
}

#[test]
fn a_sample_the_reference_does_not_detect_has_no_missing_reason() {
    let sample = measure_sample(&executable(&[]), &reported(executable(&[]))).unwrap();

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
        )
        .unwrap(),
        measure_sample(
            &executable(&["Win.Trojan.Agent-1"]),
            &reported(executable(&[])),
        )
        .unwrap(),
        measure_sample(&executable(&[]), &reported(executable(&["Win.Extra-1"]))).unwrap(),
        measure_sample(&pdf, &DebarScan::Failed("signal: 11".to_owned())).unwrap(),
    ];

    let table = tabulate(&samples).to_string();

    assert!(
        table.contains("| CL_TYPE_MSEXE | 3 | 2 | 1 | 50.0% | 1 | 1 | 0 | 0 |"),
        "{table}"
    );
    assert!(
        table.contains("| CL_TYPE_PDF | 1 | 1 | 0 | 0.0% | 0 | 0 | 1 | 0 |"),
        "{table}"
    );
    assert!(
        table.contains("| All | 4 | 3 | 1 | 33.3% | 1 | 1 | 1 | 0 |"),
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
    )
    .unwrap();
    assert!(!reference_failed.detected_by_reference());
    assert_eq!(reference_failed.debar_only, Vec::<String>::new());
    assert_eq!(reference_failed.missing, None);
    let samples = [
        measure_sample(
            &executable(&["Win.Trojan.Agent-1"]),
            &reported(executable(&["Win.Trojan.Agent-1"])),
        )
        .unwrap(),
        reference_failed,
    ];

    let table = tabulate(&samples).to_string();

    assert!(
        table.contains("| Debar only | Debar failed | Reference failed |"),
        "{table}"
    );
    assert!(
        table.contains("| All | 2 | 1 | 1 | 100.0% | 1 | 0 | 0 | 1 |"),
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

    let sample = measure_sample(&reference, &reported(debar)).unwrap();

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

    let sample = measure_sample(&reference, &reported(debar)).unwrap();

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
        .unwrap()
    };
    let samples = [
        detected_and_matched(),
        detected_and_matched(),
        measure_sample(
            &executable(&["Win.Trojan.Agent-1"]),
            &reported(executable(&[])),
        )
        .unwrap(),
    ];

    let table = tabulate(&samples).to_string();

    assert!(table.contains("66.7%"), "{table}");
}
