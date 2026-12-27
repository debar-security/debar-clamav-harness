#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::expectations::{Expectations, ExpectationsError, Unmet};
use harness_report::Sha256;

fn sha(fill: u8) -> Sha256 {
    Sha256::from_digest([fill; 32])
}

fn hex(fill: u8) -> String {
    format!("{fill:02x}").repeat(32)
}

fn inputs(fills: &[u8]) -> BTreeSet<Sha256> {
    fills.iter().map(|fill| sha(*fill)).collect()
}

fn expectations(lines: &[String]) -> Expectations {
    Expectations::read(lines.join("\n").as_bytes()).unwrap()
}

fn required(input: u8, archive: u8, files: &[u8]) -> String {
    let files: Vec<String> = files
        .iter()
        .map(|file| format!("\"{}\"", hex(*file)))
        .collect();
    format!(
        r#"{{"kind":"extra_content_required","input":"{}","archive":"{}","files":[{}]}}"#,
        hex(input),
        hex(archive),
        files.join(",")
    )
}

fn detection_required(input: u8, path: &[u8], signature: &str) -> String {
    let path: Vec<String> = path
        .iter()
        .map(|object| format!("\"{}\"", hex(*object)))
        .collect();
    format!(
        r#"{{"kind":"detection_required","input":"{}","path":[{}],"signature":"{signature}"}}"#,
        hex(input),
        path.join(",")
    )
}

fn detected_as(names: &[&str], mut reported: Difference) -> Difference {
    if let DifferenceKind::ObjectOnlyInDebar { detections, .. } = &mut reported.kind {
        *detections = names.iter().map(|name| (*name).to_owned()).collect();
    }
    reported
}

fn object_required(input: u8, path: &[u8], detections: &[&str]) -> String {
    let path: Vec<String> = path
        .iter()
        .map(|object| format!("\"{}\"", hex(*object)))
        .collect();
    let detections: Vec<String> = detections
        .iter()
        .map(|signature| format!("\"{signature}\""))
        .collect();
    format!(
        r#"{{"kind":"extra_object_required","input":"{}","debar_path":[{}],"detections":[{}]}}"#,
        hex(input),
        path.join(","),
        detections.join(",")
    )
}

fn refused(input: u8) -> String {
    format!(
        r#"{{"kind":"extra_content_refused","input":"{}"}}"#,
        hex(input)
    )
}

fn object_only_in_debar(input: u8, path: &[u8]) -> Difference {
    detected_object_only_in_debar(input, path, &[])
}

fn detected_object_only_in_debar(input: u8, path: &[u8], detections: &[&str]) -> Difference {
    let path = ObjectPath(path.iter().map(|object| sha(*object)).collect());
    Difference {
        input: sha(input),
        kind: DifferenceKind::ObjectOnlyInDebar {
            path: path.clone(),
            debar_path: path,
            file_type: Some("CL_TYPE_RAR".to_owned()),
            container_type: Some("CL_TYPE_ZIP".to_owned()),
            detections: detections.iter().map(ToString::to_string).collect(),
        },
    }
}

fn a_carrier_with_its_archive_and_files(input: u8) -> Vec<Difference> {
    vec![
        object_only_in_debar(input, &[7]),
        object_only_in_debar(input, &[7, 8]),
        object_only_in_debar(input, &[7, 9]),
    ]
}

#[test]
fn an_archive_and_its_files_debar_reports_meet_what_is_required() {
    let expected = expectations(&[required(1, 7, &[8, 9])]);

    assert_eq!(
        expected.check(&inputs(&[1]), &a_carrier_with_its_archive_and_files(1)),
        vec![]
    );
}

#[test]
fn a_report_without_the_archive_fails_even_when_nothing_else_differs() {
    let expected = expectations(&[required(1, 7, &[8, 9])]);

    assert_eq!(
        expected.check(&inputs(&[1]), &[]),
        vec![
            Unmet::ArchiveNotReported {
                input: sha(1),
                archive: sha(7)
            },
            Unmet::FileNotReported {
                input: sha(1),
                archive: sha(7),
                file: sha(8)
            },
            Unmet::FileNotReported {
                input: sha(1),
                archive: sha(7),
                file: sha(9)
            },
        ]
    );
}

#[test]
fn a_report_missing_one_file_of_the_archive_fails_for_that_file_alone() {
    let expected = expectations(&[required(1, 7, &[8, 9])]);
    let mut reported = a_carrier_with_its_archive_and_files(1);
    reported.pop();

    assert_eq!(
        expected.check(&inputs(&[1]), &reported),
        vec![Unmet::FileNotReported {
            input: sha(1),
            archive: sha(7),
            file: sha(9)
        }]
    );
}

#[test]
fn an_object_required_with_its_detections_is_met_only_by_a_report_that_makes_each_of_them() {
    let expected = expectations(&[object_required(1, &[7], &["Win.One-1", "Win.Two-1"])]);
    let check = |reported: &[Difference]| expected.check(&inputs(&[1]), reported);
    let not_detected = |signature: &str| Unmet::DetectionNotReported {
        input: sha(1),
        debar_path: ObjectPath(vec![sha(7)]),
        signature: signature.to_owned(),
    };

    assert_eq!(
        check(&[detected_object_only_in_debar(
            1,
            &[7],
            &["Win.Two-1", "Win.Three-1", "Win.One-1"]
        )]),
        vec![]
    );
    assert_eq!(
        check(&[detected_object_only_in_debar(1, &[7], &["Win.One-1"])]),
        vec![not_detected("Win.Two-1")]
    );
    assert_eq!(
        check(&[object_only_in_debar(1, &[7])]),
        vec![not_detected("Win.One-1"), not_detected("Win.Two-1")]
    );
    assert_eq!(
        check(&[]),
        vec![Unmet::ObjectNotReported {
            input: sha(1),
            debar_path: ObjectPath(vec![sha(7)])
        }]
    );
}

#[test]
fn a_detection_missing_from_one_of_two_equal_objects_at_a_path_does_not_meet_what_is_required() {
    let expected = expectations(&[object_required(1, &[7], &["Win.One-1"])]);
    let reported = vec![
        detected_object_only_in_debar(1, &[7], &["Win.One-1"]),
        object_only_in_debar(1, &[7]),
    ];

    assert_eq!(
        expected.check(&inputs(&[1]), &reported),
        vec![Unmet::DetectionNotReported {
            input: sha(1),
            debar_path: ObjectPath(vec![sha(7)]),
            signature: "Win.One-1".to_owned()
        }]
    );
}

#[test]
fn an_object_is_required_at_its_full_path_through_holders_the_reference_reached() {
    let expected = expectations(&[object_required(1, &[6, 7, 8], &["Win.One-1"])]);
    let missing = vec![Unmet::ObjectNotReported {
        input: sha(1),
        debar_path: ObjectPath(vec![sha(6), sha(7), sha(8)]),
    }];

    assert_eq!(
        expected.check(
            &inputs(&[1]),
            &[detected_object_only_in_debar(1, &[6, 7, 8], &["Win.One-1"])]
        ),
        vec![]
    );
    for elsewhere in [&[8_u8][..], &[7, 8], &[7, 6, 8], &[6, 7]] {
        assert_eq!(
            expected.check(
                &inputs(&[1]),
                &[detected_object_only_in_debar(1, elsewhere, &["Win.One-1"])]
            ),
            missing,
            "{elsewhere:?}"
        );
    }
}

#[test]
fn an_object_reported_at_another_path_or_for_another_input_does_not_meet_what_is_required() {
    let expected = expectations(&[required(1, 7, &[8])]);
    let reported = vec![
        object_only_in_debar(1, &[8]),
        object_only_in_debar(1, &[8, 7]),
        object_only_in_debar(2, &[7]),
        object_only_in_debar(2, &[7, 8]),
    ];

    assert_eq!(
        expected.check(&inputs(&[1, 2]), &reported),
        vec![
            Unmet::ArchiveNotReported {
                input: sha(1),
                archive: sha(7)
            },
            Unmet::FileNotReported {
                input: sha(1),
                archive: sha(7),
                file: sha(8)
            },
        ]
    );
}

#[test]
fn an_object_reported_without_the_detection_required_of_it_fails() {
    let expected = expectations(&[
        required(1, 7, &[8]),
        detection_required(1, &[7, 8], "Win.Test.Example-1"),
    ]);
    let not_reported = vec![Unmet::DetectionNotReported {
        input: sha(1),
        debar_path: ObjectPath(vec![sha(7), sha(8)]),
        signature: "Win.Test.Example-1".to_owned(),
    }];
    let reports =
        |file: Difference| expected.check(&inputs(&[1, 2]), &[object_only_in_debar(1, &[7]), file]);
    let file = || object_only_in_debar(1, &[7, 8]);

    assert_eq!(reports(file()), not_reported);
    assert_eq!(
        reports(detected_as(&["Win.Test.Another-1"], file())),
        not_reported
    );
    assert_eq!(
        reports(detected_as(
            &["Win.Test.Another-1", "Win.Test.Example-1"],
            file()
        )),
        vec![]
    );
}

#[test]
fn a_detection_on_another_object_or_input_does_not_meet_what_is_required() {
    let expected = expectations(&[detection_required(1, &[7, 8], "Win.Test.Example-1")]);
    let reported = [(1, vec![7]), (1, vec![8]), (2, vec![7, 8])].map(|(input, path)| {
        detected_as(&["Win.Test.Example-1"], object_only_in_debar(input, &path))
    });

    assert_eq!(expected.check(&inputs(&[1, 2]), &reported).len(), 1);
}

#[test]
fn an_input_named_only_by_a_required_detection_must_be_compared_too() {
    let expected =
        expectations(&[detection_required(1, &[7], "Win.Test.Example-1")]).and(expectations(&[
            detection_required(2, &[7], "Win.Test.Example-1"),
        ]));

    assert!(!expected.is_empty());
    assert_eq!(
        expected.check(&inputs(&[]), &[]),
        vec![
            Unmet::InputNotCompared { input: sha(1) },
            Unmet::InputNotCompared { input: sha(2) },
        ]
    );
}

#[test]
fn an_input_the_run_did_not_compare_fails_what_is_required_of_it() {
    let expected = expectations(&[required(1, 7, &[8]), refused(2)]);

    assert_eq!(
        expected.check(&inputs(&[]), &[]),
        vec![
            Unmet::InputNotCompared { input: sha(1) },
            Unmet::InputNotCompared { input: sha(2) },
        ]
    );
}

#[test]
fn an_object_claimed_on_a_refused_input_fails_whatever_it_is_or_how_it_is_admitted() {
    let expected = expectations(&[refused(3)]);
    let reported = vec![
        object_only_in_debar(3, &[7]),
        object_only_in_debar(3, &[7, 8]),
        object_only_in_debar(4, &[7]),
    ];

    assert_eq!(
        expected.check(&inputs(&[3, 4]), &reported),
        vec![
            Unmet::ClaimedOnARefusedInput {
                input: sha(3),
                debar_path: ObjectPath(vec![sha(7)])
            },
            Unmet::ClaimedOnARefusedInput {
                input: sha(3),
                debar_path: ObjectPath(vec![sha(7), sha(8)])
            },
        ]
    );
}

#[test]
fn a_refused_input_on_which_debar_claims_nothing_meets_what_is_expected_of_it() {
    let expected = expectations(&[refused(3)]);
    let reported = vec![Difference {
        input: sha(3),
        kind: DifferenceKind::DetectionOnlyInReference {
            path: ObjectPath(vec![]),
            signature: "Win.Test.Example-1".to_owned(),
        },
    }];

    assert_eq!(expected.check(&inputs(&[3]), &reported), vec![]);
}

#[test]
fn lines_are_read_from_several_lists_and_a_line_that_is_not_an_expectation_is_refused() {
    let first = expectations(&[required(1, 7, &[8])]);
    let second = expectations(&[refused(2)]);

    let both = first.and(second);

    assert_eq!(both.check(&inputs(&[1, 2]), &[]).len(), 2);
    let both = both.and(expectations(&[object_required(1, &[6], &[])]));
    assert_eq!(both.check(&inputs(&[1, 2]), &[]).len(), 3);
    assert_eq!(both.check(&inputs(&[2]), &[]).len(), 1);
    for line in [
        r#"{"kind":"extra_content_required","input":"nothex","archive":"x","files":[]}"#,
        r#"{"kind":"extra_content_unknown","input":"x"}"#,
        r#"{"input":"x"}"#,
        &object_required(1, &[], &[]),
        r"not json",
        &object_required(1, &[], &["Win.One-1"]),
        &object_required(1, &[7], &[]).replace(r#","detections":[]"#, ""),
    ] {
        assert!(Expectations::read(line.as_bytes()).is_err(), "{line}");
    }
}

#[test]
fn an_object_required_at_a_path_is_met_only_by_an_object_reported_there() {
    let expected = expectations(&[object_required(1, &[7, 8], &[])]);

    assert_eq!(
        expected.check(&inputs(&[1]), &[object_only_in_debar(1, &[7, 8])]),
        []
    );
    for reported in [
        vec![],
        vec![object_only_in_debar(1, &[8])],
        vec![object_only_in_debar(1, &[7, 8, 9])],
        vec![object_only_in_debar(2, &[7, 8])],
    ] {
        assert_eq!(
            expected.check(&inputs(&[1, 2]), &reported),
            [Unmet::ObjectNotReported {
                input: sha(1),
                debar_path: ObjectPath(vec![sha(7), sha(8)]),
            }]
        );
    }
    assert_eq!(
        expected.check(&inputs(&[2]), &[]),
        [Unmet::InputNotCompared { input: sha(1) }]
    );
}

#[test]
fn the_mail_content_expectations_require_or_refuse_each_fixture() {
    let required =
        Expectations::read(include_str!("../../debar-expected-mail-content.jsonl").as_bytes())
            .unwrap();
    let refused =
        Expectations::read(include_str!("../../debar-refused-mail-content.jsonl").as_bytes())
            .unwrap();

    assert_eq!(required.required_inputs().len(), 14);
    assert_eq!(refused.refused_inputs().len(), 5);
    assert!(
        refused
            .refused_inputs()
            .is_disjoint(&required.required_inputs())
    );
}

#[test]
fn the_carrier_expectations_hold_every_fixture_with_no_known_difference() {
    let required = Expectations::read(
        include_str!("../../debar-expected-rar-carrier-extra-content.jsonl").as_bytes(),
    )
    .unwrap();
    let refused =
        Expectations::read(include_str!("../../debar-refused-rar-carrier-claims.jsonl").as_bytes())
            .unwrap();
    let pinned: BTreeSet<String> = include_str!("../../debar-known-differences-rar-carriers.jsonl")
        .lines()
        .map(|line| {
            let line: serde_json::Value = serde_json::from_str(line).unwrap();
            line["input"].as_str().unwrap().to_owned()
        })
        .collect();

    assert!(pinned.is_empty(), "{pinned:?}");
    assert_eq!(required.required_inputs().len(), 32);
    assert!(
        refused
            .refused_inputs()
            .is_disjoint(&required.required_inputs())
    );
    assert!(required.refused_inputs().is_empty());
    assert!(refused.required_inputs().is_empty());
    assert_eq!(refused.refused_inputs().len(), 9);

    let behind_a_whole_zip = Expectations::read(
        include_str!("../../debar-refused-rar-carriers-behind-a-whole-zip.jsonl").as_bytes(),
    )
    .unwrap();
    assert!(behind_a_whole_zip.required_inputs().is_empty());
    assert_eq!(behind_a_whole_zip.refused_inputs().len(), 7);
    assert!(
        behind_a_whole_zip
            .refused_inputs()
            .is_disjoint(&refused.refused_inputs())
    );
}

#[test]
fn every_tnef_fixture_is_held_to_what_debar_must_report_and_must_not_claim() {
    let read = |lines: &str| Expectations::read(lines.as_bytes()).unwrap();
    let required = read(include_str!("../../debar-expected-tnef-content.jsonl"));
    let holding_none = read(include_str!("../../debar-refused-tnef-content.jsonl"));
    let refused_in_a_normal_scan = read(include_str!(
        "../../debar-refused-tnef-content-in-a-normal-scan.jsonl"
    ));
    let files = read(include_str!("../../debar-refused-tnef.jsonl"));

    assert!(required.refused_inputs().is_empty());
    assert_eq!(required.required_inputs().len(), 31);
    assert_eq!(
        required.required_inputs(),
        refused_in_a_normal_scan.refused_inputs()
    );
    assert_eq!(holding_none.refused_inputs().len(), 6);
    assert!(
        holding_none
            .refused_inputs()
            .is_disjoint(&required.required_inputs())
    );
    assert_eq!(files.refused_inputs().len(), 41);
    assert!(files.required_inputs().is_empty());
}

#[test]
fn every_fixture_holding_what_only_debar_reads_is_held_to_what_debar_must_report_and_must_not_claim()
 {
    let read = |lines: &str| Expectations::read(lines.as_bytes()).unwrap();
    for (required, refused, refused_in_a_normal_scan, holding_extra_content, holding_none) in [
        (
            include_str!("../../debar-expected-help-file-parts.jsonl"),
            include_str!("../../debar-refused-help-file-parts.jsonl"),
            include_str!("../../debar-refused-help-file-parts-in-a-normal-scan.jsonl"),
            16,
            3,
        ),
        (
            include_str!("../../debar-expected-szdd-content.jsonl"),
            include_str!("../../debar-refused-szdd-content.jsonl"),
            include_str!("../../debar-refused-szdd-content-in-a-normal-scan.jsonl"),
            8,
            3,
        ),
        (
            include_str!("../../debar-expected-onenote-content.jsonl"),
            include_str!("../../debar-refused-onenote-content.jsonl"),
            include_str!("../../debar-refused-onenote-content-in-a-normal-scan.jsonl"),
            14,
            18,
        ),
        (
            include_str!("../../debar-expected-binhex-content.jsonl"),
            include_str!("../../debar-refused-binhex-content.jsonl"),
            include_str!("../../debar-refused-binhex-content-in-a-normal-scan.jsonl"),
            13,
            2,
        ),
        (
            include_str!("../../debar-expected-symbian-content.jsonl"),
            include_str!("../../debar-refused-symbian-content.jsonl"),
            include_str!("../../debar-refused-symbian-content-in-a-normal-scan.jsonl"),
            19,
            2,
        ),
        (
            include_str!("../../debar-expected-active-mime-content.jsonl"),
            include_str!("../../debar-refused-active-mime-content.jsonl"),
            include_str!("../../debar-refused-active-mime-content-in-a-normal-scan.jsonl"),
            16,
            7,
        ),
        (
            include_str!("../../debar-expected-flash-content.jsonl"),
            include_str!("../../debar-refused-flash-content.jsonl"),
            include_str!("../../debar-refused-flash-content-in-a-normal-scan.jsonl"),
            18,
            6,
        ),
        (
            include_str!("../../debar-expected-install-shield-content.jsonl"),
            include_str!("../../debar-refused-install-shield-content.jsonl"),
            include_str!("../../debar-refused-install-shield-content-in-a-normal-scan.jsonl"),
            26,
            3,
        ),
    ] {
        let (required, refused) = (read(required), read(refused));
        let refused_in_a_normal_scan = read(refused_in_a_normal_scan);

        assert!(required.refused_inputs().is_empty());
        assert_eq!(required.required_inputs().len(), holding_extra_content);
        assert_eq!(
            required.required_inputs(),
            refused_in_a_normal_scan.refused_inputs()
        );
        assert_eq!(refused.refused_inputs().len(), holding_none);
        assert!(
            refused
                .refused_inputs()
                .is_disjoint(&required.required_inputs())
        );
    }
    for (refused, fixtures) in [
        (include_str!("../../debar-refused-help-files.jsonl"), 28),
        (include_str!("../../debar-refused-szdd.jsonl"), 19),
        (include_str!("../../debar-refused-onenote.jsonl"), 45),
        (include_str!("../../debar-refused-binhex.jsonl"), 23),
        (include_str!("../../debar-refused-symbian.jsonl"), 14),
        (include_str!("../../debar-refused-flash.jsonl"), 10),
        (include_str!("../../debar-refused-install-shield.jsonl"), 18),
    ] {
        let refused = read(refused);

        assert_eq!(refused.refused_inputs().len(), fixtures);
        assert!(refused.required_inputs().is_empty());
    }
}

#[test]
fn every_compressed_stream_fixture_is_held_to_what_debar_must_report_and_must_not_claim() {
    let read = |lines: &str| Expectations::read(lines.as_bytes()).unwrap();
    let required = read(include_str!(
        "../../debar-expected-compressed-streams.jsonl"
    ));
    let holding_none = read(include_str!("../../debar-refused-compressed-streams.jsonl"));
    let refused_in_a_normal_scan = read(include_str!(
        "../../debar-refused-compressed-streams-in-a-normal-scan.jsonl"
    ));

    assert!(required.refused_inputs().is_empty());
    assert_eq!(required.required_inputs().len(), 17);
    assert_eq!(
        required.required_inputs(),
        refused_in_a_normal_scan.refused_inputs()
    );
    assert_eq!(holding_none.refused_inputs().len(), 11);
    assert!(
        holding_none
            .refused_inputs()
            .is_disjoint(&required.required_inputs())
    );
}

#[test]
fn a_detection_required_on_the_input_itself_is_met_only_by_one_only_debar_makes_there() {
    let expected = expectations(&[detection_required(1, &[], "Body.Repeated")]);
    let made_at = |path: &[u8], signature: &str| Difference {
        input: sha(1),
        kind: DifferenceKind::DetectionOnlyInDebar {
            path: ObjectPath(path.iter().map(|object| sha(*object)).collect()),
            debar_path: ObjectPath(path.iter().map(|object| sha(*object)).collect()),
            signature: signature.to_owned(),
        },
    };

    assert_eq!(
        expected.check(
            &inputs(&[1]),
            &[made_at(&[], "Body.Another"), made_at(&[], "Body.Repeated")]
        ),
        vec![]
    );
    for reported in [
        vec![],
        vec![made_at(&[], "Body.Another")],
        vec![made_at(&[7], "Body.Repeated")],
    ] {
        assert_eq!(
            expected.check(&inputs(&[1]), &reported),
            vec![Unmet::DetectionNotReported {
                input: sha(1),
                debar_path: ObjectPath::default(),
                signature: "Body.Repeated".to_owned(),
            }]
        );
    }
}

#[test]
fn every_nsis_fixture_is_held_to_what_debar_must_report_and_must_not_claim() {
    let read = |lines: &str| Expectations::read(lines.as_bytes()).unwrap();
    let required = read(include_str!("../../debar-expected-nsis.jsonl"));
    let holding_no_installer = read(include_str!("../../debar-refused-nsis.jsonl"));
    let refused_in_a_normal_scan = read(include_str!(
        "../../debar-refused-nsis-in-a-normal-scan.jsonl"
    ));

    assert!(required.refused_inputs().is_empty());
    assert_eq!(required.required_inputs().len(), 25);
    assert_eq!(refused_in_a_normal_scan.refused_inputs().len(), 31);
    assert!(
        required
            .required_inputs()
            .is_subset(&refused_in_a_normal_scan.refused_inputs())
    );
    assert_eq!(holding_no_installer.refused_inputs().len(), 1);
    assert!(
        holding_no_installer
            .refused_inputs()
            .is_disjoint(&refused_in_a_normal_scan.refused_inputs())
    );
}

#[test]
fn a_detection_only_debar_makes_in_an_object_the_reference_reached_can_be_required() {
    let line = |path: &[u8]| {
        let path: Vec<String> = path
            .iter()
            .map(|object| format!("\"{}\"", hex(*object)))
            .collect();
        format!(
            r#"{{"kind":"detection_only_in_debar_required","input":"{}","debar_path":[{}],"signature":"Win.Generic"}}"#,
            hex(1),
            path.join(",")
        )
    };
    let expected = expectations(&[line(&[7, 8])]);
    let made_at = |input: u8, path: &[u8], signature: &str| Difference {
        input: sha(input),
        kind: DifferenceKind::DetectionOnlyInDebar {
            path: ObjectPath(path.iter().map(|object| sha(*object)).collect()),
            debar_path: ObjectPath(path.iter().map(|object| sha(*object)).collect()),
            signature: signature.to_owned(),
        },
    };

    assert_eq!(expected.required_inputs().len(), 1);
    assert_eq!(
        expected.check(&inputs(&[1]), &[made_at(1, &[7, 8], "Win.Generic")]),
        vec![]
    );
    for reported in [
        vec![],
        vec![made_at(1, &[7, 8], "Win.Another")],
        vec![made_at(1, &[7], "Win.Generic")],
        vec![made_at(1, &[], "Win.Generic")],
        vec![made_at(2, &[7, 8], "Win.Generic")],
        vec![detected_as(
            &["Win.Generic"],
            object_only_in_debar(1, &[7, 8]),
        )],
    ] {
        let unmet = expected.check(&inputs(&[1, 2]), &reported);
        assert_eq!(
            unmet,
            vec![Unmet::DetectionOnlyInDebarNotReported {
                input: sha(1),
                debar_path: ObjectPath(vec![sha(7), sha(8)]),
                signature: "Win.Generic".to_owned(),
            }]
        );
        assert_eq!(unmet[0].input(), sha(1));
    }
    assert_eq!(
        expectations(&[detection_required(1, &[7, 8], "Win.Generic")])
            .check(&inputs(&[1]), &[made_at(1, &[7, 8], "Win.Generic")]),
        vec![Unmet::DetectionNotReported {
            input: sha(1),
            debar_path: ObjectPath(vec![sha(7), sha(8)]),
            signature: "Win.Generic".to_owned(),
        }]
    );
    assert!(matches!(
        Expectations::read(line(&[]).as_bytes()),
        Err(ExpectationsError::Malformed { line: 1, .. })
    ));
}
