#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use harness::comparison::{
    DifferentInputs, RunLimits, compare, compare_first_match, limits_left_to_the_run,
};
use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness_report::{DatabaseVersion, Limit, Object, ObjectId, Report, Scanner, Sha256, Verdict};

fn sha(fill: u8) -> Sha256 {
    Sha256::from_digest([fill; 32])
}

fn object(id: u64, parent: Option<u64>, depth: u32, file_type: &str, content: u8) -> Object {
    Object {
        id: ObjectId(id),
        parent: parent.map(ObjectId),
        depth,
        file_type: Some(file_type.to_owned()),
        size: u64::from(content).saturating_mul(10),
        sha256: sha(content),
        detections: Vec::new(),
    }
}

fn detected(mut object: Object, names: &[&str]) -> Object {
    object.detections = names.iter().map(|name| (*name).to_owned()).collect();
    object
}

fn scanner(daily: u32) -> Scanner {
    Scanner {
        name: "test".to_owned(),
        version: "0".to_owned(),
        databases: vec![DatabaseVersion {
            name: "daily".to_owned(),
            version: daily,
        }],
    }
}

fn report(verdict: Verdict, objects: Vec<Object>) -> Report {
    Report::from_parts(scanner(1), verdict, objects).unwrap()
}

fn zip_with(children: Vec<Object>) -> Report {
    let mut objects = vec![object(0, None, 0, "CL_TYPE_ZIP", 1)];
    objects.extend(children);
    report(Verdict::NothingFound, objects)
}

fn kinds(reference: &Report, debar: &Report) -> Vec<DifferenceKind> {
    compare(reference, debar, &alerting_run())
        .unwrap()
        .into_iter()
        .map(|difference| {
            assert_eq!(difference.input, sha(1));
            difference.kind
        })
        .collect()
}

fn path(contents: &[u8]) -> ObjectPath {
    ObjectPath(contents.iter().map(|content| sha(*content)).collect())
}

#[test]
fn identical_reports_have_no_differences() {
    let both = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2)]);
    assert_eq!(kinds(&both, &both), []);
}

#[test]
fn children_are_matched_by_content_whatever_order_each_side_reached_them_in() {
    let reference = zip_with(vec![
        object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
        object(2, Some(0), 1, "CL_TYPE_TEXT_ASCII", 3),
    ]);
    let debar = zip_with(vec![
        object(7, Some(0), 1, "CL_TYPE_TEXT_ASCII", 3),
        object(9, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
    ]);
    assert_eq!(kinds(&reference, &debar), []);
}

#[test]
fn an_object_only_the_reference_reached_is_reported_with_everything_under_it() {
    let reference = zip_with(vec![
        object(1, Some(0), 1, "CL_TYPE_ZIP", 2),
        detected(object(2, Some(1), 2, "CL_TYPE_TEXT_ASCII", 3), &["Eicar"]),
    ]);
    let debar = zip_with(vec![]);
    assert_eq!(
        kinds(&reference, &debar),
        [
            DifferenceKind::ObjectOnlyInReference {
                path: path(&[2]),
                file_type: Some("CL_TYPE_ZIP".to_owned()),
                detections: vec![],
            },
            DifferenceKind::ObjectOnlyInReference {
                path: path(&[2, 3]),
                file_type: Some("CL_TYPE_TEXT_ASCII".to_owned()),
                detections: vec!["Eicar".to_owned()],
            },
        ]
    );
}

#[test]
fn an_object_only_debar_reached_is_reported() {
    let reference = zip_with(vec![]);
    let debar = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2)]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::ObjectOnlyInDebar {
            path: path(&[2]),
            debar_path: path(&[2]),
            file_type: Some("CL_TYPE_TEXT_ASCII".to_owned()),
            container_type: Some("CL_TYPE_ZIP".to_owned()),
            detections: vec![],
        }]
    );
}

#[test]
fn each_detection_on_an_object_only_debar_reached_is_also_a_detection_only_in_debar() {
    let reference = zip_with(vec![]);
    let debar = zip_with(vec![
        detected(object(1, Some(0), 1, "CL_TYPE_ZIP", 2), &["Outer", "Outer"]),
        detected(object(2, Some(1), 2, "CL_TYPE_TEXT_ASCII", 3), &["Inner"]),
    ]);
    assert_eq!(
        kinds(&reference, &debar),
        [
            DifferenceKind::ObjectOnlyInDebar {
                path: path(&[2]),
                debar_path: path(&[2]),
                file_type: Some("CL_TYPE_ZIP".to_owned()),
                container_type: Some("CL_TYPE_ZIP".to_owned()),
                detections: vec!["Outer".to_owned(), "Outer".to_owned()],
            },
            DifferenceKind::DetectionOnlyInDebar {
                path: path(&[2]),
                debar_path: path(&[2]),
                signature: "Outer".to_owned(),
            },
            DifferenceKind::ObjectOnlyInDebar {
                path: path(&[2, 3]),
                debar_path: path(&[2, 3]),
                file_type: Some("CL_TYPE_TEXT_ASCII".to_owned()),
                container_type: Some("CL_TYPE_ZIP".to_owned()),
                detections: vec!["Inner".to_owned()],
            },
            DifferenceKind::DetectionOnlyInDebar {
                path: path(&[2, 3]),
                debar_path: path(&[2, 3]),
                signature: "Inner".to_owned(),
            },
        ]
    );
}

#[test]
fn identical_siblings_are_paired_one_for_one() {
    let reference = zip_with(vec![
        object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
        object(2, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
    ]);
    let debar = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2)]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::ObjectOnlyInReference {
            path: path(&[2]),
            file_type: Some("CL_TYPE_TEXT_ASCII".to_owned()),
            detections: vec![],
        }]
    );
}

#[test]
fn the_same_content_typed_differently_is_a_type_difference() {
    let reference = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_HTML", 2)]);
    let debar = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2)]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::TypeDiffers {
            path: path(&[2]),
            reference: Some("CL_TYPE_HTML".to_owned()),
            debar: Some("CL_TYPE_TEXT_ASCII".to_owned()),
        }]
    );
}

#[test]
fn the_same_content_at_another_depth_is_a_depth_difference() {
    let reference = zip_with(vec![object(1, Some(0), 2, "CL_TYPE_TEXT_ASCII", 2)]);
    let debar = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2)]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::DepthDiffers {
            path: path(&[2]),
            reference: 2,
            debar: 1,
        }]
    );
}

#[test]
fn unmatched_content_of_the_same_type_is_paired_as_a_size_difference() {
    let reference = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2)]);
    let debar = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 3)]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::SizeDiffers {
            path: path(&[2]),
            reference: 20,
            debar: 30,
        }]
    );
}

#[test]
fn unmatched_content_of_the_same_type_and_size_is_a_hash_difference() {
    let reference = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2)]);
    let mut changed = object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 3);
    changed.size = 20;
    let debar = zip_with(vec![changed]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::HashDiffers {
            path: path(&[2]),
            reference: sha(2),
            debar: sha(3),
        }]
    );
}

#[test]
fn children_of_objects_whose_content_differs_are_still_compared_under_the_reference_path() {
    let reference = zip_with(vec![
        object(1, Some(0), 1, "CL_TYPE_GZ", 2),
        object(2, Some(1), 2, "CL_TYPE_TEXT_ASCII", 4),
    ]);
    let debar = zip_with(vec![
        object(1, Some(0), 1, "CL_TYPE_GZ", 3),
        object(2, Some(1), 2, "CL_TYPE_TEXT_ASCII", 5),
        object(3, Some(1), 2, "CL_TYPE_TEXT_ASCII", 6),
    ]);
    assert_eq!(
        kinds(&reference, &debar),
        [
            DifferenceKind::SizeDiffers {
                path: path(&[2]),
                reference: 20,
                debar: 30,
            },
            DifferenceKind::SizeDiffers {
                path: path(&[2, 4]),
                reference: 40,
                debar: 50,
            },
            DifferenceKind::ObjectOnlyInDebar {
                path: path(&[2, 6]),
                debar_path: path(&[3, 6]),
                file_type: Some("CL_TYPE_TEXT_ASCII".to_owned()),
                container_type: Some("CL_TYPE_GZ".to_owned()),
                detections: vec![],
            },
        ]
    );
}

#[test]
fn unmatched_content_of_another_type_is_reported_on_each_side() {
    let reference = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_PDF", 2)]);
    let debar = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 3)]);
    assert_eq!(
        kinds(&reference, &debar),
        [
            DifferenceKind::ObjectOnlyInReference {
                path: path(&[2]),
                file_type: Some("CL_TYPE_PDF".to_owned()),
                detections: vec![],
            },
            DifferenceKind::ObjectOnlyInDebar {
                path: path(&[3]),
                debar_path: path(&[3]),
                file_type: Some("CL_TYPE_TEXT_ASCII".to_owned()),
                container_type: Some("CL_TYPE_ZIP".to_owned()),
                detections: vec![],
            },
        ]
    );
}

#[test]
fn detections_are_compared_as_sets_whatever_their_order_and_repeats() {
    let reference = zip_with(vec![detected(
        object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
        &[
            "Eicar-Test-Signature",
            "Eicar-Test-Signature",
            "Eicar-Signature",
        ],
    )]);
    let debar = zip_with(vec![detected(
        object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
        &["Eicar-Signature", "Eicar-Test-Signature", "Debar.Only"],
    )]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::DetectionOnlyInDebar {
            path: path(&[2]),
            debar_path: path(&[2]),
            signature: "Debar.Only".to_owned(),
        }]
    );
}

#[test]
fn a_detection_one_side_never_reported_is_one_difference_however_often_the_other_reported_it() {
    let reference = zip_with(vec![detected(
        object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
        &["Eicar-Test-Signature", "Eicar-Test-Signature"],
    )]);
    let debar = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2)]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::DetectionOnlyInReference {
            path: path(&[2]),
            signature: "Eicar-Test-Signature".to_owned(),
        }]
    );
}

fn first_match_kinds(
    reference: &Report,
    reference_every_match: &Report,
    debar: &Report,
) -> Vec<DifferenceKind> {
    compare_first_match(reference, reference_every_match, debar, &alerting_run())
        .unwrap()
        .into_iter()
        .map(|difference| difference.kind)
        .collect()
}

fn top_level_detecting(verdict: Verdict, names: &[&str]) -> Report {
    report(
        verdict,
        vec![detected(object(0, None, 0, "CL_TYPE_ZIP", 1), names)],
    )
}

#[test]
fn without_every_match_any_name_the_reference_reports_with_every_match_is_the_same_result() {
    let reference = top_level_detecting(Verdict::StrongIndicator, &["Win.Trojan.Mini-50"]);
    let reference_every_match = top_level_detecting(
        Verdict::StrongIndicator,
        &["Win.Trojan.Mini-50", "Win.Trojan.Trivial-471"],
    );
    let debar = top_level_detecting(Verdict::StrongIndicator, &["Win.Trojan.Trivial-471"]);
    assert_eq!(
        first_match_kinds(&reference, &reference_every_match, &debar),
        []
    );
}

#[test]
fn without_every_match_the_name_may_come_from_another_object_than_the_reference_names() {
    let reference = zip_with(vec![detected(
        object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
        &["Inner"],
    )]);
    let reference_every_match = report(
        Verdict::NothingFound,
        vec![
            detected(object(0, None, 0, "CL_TYPE_ZIP", 1), &["Outer"]),
            detected(object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2), &["Inner"]),
        ],
    );
    let debar = report(
        Verdict::NothingFound,
        vec![
            detected(object(0, None, 0, "CL_TYPE_ZIP", 1), &["Outer"]),
            object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
        ],
    );
    assert_eq!(
        first_match_kinds(&reference, &reference_every_match, &debar),
        []
    );
}

#[test]
fn without_every_match_a_name_the_reference_never_reports_for_the_input_is_a_difference() {
    let reference = top_level_detecting(Verdict::StrongIndicator, &["Win.Trojan.Mini-50"]);
    let debar = top_level_detecting(Verdict::StrongIndicator, &["Win.Trojan.Other-1"]);
    assert_eq!(
        first_match_kinds(&reference, &reference, &debar),
        [DifferenceKind::DetectionNotReportedByReference {
            debar_path: path(&[]),
            signature: "Win.Trojan.Other-1".to_owned(),
        }]
    );
}

#[test]
fn without_every_match_when_the_reference_reports_nothing_each_debar_detection_is_one_only_in_debar()
 {
    let reference = zip_with(vec![object(1, Some(0), 1, "CL_TYPE_HTML", 2)]);
    let debar = report(
        Verdict::StrongIndicator,
        vec![
            object(0, None, 0, "CL_TYPE_ZIP", 1),
            detected(object(1, Some(0), 1, "CL_TYPE_HTML", 2), &["Html.Big"]),
        ],
    );
    assert_eq!(
        first_match_kinds(&reference, &reference, &debar),
        [
            DifferenceKind::VerdictDiffers {
                reference: Verdict::NothingFound,
                debar: Verdict::StrongIndicator,
            },
            DifferenceKind::DetectionOnlyInDebar {
                path: path(&[2]),
                debar_path: path(&[2]),
                signature: "Html.Big".to_owned(),
            },
        ]
    );
}

#[test]
fn without_every_match_a_name_of_another_class_than_the_reference_reports_is_a_difference() {
    let reference = top_level_detecting(Verdict::StrongIndicator, &["Win.Trojan.Mini-50"]);
    let reference_every_match = top_level_detecting(
        Verdict::StrongIndicator,
        &["Win.Trojan.Mini-50", "PUA.Win.Tool.Packed-1"],
    );
    let debar = top_level_detecting(Verdict::StrongIndicator, &["PUA.Win.Tool.Packed-1"]);
    assert_eq!(
        first_match_kinds(&reference, &reference_every_match, &debar),
        [
            DifferenceKind::VerdictWithoutItsDetection {
                debar: Verdict::StrongIndicator,
            },
            DifferenceKind::DetectionOfAnotherClass {
                debar_path: path(&[]),
                signature: "PUA.Win.Tool.Packed-1".to_owned(),
            },
        ]
    );
}

fn without_its_detection(debar: Verdict) -> DifferenceKind {
    DifferenceKind::VerdictWithoutItsDetection { debar }
}

#[test]
fn without_every_match_a_debar_report_that_says_infected_and_names_nothing_is_a_difference() {
    for (verdict, signature) in [
        (Verdict::StrongIndicator, "Win.Trojan.Mini-50"),
        (Verdict::PotentiallyUnwanted, "PUA.Win.Tool.Packed-1"),
    ] {
        let reference = top_level_detecting(verdict, &[signature]);
        let debar = top_level_detecting(verdict, &[]);

        assert_eq!(
            first_match_kinds(&reference, &reference, &debar),
            [without_its_detection(verdict)]
        );
    }
}

#[test]
fn without_every_match_a_strong_verdict_that_names_only_unwanted_detections_is_a_difference() {
    let names = ["PUA.Win.Tool.Packed-1", "Win.Trojan.Mini-50"];
    let reference = top_level_detecting(Verdict::StrongIndicator, &names);
    let debar = top_level_detecting(Verdict::StrongIndicator, &["PUA.Win.Tool.Packed-1"]);

    assert_eq!(
        first_match_kinds(&reference, &reference, &debar),
        [without_its_detection(Verdict::StrongIndicator)]
    );
}

#[test]
fn a_verdict_without_its_detection_is_a_difference_whatever_the_reference_says() {
    let debar = top_level_detecting(Verdict::StrongIndicator, &[]);
    let silent = top_level_detecting(Verdict::NothingFound, &[]);

    assert_eq!(
        kinds(&debar, &debar),
        [without_its_detection(Verdict::StrongIndicator)]
    );
    assert_eq!(
        kinds(&silent, &debar),
        [
            DifferenceKind::VerdictDiffers {
                reference: Verdict::NothingFound,
                debar: Verdict::StrongIndicator,
            },
            without_its_detection(Verdict::StrongIndicator),
        ]
    );
}

#[test]
fn a_verdict_with_its_detection_on_any_object_is_no_difference() {
    let both = report(
        Verdict::PotentiallyUnwanted,
        vec![
            object(0, None, 0, "CL_TYPE_ZIP", 1),
            detected(
                object(1, Some(0), 1, "CL_TYPE_HTML", 2),
                &["Heuristics.Phishing.Email"],
            ),
        ],
    );

    assert_eq!(kinds(&both, &both), []);
    assert_eq!(first_match_kinds(&both, &both, &both), []);
}

#[test]
fn without_every_match_a_different_verdict_is_still_a_difference() {
    let reference = top_level_detecting(Verdict::StrongIndicator, &["Win.Trojan.Mini-50"]);
    let debar = report(
        Verdict::NothingFound,
        vec![object(0, None, 0, "CL_TYPE_ZIP", 1)],
    );
    assert_eq!(
        first_match_kinds(&reference, &reference, &debar),
        [DifferenceKind::VerdictDiffers {
            reference: Verdict::StrongIndicator,
            debar: Verdict::NothingFound,
        }]
    );
}

#[test]
fn without_every_match_reports_of_another_input_cannot_be_the_allowed_names() {
    let reference = zip_with(vec![]);
    let other = report(
        Verdict::NothingFound,
        vec![object(0, None, 0, "CL_TYPE_ZIP", 9)],
    );
    assert_eq!(
        compare_first_match(&reference, &other, &reference, &alerting_run()),
        Err(DifferentInputs {
            reference: sha(1),
            debar: sha(9),
        })
    );
}

#[test]
fn detections_on_the_top_level_object_have_an_empty_path() {
    let reference = report(
        Verdict::StrongIndicator,
        vec![detected(object(0, None, 0, "CL_TYPE_ZIP", 1), &["Eicar"])],
    );
    let debar = report(
        Verdict::StrongIndicator,
        vec![object(0, None, 0, "CL_TYPE_ZIP", 1)],
    );
    assert_eq!(
        kinds(&reference, &debar),
        [
            without_its_detection(Verdict::StrongIndicator),
            DifferenceKind::DetectionOnlyInReference {
                path: ObjectPath(vec![]),
                signature: "Eicar".to_owned(),
            },
        ]
    );
}

#[test]
fn a_different_verdict_is_a_difference() {
    let reference = report(
        Verdict::StrongIndicator,
        vec![object(0, None, 0, "CL_TYPE_ZIP", 1)],
    );
    let debar = report(
        Verdict::NothingFound,
        vec![object(0, None, 0, "CL_TYPE_ZIP", 1)],
    );
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::VerdictDiffers {
            reference: Verdict::StrongIndicator,
            debar: Verdict::NothingFound,
        }]
    );
}

#[test]
fn different_database_versions_are_a_difference() {
    let reference = zip_with(vec![]);
    let debar = Report::from_parts(
        scanner(2),
        Verdict::NothingFound,
        vec![object(0, None, 0, "CL_TYPE_ZIP", 1)],
    )
    .unwrap();
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::DatabasesDiffer {
            reference: scanner(1).databases,
            debar: scanner(2).databases,
        }]
    );
}

#[test]
fn reports_of_different_inputs_cannot_be_compared() {
    let reference = zip_with(vec![]);
    let debar = report(
        Verdict::NothingFound,
        vec![object(0, None, 0, "CL_TYPE_ZIP", 9)],
    );
    assert_eq!(
        compare(&reference, &debar, &alerting_run()),
        Err(DifferentInputs {
            reference: sha(1),
            debar: sha(9),
        })
    );
}

#[test]
fn a_difference_is_written_as_one_json_object_naming_its_kind() {
    let difference = Difference {
        input: sha(1),
        kind: DifferenceKind::DetectionOnlyInReference {
            path: path(&[2]),
            signature: "Eicar".to_owned(),
        },
    };
    let json = serde_json::to_string(&difference).unwrap();
    assert_eq!(
        json,
        format!(
            r#"{{"input":"{}","kind":"detection_only_in_reference","path":["{}"],"signature":"Eicar"}}"#,
            sha(1),
            sha(2)
        )
    );
    assert_eq!(
        serde_json::from_str::<Difference>(&json).unwrap(),
        difference
    );
}

#[test]
fn a_detection_only_in_debar_carries_the_path_of_debar_s_own_object_even_among_identical_siblings()
{
    let reference = zip_with(vec![
        object(1, Some(0), 1, "CL_TYPE_HTML", 2),
        object(2, Some(0), 1, "CL_TYPE_HTML", 2),
    ]);
    let debar = zip_with(vec![
        object(5, Some(0), 1, "CL_TYPE_HTML", 4),
        detected(object(6, Some(0), 1, "CL_TYPE_HTML", 5), &["Html.Big"]),
    ]);

    let detections: Vec<DifferenceKind> = kinds(&reference, &debar)
        .into_iter()
        .filter(|kind| matches!(kind, DifferenceKind::DetectionOnlyInDebar { .. }))
        .collect();

    assert_eq!(
        detections,
        [DifferenceKind::DetectionOnlyInDebar {
            path: path(&[2]),
            debar_path: path(&[5]),
            signature: "Html.Big".to_owned(),
        }]
    );
}

#[test]
fn without_every_match_each_debar_object_carrying_a_name_the_reference_never_reports_is_a_difference_on_its_own_path()
 {
    let reference = top_level_detecting(Verdict::StrongIndicator, &["Real.A"]);
    let debar = report(
        Verdict::StrongIndicator,
        vec![
            object(0, None, 0, "CL_TYPE_ZIP", 1),
            detected(
                object(1, Some(0), 1, "CL_TYPE_HTML", 2),
                &["Evil.FalsePositive"],
            ),
            detected(
                object(2, Some(0), 1, "CL_TYPE_HTML", 3),
                &["Evil.FalsePositive"],
            ),
        ],
    );
    let not_reported: Vec<DifferenceKind> = first_match_kinds(&reference, &reference, &debar)
        .into_iter()
        .filter(|kind| matches!(kind, DifferenceKind::DetectionNotReportedByReference { .. }))
        .collect();
    assert_eq!(
        not_reported,
        [
            DifferenceKind::DetectionNotReportedByReference {
                debar_path: path(&[2]),
                signature: "Evil.FalsePositive".to_owned(),
            },
            DifferenceKind::DetectionNotReportedByReference {
                debar_path: path(&[3]),
                signature: "Evil.FalsePositive".to_owned(),
            },
        ]
    );
}

fn alerting_run() -> RunLimits {
    RunLimits {
        set_by_the_run: BTreeSet::new(),
        alerts_on_limits: true,
    }
}

fn reaching(report: Report, limits: &[Limit]) -> Report {
    report.with_limits_reached(limits.iter().copied().collect())
}

#[test]
fn a_limit_only_debar_reached_is_a_difference_even_when_both_found_nothing() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::ScanTime]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::ScanTime
        }]
    );
}

#[test]
fn a_limit_both_reports_name_is_no_difference() {
    let reference = reaching(zip_with(vec![]), &[Limit::Recursion]);
    let debar = reaching(zip_with(vec![]), &[Limit::Recursion, Limit::Files]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::Files
        }]
    );
}

#[test]
fn a_debar_report_naming_no_limit_agrees_with_a_reference_report_that_does_not_say() {
    assert_eq!(
        kinds(&zip_with(vec![]), &reaching(zip_with(vec![]), &[])),
        []
    );
}

#[test]
fn a_debar_report_that_does_not_say_which_limits_it_reached_is_not_judged_on_them() {
    let reference = reaching(zip_with(vec![]), &[Limit::ScanTime]);
    assert_eq!(kinds(&reference, &zip_with(vec![])), []);
}

#[test]
fn a_limit_the_run_sets_is_not_judged_because_the_reference_reaches_it_without_saying() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::FileSize, Limit::ScanTime]);
    let run = RunLimits {
        set_by_the_run: BTreeSet::from([Limit::FileSize]),
        alerts_on_limits: true,
    };
    let differences: Vec<DifferenceKind> = compare(&reference, &debar, &run)
        .unwrap()
        .into_iter()
        .map(|difference| difference.kind)
        .collect();
    assert_eq!(
        differences,
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::ScanTime
        }]
    );
}

#[test]
fn without_every_match_a_limit_only_debar_reached_is_a_difference() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::ScanTime]);
    assert_eq!(
        first_match_kinds(&reference, &reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::ScanTime
        }]
    );
}

#[test]
fn a_limit_only_debar_reached_is_written_naming_the_limit() {
    let difference = Difference {
        input: sha(1),
        kind: DifferenceKind::LimitOnlyInDebar {
            limit: Limit::ScanTime,
        },
    };
    let json = serde_json::to_string(&difference).unwrap();
    assert_eq!(
        json,
        format!(
            r#"{{"input":"{}","kind":"limit_only_in_debar","limit":"scan-time"}}"#,
            sha(1)
        )
    );
    assert_eq!(
        serde_json::from_str::<Difference>(&json).unwrap(),
        difference
    );
}

#[test]
fn a_vba_module_size_limit_is_a_difference_like_any_other() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::VbaModuleSize]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::VbaModuleSize
        }]
    );
}

#[test]
fn an_embedded_executable_size_limit_is_a_difference_like_any_other() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::EmbeddedExecutableSize]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::EmbeddedExecutableSize
        }]
    );
}

#[test]
fn a_view_size_limit_is_a_difference_like_any_other() {
    for limit in [
        Limit::NormalisedPageSize,
        Limit::PageWithoutTagsSize,
        Limit::NormalisedTextSize,
    ] {
        let reference = zip_with(vec![]);
        let debar = reaching(zip_with(vec![]), &[limit]);
        assert_eq!(
            kinds(&reference, &debar),
            [DifferenceKind::LimitOnlyInDebar { limit }],
            "{}",
            limit.name()
        );
    }
}

#[test]
fn a_limit_the_reference_alerted_on_is_no_difference() {
    for (alert, limit) in [
        ("Heuristics.Limits.Exceeded.MaxScanTime", Limit::ScanTime),
        ("Heuristics.Limits.Exceeded.MaxScanSize", Limit::ScanSize),
        ("Heuristics.Limits.Exceeded.MaxFileSize", Limit::FileSize),
        ("Heuristics.Limits.Exceeded.MaxFiles", Limit::Files),
        ("Heuristics.Limits.Exceeded.MaxRecursion", Limit::Recursion),
    ] {
        let alerted = zip_with(vec![detected(
            object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
            &[alert],
        )]);
        let debar = reaching(alerted.clone(), &[limit]);
        assert_eq!(kinds(&alerted, &debar), [], "{alert}");
    }
}

#[test]
fn once_the_reference_raised_one_shared_limit_alert_another_shared_limit_is_left_to_the_run() {
    let alerted = zip_with(vec![detected(
        object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
        &["Heuristics.Limits.Exceeded.MaxFiles"],
    )]);
    let debar = reaching(alerted.clone(), &[Limit::Files, Limit::ScanTime]);
    assert_eq!(kinds(&alerted, &debar), []);
    assert_eq!(
        limits_left_to_the_run(&alerted, None, &debar, &alerting_run()),
        BTreeSet::from([Limit::ScanTime])
    );
}

#[test]
fn once_the_reference_raised_one_shared_limit_alert_a_debar_only_bound_is_still_a_difference() {
    let alerted = zip_with(vec![detected(
        object(1, Some(0), 1, "CL_TYPE_TEXT_ASCII", 2),
        &["Heuristics.Limits.Exceeded.MaxFiles"],
    )]);
    let debar = reaching(alerted.clone(), &[Limit::Files, Limit::HeldBytes]);
    assert_eq!(
        kinds(&alerted, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::HeldBytes
        }]
    );
}

#[test]
fn a_mail_limit_alert_clears_no_scan_limit() {
    let alerted = zip_with(vec![detected(
        object(1, Some(0), 1, "CL_TYPE_MAIL", 2),
        &["Heuristics.Limits.Exceeded.EmailHeaders"],
    )]);
    let debar = reaching(alerted.clone(), &[Limit::Files]);
    assert_eq!(
        kinds(&alerted, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::Files
        }]
    );
}

#[test]
fn without_every_match_an_alert_the_reference_reported_with_every_match_clears_the_limit() {
    let stopped = zip_with(vec![]);
    let alerted = report(
        Verdict::PotentiallyUnwanted,
        vec![detected(
            object(0, None, 0, "CL_TYPE_ZIP", 1),
            &["Heuristics.Limits.Exceeded.MaxScanSize"],
        )],
    );
    let debar = reaching(zip_with(vec![]), &[Limit::ScanSize]);
    assert_eq!(first_match_kinds(&stopped, &alerted, &debar), []);
}

#[test]
fn a_limit_left_to_the_run_is_one_debar_named_that_the_run_sets_and_the_reference_did_not_name() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::Files, Limit::ScanTime]);
    let run = RunLimits {
        set_by_the_run: BTreeSet::from([Limit::Files]),
        alerts_on_limits: true,
    };
    assert_eq!(
        limits_left_to_the_run(&reference, None, &debar, &run),
        BTreeSet::from([Limit::Files])
    );
}

#[test]
fn without_limit_alerts_a_shared_limit_debar_named_is_printed_not_failed() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::EmailHeaders]);
    let default_run = RunLimits::default();
    assert_eq!(
        compare(&reference, &debar, &default_run).unwrap(),
        Vec::<Difference>::new()
    );
    assert_eq!(
        limits_left_to_the_run(&reference, None, &debar, &default_run),
        BTreeSet::from([Limit::EmailHeaders])
    );
}

#[test]
fn with_limit_alerts_a_shared_limit_debar_named_without_its_alert_is_a_difference() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::EmailHeaders]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::EmailHeaders
        }]
    );
    assert_eq!(
        limits_left_to_the_run(&reference, None, &debar, &alerting_run()),
        BTreeSet::new()
    );
}

#[test]
fn without_limit_alerts_a_debar_only_bound_is_still_a_difference() {
    let reference = zip_with(vec![]);
    let debar = reaching(
        zip_with(vec![]),
        &[Limit::HeldBytes, Limit::DecodedScriptSize],
    );
    let default_run = RunLimits::default();
    let differences: Vec<DifferenceKind> = compare(&reference, &debar, &default_run)
        .unwrap()
        .into_iter()
        .map(|difference| difference.kind)
        .collect();
    assert_eq!(
        differences,
        [
            DifferenceKind::LimitOnlyInDebar {
                limit: Limit::DecodedScriptSize
            },
            DifferenceKind::LimitOnlyInDebar {
                limit: Limit::HeldBytes
            },
        ]
    );
    assert_eq!(
        limits_left_to_the_run(&reference, None, &debar, &default_run),
        BTreeSet::new()
    );
}

#[test]
fn without_limit_alerts_the_vba_module_size_limit_the_reference_caps_silently_is_left_to_the_run() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::VbaModuleSize]);
    let default_run = RunLimits::default();
    assert_eq!(
        compare(&reference, &debar, &default_run).unwrap(),
        Vec::<Difference>::new()
    );
    assert_eq!(
        limits_left_to_the_run(&reference, None, &debar, &default_run),
        BTreeSet::from([Limit::VbaModuleSize])
    );
}

#[test]
fn a_decoded_script_size_limit_only_debar_reached_is_a_difference() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::DecodedScriptSize]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::DecodedScriptSize
        }]
    );
    assert_eq!(
        first_match_kinds(&reference, &reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::DecodedScriptSize
        }]
    );
}

#[test]
fn a_held_bytes_limit_only_debar_reached_is_a_difference() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::HeldBytes]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::HeldBytes
        }]
    );
    assert_eq!(
        first_match_kinds(&reference, &reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::HeldBytes
        }]
    );
}

#[test]
fn no_alert_of_the_reference_excuses_a_decoded_script_size_or_held_bytes_limit() {
    let every_alert = zip_with(vec![detected(
        object(1, Some(0), 1, "CL_TYPE_HTML", 2),
        &[
            "Heuristics.Limits.Exceeded.MaxScanTime",
            "Heuristics.Limits.Exceeded.MaxScanSize",
            "Heuristics.Limits.Exceeded.MaxFileSize",
            "Heuristics.Limits.Exceeded.MaxFiles",
            "Heuristics.Limits.Exceeded.MaxRecursion",
        ],
    )]);
    let debar = reaching(
        every_alert.clone(),
        &[Limit::DecodedScriptSize, Limit::HeldBytes],
    );
    assert_eq!(
        kinds(&every_alert, &debar),
        [
            DifferenceKind::LimitOnlyInDebar {
                limit: Limit::DecodedScriptSize
            },
            DifferenceKind::LimitOnlyInDebar {
                limit: Limit::HeldBytes
            },
        ]
    );
}

#[test]
fn a_mail_limit_the_reference_alerted_on_is_no_difference() {
    for (alert, limit) in [
        (
            "Heuristics.Limits.Exceeded.EmailLineFoldCnt",
            Limit::EmailLineFolds,
        ),
        (
            "Heuristics.Limits.Exceeded.EmailHeaderBytes",
            Limit::EmailHeaderBytes,
        ),
        (
            "Heuristics.Limits.Exceeded.EmailHeaders",
            Limit::EmailHeaders,
        ),
        (
            "Heuristics.Limits.Exceeded.EmailMIMEArguments",
            Limit::EmailMimeArguments,
        ),
        (
            "Heuristics.Limits.Exceeded.EmailMIMEPartsPerMessage",
            Limit::EmailMimeParts,
        ),
    ] {
        let alerted = zip_with(vec![detected(
            object(1, Some(0), 1, "CL_TYPE_MAIL", 2),
            &[alert],
        )]);
        let debar = reaching(alerted.clone(), &[limit]);
        assert_eq!(kinds(&alerted, &debar), [], "{alert}");
    }
}

#[test]
fn a_mail_limit_without_its_alert_is_a_difference() {
    for limit in [
        Limit::EmailLineFolds,
        Limit::EmailHeaderBytes,
        Limit::EmailHeaders,
        Limit::EmailMimeArguments,
        Limit::EmailMimeParts,
    ] {
        let reference = zip_with(vec![]);
        let debar = reaching(zip_with(vec![]), &[limit]);
        assert_eq!(
            kinds(&reference, &debar),
            [DifferenceKind::LimitOnlyInDebar { limit }],
            "{limit}"
        );
        assert_eq!(
            first_match_kinds(&reference, &reference, &debar),
            [DifferenceKind::LimitOnlyInDebar { limit }],
            "{limit}"
        );
    }
}

#[test]
fn a_mail_alert_clears_only_its_own_mail_limit() {
    let alerted = zip_with(vec![detected(
        object(1, Some(0), 1, "CL_TYPE_MAIL", 2),
        &["Heuristics.Limits.Exceeded.EmailHeaders"],
    )]);
    let debar = reaching(
        alerted.clone(),
        &[Limit::EmailHeaders, Limit::EmailHeaderBytes],
    );
    assert_eq!(
        kinds(&alerted, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::EmailHeaderBytes
        }]
    );
}

#[test]
fn without_every_match_a_limit_only_debar_reached_is_a_difference_even_when_the_reference_found_nothing()
 {
    let reference = zip_with(vec![]);
    let every_match = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::HeldBytes]);
    assert_eq!(
        first_match_kinds(&reference, &every_match, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::HeldBytes
        }]
    );
}

#[test]
fn an_undecoded_compression_limit_only_debar_reached_is_a_difference() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::UndecodedCompression]);
    assert_eq!(
        kinds(&reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::UndecodedCompression
        }]
    );
    assert_eq!(
        first_match_kinds(&reference, &reference, &debar),
        [DifferenceKind::LimitOnlyInDebar {
            limit: Limit::UndecodedCompression
        }]
    );
    assert_eq!(
        limits_left_to_the_run(&reference, None, &debar, &RunLimits::default()),
        BTreeSet::new()
    );
}

#[test]
fn a_damaged_structure_debar_names_is_left_to_the_run_whether_or_not_the_run_alerts() {
    let reference = zip_with(vec![]);
    let debar = reaching(zip_with(vec![]), &[Limit::DamagedStructure]);
    assert_eq!(kinds(&reference, &debar), []);
    for run in [RunLimits::default(), alerting_run()] {
        assert_eq!(
            compare(&reference, &debar, &run).unwrap(),
            Vec::<Difference>::new()
        );
        assert_eq!(
            limits_left_to_the_run(&reference, None, &debar, &run),
            BTreeSet::from([Limit::DamagedStructure])
        );
    }
}

#[test]
fn a_debar_only_bound_debar_names_is_a_difference_and_never_left_to_the_run() {
    for limit in [
        Limit::NotBuilt,
        Limit::Encrypted,
        Limit::Decoder,
        Limit::DecodedFolderSize,
        Limit::SectionHashBytesPerObjectByte,
        Limit::LargestHashedSection,
        Limit::ExecutableImports,
        Limit::RtfObjectDataDepth,
        Limit::RegularExpressionObjectSize,
        Limit::RegularExpressionSteps,
        Limit::RegularExpressionChoices,
        Limit::RegularExpressionStack,
        Limit::RegularExpressionInstructionsPerStep,
        Limit::WaitingCandidates,
        Limit::SignatureTrustMemory,
        Limit::SpillSpace,
        Limit::ProgramWork,
        Limit::ProgramTime,
        Limit::ProgramState,
        Limit::ProgramBuffers,
        Limit::HeldTypeFinds,
        Limit::TypeFindsLeftOut,
        Limit::Results,
        Limit::RegeneratedReadingMemory,
        Limit::SolidBlocksKept,
        Limit::Picture,
        Limit::Script,
        Limit::MissingVolume,
        Limit::AlternateDataStream,
        Limit::ServiceData,
        Limit::ExtraSize,
        Limit::ExtraFiles,
        Limit::AddedScanTime,
        Limit::ExtraContentFailed,
        Limit::ExtraDepth,
    ] {
        let reference = zip_with(vec![]);
        let debar = reaching(zip_with(vec![]), &[limit]);
        assert_eq!(
            kinds(&reference, &debar),
            [DifferenceKind::LimitOnlyInDebar { limit }],
            "{limit}"
        );
        for run in [RunLimits::default(), alerting_run()] {
            assert_eq!(
                limits_left_to_the_run(&reference, None, &debar, &run),
                BTreeSet::new(),
                "{limit}"
            );
        }
    }
}

#[test]
fn a_file_the_reference_detected_inside_a_cabinet_debar_left_undecoded_is_still_a_difference() {
    let cabinet = object(0, None, 0, "CL_TYPE_MSCAB", 1);
    let reference = report(
        Verdict::StrongIndicator,
        vec![
            cabinet.clone(),
            detected(
                object(1, Some(0), 1, "CL_TYPE_BINARY_DATA", 2),
                &["Test.InsideAnLzxFolder"],
            ),
        ],
    );
    let debar = reaching(
        report(Verdict::NothingFound, vec![cabinet]),
        &[Limit::UndecodedCompression],
    );
    assert_eq!(
        kinds(&reference, &debar),
        [
            DifferenceKind::VerdictDiffers {
                reference: Verdict::StrongIndicator,
                debar: Verdict::NothingFound,
            },
            DifferenceKind::LimitOnlyInDebar {
                limit: Limit::UndecodedCompression
            },
            DifferenceKind::ObjectOnlyInReference {
                path: path(&[2]),
                file_type: Some("CL_TYPE_BINARY_DATA".to_owned()),
                detections: vec!["Test.InsideAnLzxFolder".to_owned()],
            },
        ]
    );
}

#[test]
fn a_difference_says_what_differs_where_and_on_which_side() {
    let at = path(&[2]);
    let html = Some("CL_TYPE_HTML".to_owned());
    let hash = "020202020202";
    let deeper = format!("{hash} > 030303030303");
    for (kind, text) in [
        (
            without_its_detection(Verdict::StrongIndicator),
            "Debar's verdict names no detection of its class: strong_indicator".to_owned(),
        ),
        (
            DifferenceKind::ObjectOnlyInReference {
                path: at.clone(),
                file_type: html.clone(),
                detections: vec!["Html.Big".to_owned()],
            },
            format!(r#"object only in reference at {hash}: CL_TYPE_HTML ["Html.Big"]"#),
        ),
        (
            DifferenceKind::ObjectOnlyInDebar {
                path: at.clone(),
                debar_path: at.clone(),
                file_type: None,
                container_type: html,
                detections: Vec::new(),
            },
            format!("object only in Debar at {hash}: untyped []"),
        ),
        (
            DifferenceKind::DepthDiffers {
                path: at.clone(),
                reference: 1,
                debar: 2,
            },
            format!("depth differs at {hash}: reference 1, Debar 2"),
        ),
        (
            DifferenceKind::SizeDiffers {
                path: at.clone(),
                reference: 3,
                debar: 4,
            },
            format!("size differs at {hash}: reference 3, Debar 4"),
        ),
        (
            DifferenceKind::DetectionOnlyInDebar {
                path: at.clone(),
                debar_path: at.clone(),
                signature: "Html.Big".to_owned(),
            },
            format!("detection only in Debar at {hash}: Html.Big"),
        ),
        (
            DifferenceKind::DetectionOnlyInDebar {
                path: at,
                debar_path: path(&[2, 3]),
                signature: "Html.Big".to_owned(),
            },
            format!("detection only in Debar at {hash} (Debar's object {deeper}): Html.Big"),
        ),
    ] {
        assert_eq!(kind.to_string(), text);
    }
}
