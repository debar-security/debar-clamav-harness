#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::ratchet::{Additions, DifferenceListError, KnownDifferences, ListedAddition, judge};
use harness_report::{Sha256, Verdict};

fn sha(fill: u8) -> Sha256 {
    Sha256::from_digest([fill; 32])
}

fn inputs(fills: &[u8]) -> BTreeSet<Sha256> {
    fills.iter().map(|fill| sha(*fill)).collect()
}

fn added_detection(input: u8, signature: &str) -> Difference {
    Difference {
        input: sha(input),
        kind: DifferenceKind::DetectionOnlyInDebar {
            path: ObjectPath(vec![]),
            signature: signature.to_owned(),
        },
    }
}

fn missed_detection(input: u8, signature: &str) -> Difference {
    Difference {
        input: sha(input),
        kind: DifferenceKind::DetectionOnlyInReference {
            path: ObjectPath(vec![]),
            signature: signature.to_owned(),
        },
    }
}

fn verdicts(input: u8, reference: Verdict, debar: Verdict) -> Difference {
    Difference {
        input: sha(input),
        kind: DifferenceKind::VerdictDiffers { reference, debar },
    }
}

fn additions(lines: &str) -> Additions {
    Additions::read(lines.as_bytes()).unwrap()
}

fn known(lines: &str) -> KnownDifferences {
    KnownDifferences::read(lines.as_bytes()).unwrap()
}

const PAGE_LIMIT_CAUSE: &str =
    r#""cause":"The reference does not match pages over its 40 MiB normalisation limit""#;

#[test]
fn a_detection_only_debar_makes_is_reported_apart_as_an_addition_and_fails_while_unlisted() {
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &inputs(&[1]),
        vec![added_detection(1, "Html.Big")],
    );

    assert_eq!(judgement.new, Vec::<Difference>::new());
    assert_eq!(
        judgement.additions.unlisted,
        [added_detection(1, "Html.Big")]
    );
    assert!(judgement.fails());
}

#[test]
fn an_addition_whose_kind_is_listed_with_its_cause_passes_and_is_reported_with_that_cause() {
    let listed = additions(&format!(
        r#"{{"kind":"detection_only_in_debar","signature":"Html.Big",{PAGE_LIMIT_CAUSE}}}"#
    ));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1, 2]),
        vec![
            added_detection(1, "Html.Big"),
            added_detection(2, "Html.Big"),
        ],
    );

    assert_eq!(judgement.additions.unlisted, Vec::<Difference>::new());
    assert_eq!(judgement.additions.listed.len(), 2);
    let first = judgement.additions.listed.first().unwrap();
    assert_eq!(first.difference, added_detection(1, "Html.Big"));
    assert_eq!(
        first.cause,
        "The reference does not match pages over its 40 MiB normalisation limit"
    );
    assert!(!judgement.fails());
}

#[test]
fn an_addition_of_a_kind_not_listed_fails() {
    let listed = additions(&format!(
        r#"{{"kind":"detection_only_in_debar","signature":"Html.Big",{PAGE_LIMIT_CAUSE}}}"#
    ));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1]),
        vec![added_detection(1, "Html.Other")],
    );

    assert_eq!(
        judgement.additions.unlisted,
        [added_detection(1, "Html.Other")]
    );
    assert_eq!(judgement.additions.rules_not_used.len(), 1);
    assert!(judgement.fails());
}

#[test]
fn every_line_of_the_additions_names_its_cause_as_a_sentence() {
    for line in [
        r#"{"kind":"detection_only_in_debar"}"#,
        r#"{"kind":"detection_only_in_debar","cause":3}"#,
        r#"{"kind":"detection_only_in_debar","gap":"not a cause"}"#,
    ] {
        assert!(
            matches!(
                Additions::read(line.as_bytes()),
                Err(DifferenceListError::Malformed { line: 1, .. })
            ),
            "{line}"
        );
    }
}

#[test]
fn a_known_difference_cannot_stand_for_an_addition() {
    let judgement = judge(
        &known(r#"{"kind":"detection_only_in_debar"}"#),
        &Additions::default(),
        &inputs(&[1]),
        vec![added_detection(1, "Html.Big")],
    );

    assert_eq!(judgement.known, Vec::<Difference>::new());
    assert_eq!(
        judgement.additions.unlisted,
        [added_detection(1, "Html.Big")]
    );
    assert!(judgement.fails());
}

#[test]
fn a_detection_only_the_reference_makes_still_fails_whatever_the_additions_list() {
    let listed = additions(&format!(
        r#"{{"kind":"detection_only_in_reference",{PAGE_LIMIT_CAUSE}}}"#
    ));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1]),
        vec![missed_detection(1, "Eicar")],
    );

    assert_eq!(judgement.new, [missed_detection(1, "Eicar")]);
    assert_eq!(judgement.additions.listed.len(), 0);
    assert!(judgement.fails());
}

#[test]
fn a_stronger_verdict_from_debar_is_an_addition() {
    let stronger = vec![
        verdicts(1, Verdict::NothingFound, Verdict::StrongIndicator),
        verdicts(1, Verdict::NothingFound, Verdict::PotentiallyUnwanted),
        verdicts(1, Verdict::PotentiallyUnwanted, Verdict::StrongIndicator),
    ];

    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &inputs(&[1]),
        stronger.clone(),
    );

    assert_eq!(judgement.new, Vec::<Difference>::new());
    assert_eq!(judgement.additions.unlisted, stronger);
}

#[test]
fn a_weaker_verdict_from_debar_still_fails_as_a_new_difference() {
    let weaker_or_unordered = vec![
        verdicts(1, Verdict::StrongIndicator, Verdict::NothingFound),
        verdicts(1, Verdict::StrongIndicator, Verdict::PotentiallyUnwanted),
        verdicts(1, Verdict::PotentiallyUnwanted, Verdict::NothingFound),
        verdicts(1, Verdict::Trusted, Verdict::StrongIndicator),
        verdicts(1, Verdict::NothingFound, Verdict::Trusted),
    ];
    let listed = additions(&format!(
        r#"{{"kind":"verdict_differs",{PAGE_LIMIT_CAUSE}}}"#
    ));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1]),
        weaker_or_unordered.clone(),
    );

    assert_eq!(judgement.new, weaker_or_unordered);
    assert_eq!(judgement.additions.listed.len(), 0);
    assert!(judgement.fails());
}

#[test]
fn an_addition_listed_for_one_input_covers_one_occurrence_and_is_reported_once_it_no_longer_occurs()
{
    let line = serde_json::to_string(&added_detection(1, "Html.Big")).unwrap();
    let listed = additions(&format!(
        "{},{PAGE_LIMIT_CAUSE}}}",
        line.strip_suffix('}').unwrap()
    ));

    let occurring = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1]),
        vec![
            added_detection(1, "Html.Big"),
            added_detection(1, "Html.Big"),
        ],
    );
    let gone = judge(&KnownDifferences::default(), &listed, &inputs(&[1]), vec![]);

    assert_eq!(occurring.additions.listed.len(), 1);
    assert_eq!(
        occurring.additions.unlisted,
        [added_detection(1, "Html.Big")]
    );
    assert_eq!(
        gone.additions.no_longer_occurring,
        [added_detection(1, "Html.Big")]
    );
    assert!(!gone.fails());
}

#[test]
fn a_stronger_verdict_passes_with_the_cause_of_a_listed_detection_of_its_class_on_the_same_input() {
    let listed = additions(&format!(
        r#"{{"kind":"detection_only_in_debar","signature":"Html.Big",{PAGE_LIMIT_CAUSE}}}"#
    ));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1]),
        vec![
            verdicts(1, Verdict::NothingFound, Verdict::StrongIndicator),
            added_detection(1, "Html.Big"),
        ],
    );

    assert_eq!(judgement.additions.unlisted, Vec::<Difference>::new());
    let verdict = judgement
        .additions
        .listed
        .iter()
        .find(|listed| {
            listed.difference == verdicts(1, Verdict::NothingFound, Verdict::StrongIndicator)
        })
        .unwrap();
    assert_eq!(
        verdict.cause,
        "follows from Html.Big: The reference does not match pages over its 40 MiB normalisation limit"
    );
    assert!(!judgement.fails());
}

#[test]
fn a_stronger_verdict_without_a_listed_detection_of_its_class_on_the_same_input_fails() {
    let listed = additions(&format!(
        r#"{{"kind":"detection_only_in_debar",{PAGE_LIMIT_CAUSE}}}"#
    ));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1, 2]),
        vec![
            verdicts(1, Verdict::NothingFound, Verdict::StrongIndicator),
            added_detection(1, "PUA.Html.Big"),
            verdicts(2, Verdict::NothingFound, Verdict::StrongIndicator),
            added_detection(1, "Html.Big"),
        ],
    );

    assert_eq!(
        judgement.additions.unlisted,
        [verdicts(2, Verdict::NothingFound, Verdict::StrongIndicator)]
    );
    assert!(judgement.fails());
}

#[test]
fn a_stronger_potentially_unwanted_verdict_follows_from_a_listed_potentially_unwanted_detection() {
    let listed = additions(&format!(
        r#"{{"kind":"detection_only_in_debar",{PAGE_LIMIT_CAUSE}}}"#
    ));

    let strong_only = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1]),
        vec![
            verdicts(1, Verdict::NothingFound, Verdict::PotentiallyUnwanted),
            added_detection(1, "Html.Big"),
        ],
    );
    let potentially_unwanted = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1]),
        vec![
            verdicts(1, Verdict::NothingFound, Verdict::PotentiallyUnwanted),
            added_detection(1, "Heuristics.Html.Big"),
        ],
    );

    assert!(strong_only.fails());
    assert!(!potentially_unwanted.fails());
}

fn object_only_in(side_debar: bool, input: u8, file_type: &str) -> Difference {
    let path = ObjectPath(vec![sha(input)]);
    let file_type = Some(file_type.to_owned());
    Difference {
        input: sha(input),
        kind: if side_debar {
            DifferenceKind::ObjectOnlyInDebar {
                path,
                file_type,
                detections: vec![],
            }
        } else {
            DifferenceKind::ObjectOnlyInReference {
                path,
                file_type,
                detections: vec![],
            }
        },
    }
}

const ZIP64_CAUSE: &str = r#""cause":"The reference does not extract ZIP64 entries""#;

#[test]
fn an_object_only_debar_reached_is_reported_apart_as_an_addition_and_fails_while_unlisted() {
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &inputs(&[1]),
        vec![object_only_in(true, 1, "CL_TYPE_TEXT_ASCII")],
    );

    assert_eq!(judgement.new, Vec::<Difference>::new());
    assert_eq!(
        judgement.additions.unlisted,
        [object_only_in(true, 1, "CL_TYPE_TEXT_ASCII")]
    );
    assert!(judgement.fails());
}

#[test]
fn a_rule_covers_a_kind_of_object_only_debar_reached_and_reports_its_cause() {
    let listed = additions(&format!(
        r#"{{"kind":"object_only_in_debar","type":"CL_TYPE_TEXT_ASCII",{ZIP64_CAUSE}}}"#
    ));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1, 2]),
        vec![
            object_only_in(true, 1, "CL_TYPE_TEXT_ASCII"),
            object_only_in(true, 2, "CL_TYPE_PDF"),
        ],
    );

    assert_eq!(
        judgement.additions.listed,
        [ListedAddition {
            difference: object_only_in(true, 1, "CL_TYPE_TEXT_ASCII"),
            cause: "The reference does not extract ZIP64 entries".to_owned(),
        }]
    );
    assert_eq!(
        judgement.additions.unlisted,
        [object_only_in(true, 2, "CL_TYPE_PDF")]
    );
    assert!(judgement.fails());
}

#[test]
fn a_known_difference_cannot_stand_for_an_object_only_debar_reached() {
    let judgement = judge(
        &known(r#"{"kind":"object_only_in_debar"}"#),
        &Additions::default(),
        &inputs(&[1]),
        vec![object_only_in(true, 1, "CL_TYPE_TEXT_ASCII")],
    );

    assert_eq!(judgement.known, Vec::<Difference>::new());
    assert_eq!(
        judgement.additions.unlisted,
        [object_only_in(true, 1, "CL_TYPE_TEXT_ASCII")]
    );
    assert!(judgement.fails());
}

#[test]
fn an_object_only_the_reference_reached_still_fails_whatever_the_additions_list() {
    let listed = additions(&format!(
        r#"{{"kind":"object_only_in_reference",{ZIP64_CAUSE}}}"#
    ));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &inputs(&[1]),
        vec![object_only_in(false, 1, "CL_TYPE_TEXT_ASCII")],
    );

    assert_eq!(
        judgement.new,
        [object_only_in(false, 1, "CL_TYPE_TEXT_ASCII")]
    );
    assert_eq!(judgement.additions.listed, Vec::<ListedAddition>::new());
    assert!(judgement.fails());
}
