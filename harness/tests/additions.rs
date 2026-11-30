#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::proof::{AddedDetection, Proof, Proofs, Unconfirmed};
use harness::ratchet::{
    AdditionFailure, Additions, Decision, DifferenceListError, FailingAddition, KnownDifferences,
    PassingAddition, PassingGround, judge,
};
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

fn detection(input: u8, signature: &str) -> AddedDetection {
    AddedDetection {
        input: sha(input),
        path: ObjectPath(vec![]),
        signature: signature.to_owned(),
    }
}

fn confirmed(detections: &[(u8, &str)]) -> Proofs {
    detections
        .iter()
        .map(|(input, signature)| {
            (
                detection(*input, signature),
                Proof::Confirmed {
                    object: sha(*input),
                },
            )
        })
        .collect()
}

fn additions(lines: &str) -> Additions {
    Additions::read(lines.as_bytes()).unwrap()
}

fn known(lines: &str) -> KnownDifferences {
    KnownDifferences::read(lines.as_bytes()).unwrap()
}

fn failing(difference: Difference, failure: AdditionFailure) -> FailingAddition {
    FailingAddition {
        difference,
        failure,
    }
}

fn decided_line(difference: &Difference) -> String {
    let line = serde_json::to_string(difference).unwrap();
    format!(
        r#"{},"decision":"Kept by a person on 2026-12-01","evidence":"The reference reports it on the page saved alone with every limit raised"}}"#,
        line.strip_suffix('}').unwrap()
    )
}

#[test]
fn a_detection_only_debar_makes_is_reported_apart_and_fails_while_the_reference_has_not_confirmed_it()
 {
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &Proofs::default(),
        &inputs(&[1]),
        vec![added_detection(1, "Html.Big")],
    );

    assert_eq!(judgement.new, Vec::<Difference>::new());
    assert_eq!(
        judgement.additions.failing,
        [failing(
            added_detection(1, "Html.Big"),
            AdditionFailure::NotConfirmed(Unconfirmed::NoProofScan)
        )]
    );
    assert!(judgement.fails());
}

#[test]
fn a_detection_only_debar_makes_passes_when_the_reference_makes_it_on_the_same_object_once_its_limits_are_raised()
 {
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &confirmed(&[(1, "Html.Big")]),
        &inputs(&[1]),
        vec![added_detection(1, "Html.Big")],
    );

    assert_eq!(judgement.additions.failing, Vec::<FailingAddition>::new());
    assert_eq!(
        judgement.additions.passing,
        [PassingAddition {
            difference: added_detection(1, "Html.Big"),
            ground: PassingGround::ConfirmedByReference { object: sha(1) },
        }]
    );
    assert!(!judgement.fails());
}

#[test]
fn a_detection_the_reference_does_not_make_on_the_same_object_fails_with_what_the_reference_reported()
 {
    let not_reported = Unconfirmed::NotReportedByReference {
        object: sha(1),
        reported: BTreeSet::from(["Html.Other".to_owned()]),
    };
    let proofs: Proofs = [(
        detection(1, "Html.Big"),
        Proof::NotConfirmed(not_reported.clone()),
    )]
    .into_iter()
    .collect();

    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &proofs,
        &inputs(&[1]),
        vec![added_detection(1, "Html.Big")],
    );

    assert_eq!(
        judgement.additions.failing,
        [failing(
            added_detection(1, "Html.Big"),
            AdditionFailure::NotConfirmed(not_reported)
        )]
    );
    assert!(judgement.fails());
}

#[test]
fn a_listed_cause_never_passes_a_detection_only_debar_makes() {
    let with_input = serde_json::to_string(&added_detection(1, "Html.Big")).unwrap();
    let with_input_and_cause = format!(
        r#"{},"cause":"The reference does not normalise pages over 40 MiB"}}"#,
        with_input.strip_suffix('}').unwrap()
    );
    for line in [
        r#"{"kind":"detection_only_in_debar","signature":"Html.Big","cause":"The reference does not normalise pages over 40 MiB"}"#,
        r#"{"kind":"detection_only_in_debar","decision":"Kept","evidence":"Seen"}"#,
        with_input_and_cause.as_str(),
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
fn a_persons_decision_with_its_evidence_passes_one_unconfirmed_detection_on_the_input_it_names() {
    let listed = additions(&decided_line(&added_detection(1, "Html.Big")));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &Proofs::default(),
        &inputs(&[1, 2]),
        vec![
            added_detection(1, "Html.Big"),
            added_detection(1, "Html.Big"),
            added_detection(2, "Html.Big"),
        ],
    );

    assert_eq!(
        judgement.additions.passing,
        [PassingAddition {
            difference: added_detection(1, "Html.Big"),
            ground: PassingGround::Decided(Decision {
                decision: "Kept by a person on 2026-12-01".to_owned(),
                evidence:
                    "The reference reports it on the page saved alone with every limit raised"
                        .to_owned(),
            }),
        }]
    );
    assert_eq!(
        judgement.additions.failing,
        [
            failing(
                added_detection(1, "Html.Big"),
                AdditionFailure::NotConfirmed(Unconfirmed::NoProofScan)
            ),
            failing(
                added_detection(2, "Html.Big"),
                AdditionFailure::NotConfirmed(Unconfirmed::NoProofScan)
            ),
        ]
    );
    assert!(judgement.fails());
}

#[test]
fn a_decision_on_a_detection_the_reference_now_confirms_or_debar_no_longer_makes_is_reported_for_removal()
 {
    let listed = additions(&decided_line(&added_detection(1, "Html.Big")));

    let confirmed_now = judge(
        &KnownDifferences::default(),
        &listed,
        &confirmed(&[(1, "Html.Big")]),
        &inputs(&[1]),
        vec![added_detection(1, "Html.Big")],
    );
    let gone = judge(
        &KnownDifferences::default(),
        &listed,
        &Proofs::default(),
        &inputs(&[1]),
        vec![],
    );

    assert_eq!(
        confirmed_now.additions.no_longer_occurring,
        [added_detection(1, "Html.Big")]
    );
    assert_eq!(
        gone.additions.no_longer_occurring,
        [added_detection(1, "Html.Big")]
    );
    assert!(!confirmed_now.fails());
    assert!(!gone.fails());
}

#[test]
fn a_decision_names_who_decided_and_the_evidence_as_sentences() {
    let line = serde_json::to_string(&added_detection(1, "Html.Big")).unwrap();
    let open = line.strip_suffix('}').unwrap();
    for line in [
        format!(r#"{open},"decision":"Kept"}}"#),
        format!(r#"{open},"evidence":"Seen"}}"#),
        format!(r#"{open},"decision":3,"evidence":"Seen"}}"#),
        format!(r#"{open},"decision":"Kept","evidence":["Seen"]}}"#),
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
fn the_additions_list_only_objects_debar_reached_and_decisions_on_its_detections() {
    for line in [
        r#"{"kind":"verdict_differs","cause":"Follows from a detection"}"#,
        r#"{"kind":"detection_only_in_reference","cause":"Not an addition"}"#,
        r#"{"kind":"object_only_in_reference","cause":"Not an addition"}"#,
        r#"{"cause":"No kind"}"#,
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
        &Proofs::default(),
        &inputs(&[1]),
        vec![added_detection(1, "Html.Big")],
    );

    assert_eq!(judgement.known, Vec::<Difference>::new());
    assert_eq!(judgement.additions.failing.len(), 1);
    assert!(judgement.fails());
}

#[test]
fn a_detection_only_the_reference_makes_still_fails_as_a_new_difference() {
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &Proofs::default(),
        &inputs(&[1]),
        vec![missed_detection(1, "Eicar")],
    );

    assert_eq!(judgement.new, [missed_detection(1, "Eicar")]);
    assert_eq!(judgement.additions.passing, Vec::<PassingAddition>::new());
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
        &Proofs::default(),
        &inputs(&[1]),
        stronger.clone(),
    );

    assert_eq!(judgement.new, Vec::<Difference>::new());
    assert_eq!(
        judgement.additions.failing,
        stronger
            .into_iter()
            .map(|difference| failing(difference, AdditionFailure::NoPassingDetectionOfItsClass))
            .collect::<Vec<_>>()
    );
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

    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &Proofs::default(),
        &inputs(&[1]),
        weaker_or_unordered.clone(),
    );

    assert_eq!(judgement.new, weaker_or_unordered);
    assert_eq!(judgement.additions.passing, Vec::<PassingAddition>::new());
    assert!(judgement.fails());
}

#[test]
fn a_stronger_verdict_passes_when_it_follows_from_a_confirmed_detection_of_its_class_on_the_same_input()
 {
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &confirmed(&[(1, "Html.Big")]),
        &inputs(&[1]),
        vec![
            verdicts(1, Verdict::NothingFound, Verdict::StrongIndicator),
            added_detection(1, "Html.Big"),
        ],
    );

    assert_eq!(judgement.additions.failing, Vec::<FailingAddition>::new());
    assert!(judgement.additions.passing.contains(&PassingAddition {
        difference: verdicts(1, Verdict::NothingFound, Verdict::StrongIndicator),
        ground: PassingGround::FollowsFrom {
            signature: "Html.Big".to_owned(),
            ground: Box::new(PassingGround::ConfirmedByReference { object: sha(1) }),
        },
    }));
    assert!(!judgement.fails());
}

#[test]
fn a_stronger_verdict_without_a_passing_detection_of_its_class_on_the_same_input_fails() {
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &confirmed(&[(1, "PUA.Html.Big"), (1, "Html.Big")]),
        &inputs(&[1, 2, 3]),
        vec![
            verdicts(1, Verdict::NothingFound, Verdict::StrongIndicator),
            added_detection(1, "PUA.Html.Big"),
            added_detection(1, "Html.Big"),
            verdicts(2, Verdict::NothingFound, Verdict::StrongIndicator),
            verdicts(3, Verdict::NothingFound, Verdict::StrongIndicator),
            added_detection(3, "Html.Unconfirmed"),
        ],
    );

    let failing_verdicts: Vec<&Difference> = judgement
        .additions
        .failing
        .iter()
        .filter(|addition| addition.failure == AdditionFailure::NoPassingDetectionOfItsClass)
        .map(|addition| &addition.difference)
        .collect();
    assert_eq!(
        failing_verdicts,
        [
            &verdicts(2, Verdict::NothingFound, Verdict::StrongIndicator),
            &verdicts(3, Verdict::NothingFound, Verdict::StrongIndicator),
        ]
    );
    assert!(judgement.fails());
}

#[test]
fn a_stronger_potentially_unwanted_verdict_follows_only_from_a_potentially_unwanted_detection() {
    let strong_only = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &confirmed(&[(1, "Html.Big")]),
        &inputs(&[1]),
        vec![
            verdicts(1, Verdict::NothingFound, Verdict::PotentiallyUnwanted),
            added_detection(1, "Html.Big"),
        ],
    );
    let potentially_unwanted = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &confirmed(&[(1, "Heuristics.Html.Big")]),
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
        &Proofs::default(),
        &inputs(&[1]),
        vec![object_only_in(true, 1, "CL_TYPE_TEXT_ASCII")],
    );

    assert_eq!(judgement.new, Vec::<Difference>::new());
    assert_eq!(
        judgement.additions.failing,
        [failing(
            object_only_in(true, 1, "CL_TYPE_TEXT_ASCII"),
            AdditionFailure::NotListed
        )]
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
        &Proofs::default(),
        &inputs(&[1, 2]),
        vec![
            object_only_in(true, 1, "CL_TYPE_TEXT_ASCII"),
            object_only_in(true, 2, "CL_TYPE_PDF"),
        ],
    );

    assert_eq!(
        judgement.additions.passing,
        [PassingAddition {
            difference: object_only_in(true, 1, "CL_TYPE_TEXT_ASCII"),
            ground: PassingGround::Cause("The reference does not extract ZIP64 entries".to_owned()),
        }]
    );
    assert_eq!(
        judgement.additions.failing,
        [failing(
            object_only_in(true, 2, "CL_TYPE_PDF"),
            AdditionFailure::NotListed
        )]
    );
    assert!(judgement.fails());
}

#[test]
fn every_line_for_an_object_only_debar_reached_names_its_cause_as_a_sentence() {
    for line in [
        r#"{"kind":"object_only_in_debar"}"#,
        r#"{"kind":"object_only_in_debar","cause":3}"#,
        r#"{"kind":"object_only_in_debar","gap":"not a cause"}"#,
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
fn a_known_difference_cannot_stand_for_an_object_only_debar_reached() {
    let judgement = judge(
        &known(r#"{"kind":"object_only_in_debar"}"#),
        &Additions::default(),
        &Proofs::default(),
        &inputs(&[1]),
        vec![object_only_in(true, 1, "CL_TYPE_TEXT_ASCII")],
    );

    assert_eq!(judgement.known, Vec::<Difference>::new());
    assert_eq!(judgement.additions.failing.len(), 1);
    assert!(judgement.fails());
}

#[test]
fn an_object_only_the_reference_reached_still_fails_as_a_new_difference() {
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &Proofs::default(),
        &inputs(&[1]),
        vec![object_only_in(false, 1, "CL_TYPE_TEXT_ASCII")],
    );

    assert_eq!(
        judgement.new,
        [object_only_in(false, 1, "CL_TYPE_TEXT_ASCII")]
    );
    assert_eq!(judgement.additions.passing, Vec::<PassingAddition>::new());
    assert!(judgement.fails());
}
