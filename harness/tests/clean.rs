use std::collections::BTreeSet;

use harness::clean::{FalsePositive, judge_clean};
use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::run::ComparedInput;
use harness_report::{Sha256, Verdict};

fn sha(fill: u8) -> Sha256 {
    Sha256::from_digest([fill; 32])
}

fn names(signatures: &[&str]) -> BTreeSet<String> {
    signatures.iter().map(|name| (*name).to_owned()).collect()
}

fn compared(
    input: u8,
    reference: &[&str],
    debar: &[&str],
    differences: Vec<DifferenceKind>,
) -> ComparedInput {
    ComparedInput {
        name: format!("corpus/{input}"),
        input: sha(input),
        differences: differences
            .into_iter()
            .map(|kind| Difference {
                input: sha(input),
                kind,
            })
            .collect(),
        reference_detections: names(reference),
        debar_detections: names(debar),
        debar_said_which_limits_it_reached: true,
        limits_left_to_the_run: BTreeSet::new(),
    }
}

#[test]
fn a_detection_debar_makes_on_a_clean_input_that_the_reference_does_not_make_there_fails() {
    let judgement = judge_clean(&[
        compared(1, &[], &[], vec![]),
        compared(
            2,
            &["PUA.Pdf.Trojan"],
            &["PUA.Pdf.Trojan", "Html.Big"],
            vec![DifferenceKind::DetectionOnlyInDebar {
                path: ObjectPath(vec![]),
                debar_path: ObjectPath(vec![]),
                signature: "Html.Big".to_owned(),
            }],
        ),
    ]);

    assert_eq!(
        judgement.false_positives,
        [FalsePositive::DetectionOnlyInDebar {
            input: sha(2),
            signature: "Html.Big".to_owned(),
        }]
    );
    assert!(judgement.fails());
}

#[test]
fn a_detection_the_reference_also_makes_on_the_same_clean_input_passes_whichever_object_it_is_on() {
    let judgement = judge_clean(&[compared(
        1,
        &["PUA.Pdf.Trojan"],
        &["PUA.Pdf.Trojan"],
        vec![
            DifferenceKind::DetectionOnlyInDebar {
                path: ObjectPath(vec![sha(9)]),
                debar_path: ObjectPath(vec![sha(9)]),
                signature: "PUA.Pdf.Trojan".to_owned(),
            },
            DifferenceKind::DetectionOnlyInReference {
                path: ObjectPath(vec![]),
                signature: "PUA.Pdf.Trojan".to_owned(),
            },
        ],
    )]);

    assert_eq!(judgement.false_positives, Vec::<FalsePositive>::new());
    assert!(!judgement.fails());
}

#[test]
fn a_stronger_verdict_from_debar_on_a_clean_input_fails() {
    let judgement = judge_clean(&[compared(
        1,
        &[],
        &[],
        vec![DifferenceKind::VerdictDiffers {
            reference: Verdict::NothingFound,
            debar: Verdict::PotentiallyUnwanted,
        }],
    )]);

    assert_eq!(
        judgement.false_positives,
        [FalsePositive::StrongerVerdict {
            input: sha(1),
            reference: Verdict::NothingFound,
            debar: Verdict::PotentiallyUnwanted,
        }]
    );
    assert!(judgement.fails());
}

#[test]
fn only_detections_debar_adds_are_judged_on_clean_inputs() {
    let judgement = judge_clean(&[compared(
        1,
        &["Pdf.Exploit"],
        &[],
        vec![
            DifferenceKind::DetectionOnlyInReference {
                path: ObjectPath(vec![]),
                signature: "Pdf.Exploit".to_owned(),
            },
            DifferenceKind::VerdictDiffers {
                reference: Verdict::StrongIndicator,
                debar: Verdict::NothingFound,
            },
            DifferenceKind::TypeDiffers {
                path: ObjectPath(vec![]),
                reference: Some("CL_TYPE_PDF".to_owned()),
                debar: None,
            },
            DifferenceKind::ObjectOnlyInDebar {
                path: ObjectPath(vec![sha(9)]),
                debar_path: ObjectPath(vec![sha(9)]),
                file_type: None,
                container_type: None,
                detections: vec![],
            },
        ],
    )]);

    assert_eq!(judgement.false_positives, Vec::<FalsePositive>::new());
    assert!(!judgement.fails());
}

#[test]
fn a_detecting_verdict_from_debar_where_the_reference_trusts_a_clean_input_fails() {
    let judgement = judge_clean(&[
        compared(
            1,
            &[],
            &[],
            vec![DifferenceKind::VerdictDiffers {
                reference: Verdict::Trusted,
                debar: Verdict::StrongIndicator,
            }],
        ),
        compared(
            2,
            &[],
            &[],
            vec![DifferenceKind::VerdictDiffers {
                reference: Verdict::NothingFound,
                debar: Verdict::Trusted,
            }],
        ),
        compared(
            3,
            &[],
            &[],
            vec![DifferenceKind::VerdictDiffers {
                reference: Verdict::StrongIndicator,
                debar: Verdict::Trusted,
            }],
        ),
    ]);

    assert_eq!(
        judgement.false_positives,
        [FalsePositive::StrongerVerdict {
            input: sha(1),
            reference: Verdict::Trusted,
            debar: Verdict::StrongIndicator,
        }]
    );
    assert!(judgement.fails());
}
