#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use harness::comparison::{RunLimits, compare_first_match};
use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::proof::{
    AddedDetection, Confirmation, ExtractedLink, Extractor, FoundObject, Proof, Proofs,
    ReachedElsewhere, Unconfirmed,
};
use harness::ratchet::{
    AdditionFailure, Additions, Decision, DifferenceListError, FailingAddition, KnownDifferences,
    PassingAddition, PassingGround, judge,
};
use harness_report::{DatabaseVersion, Object, ObjectId, Report, Scanner, Sha256, Verdict};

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
            debar_path: ObjectPath(vec![]),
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
        debar_path: ObjectPath(vec![]),
        signature: signature.to_owned(),
    }
}

fn confirmed(detections: &[(u8, &str)]) -> Proofs {
    detections
        .iter()
        .map(|(input, signature)| {
            (
                detection(*input, signature),
                Proof::Confirmed(Confirmation::InWholeInput {
                    object: sha(*input),
                }),
            )
        })
        .collect()
}

fn additions(lines: &str) -> Additions {
    Additions::read(lines.as_bytes()).unwrap()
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
        r#"{},"decision":"Kept by a person on 2026-12-01","evidence":"No independent extractor reads this entry"}}"#,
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
            ground: PassingGround::ConfirmedByReference(Confirmation::InWholeInput {
                object: sha(1),
            }),
        }]
    );
    assert!(!judgement.fails());
}

#[test]
fn a_detection_the_reference_does_not_make_on_the_same_object_fails_with_what_the_reference_reported()
 {
    let not_reported = Unconfirmed::NotReportedInWholeInput {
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
        r#"{"kind":"detection_not_reported_by_reference","signature":"Html.Big","cause":"A defect"}"#,
        r#"{"kind":"detection_of_another_class","cause":"A defect"}"#,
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
fn a_persons_decision_passes_one_unconfirmed_detection_in_an_admitted_object_whose_cause_an_extractor_verified()
 {
    let listed = additions(&format!(
        "{}\n{}",
        zip64_admission(),
        decided_line(&added_inside(1, 7, 8, "Html.Big"))
    ));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &unextracted_inside(&[(1, 7, 8), (2, 7, 8)], "Html.Big"),
        &inputs(&[1, 2]),
        vec![
            zip64_entry(1, 7),
            added_inside(1, 7, 8, "Html.Big"),
            added_inside(1, 7, 8, "Html.Big"),
            zip64_entry(2, 7),
            added_inside(2, 7, 8, "Html.Big"),
        ],
    );

    assert!(judgement.additions.passing.contains(&PassingAddition {
        difference: added_inside(1, 7, 8, "Html.Big"),
        ground: PassingGround::Decided(Decision {
            decision: "Kept by a person on 2026-12-01".to_owned(),
            evidence: "No independent extractor reads this entry".to_owned(),
        }),
    }));
    assert_eq!(
        judgement.additions.failing,
        [
            failing(
                added_inside(1, 7, 8, "Html.Big"),
                AdditionFailure::NotConfirmed(not_extracted_inside(7, 8))
            ),
            failing(
                added_inside(2, 7, 8, "Html.Big"),
                AdditionFailure::NotConfirmed(not_extracted_inside(7, 8))
            ),
        ]
    );
    assert!(judgement.fails());
}

#[test]
fn a_persons_decision_passes_only_a_detection_whose_own_container_is_the_admitted_object_with_its_cause_verified()
 {
    let unverified_containers = [
        (
            ObjectPath(vec![sha(7)]),
            Unconfirmed::NotIndependentlyExtracted {
                container: sha(1),
                object: sha(7),
                verified_links: vec![],
            },
        ),
        (
            ObjectPath(vec![sha(7), sha(8)]),
            Unconfirmed::NotIndependentlyExtracted {
                container: sha(7),
                object: sha(8),
                verified_links: vec![link_to(7, Extractor::Zip)],
            },
        ),
        (
            ObjectPath(vec![sha(7), sha(8)]),
            Unconfirmed::NotIndependentlyExtracted {
                container: sha(7),
                object: sha(8),
                verified_links: vec![],
            },
        ),
        (
            ObjectPath(vec![sha(7), sha(8), sha(9)]),
            Unconfirmed::NotIndependentlyExtracted {
                container: sha(7),
                object: sha(8),
                verified_links: vec![link_to(7, Extractor::Zip64Entries)],
            },
        ),
        (
            ObjectPath(vec![sha(7), sha(8), sha(9)]),
            Unconfirmed::NotIndependentlyExtracted {
                container: sha(8),
                object: sha(9),
                verified_links: vec![
                    link_to(7, Extractor::Zip64Entries),
                    ExtractedLink {
                        debar_path: ObjectPath(vec![sha(7), sha(8)]),
                        extractors: BTreeSet::from([Extractor::Zip]),
                    },
                ],
            },
        ),
    ];

    for (debar_path, reason) in unverified_containers {
        let detected = Difference {
            input: sha(1),
            kind: DifferenceKind::DetectionOnlyInDebar {
                path: debar_path.clone(),
                debar_path: debar_path.clone(),
                signature: "Html.Big".to_owned(),
            },
        };
        let listed = additions(&format!(
            "{}\n{}",
            zip64_admission(),
            decided_line(&detected)
        ));
        let proofs: Proofs = [(
            AddedDetection {
                input: sha(1),
                debar_path,
                signature: "Html.Big".to_owned(),
            },
            Proof::NotConfirmed(reason.clone()),
        )]
        .into_iter()
        .collect();

        let judgement = judge(
            &KnownDifferences::default(),
            &listed,
            &proofs,
            &inputs(&[1]),
            vec![zip64_entry(1, 7), detected.clone()],
        );

        assert_eq!(
            judgement.additions.failing,
            [failing(detected, AdditionFailure::NotConfirmed(reason))]
        );
        assert!(judgement.fails());
    }
}

#[test]
fn a_persons_decision_never_passes_a_detection_on_an_object_the_reference_reaches() {
    let listed = additions(&decided_line(&added_detection(1, "Html.Big")));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &Proofs::default(),
        &inputs(&[1]),
        vec![added_detection(1, "Html.Big")],
    );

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
fn a_detection_proved_by_independent_extraction_passes_only_under_an_admitted_kind_of_object_only_debar_reached()
 {
    let proved_alone: Proofs = [(
        AddedDetection {
            input: sha(1),
            debar_path: ObjectPath(vec![sha(7)]),
            signature: "Html.Big".to_owned(),
        },
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: sha(7),
            scanned_in: sha(7),
            links: vec![link_to(7, Extractor::Zip64Entries)],
            reached_elsewhere_without_it: vec![],
        }),
    )]
    .into_iter()
    .collect();
    let differences = vec![zip64_entry(1, 7), added_below(1, 7, "Html.Big")];

    let admitted = judge(
        &KnownDifferences::default(),
        &additions(&zip64_admission()),
        &proved_alone,
        &inputs(&[1]),
        differences.clone(),
    );
    let not_admitted = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &proved_alone,
        &inputs(&[1]),
        differences,
    );

    assert!(!admitted.fails());
    assert!(not_admitted.additions.failing.contains(&failing(
        added_below(1, 7, "Html.Big"),
        AdditionFailure::NotUnderAnAdmittedKind
    )));
    assert!(not_admitted.fails());
}

fn added_below(input: u8, object: u8, signature: &str) -> Difference {
    Difference {
        input: sha(input),
        kind: DifferenceKind::DetectionOnlyInDebar {
            path: ObjectPath(vec![sha(object)]),
            debar_path: ObjectPath(vec![sha(object)]),
            signature: signature.to_owned(),
        },
    }
}

fn zip64_entry(input: u8, object: u8) -> Difference {
    Difference {
        input: sha(input),
        kind: DifferenceKind::ObjectOnlyInDebar {
            path: ObjectPath(vec![sha(object)]),
            debar_path: ObjectPath(vec![sha(object)]),
            file_type: Some("CL_TYPE_HTML".to_owned()),
            container_type: Some("CL_TYPE_ZIP".to_owned()),
            detections: vec!["Html.Big".to_owned()],
        },
    }
}

fn zip64_admission() -> String {
    format!(
        r#"{{"kind":"object_only_in_debar","type":"CL_TYPE_HTML","container_type":"CL_TYPE_ZIP",{ZIP64_CAUSE},"verified_cause":"zip64-entry"}}"#
    )
}

fn link_to(object: u8, extractor: Extractor) -> ExtractedLink {
    ExtractedLink {
        debar_path: ObjectPath(vec![sha(object)]),
        extractors: BTreeSet::from([extractor]),
    }
}

fn added_inside(input: u8, container: u8, object: u8, signature: &str) -> Difference {
    Difference {
        input: sha(input),
        kind: DifferenceKind::DetectionOnlyInDebar {
            path: ObjectPath(vec![sha(container), sha(object)]),
            debar_path: ObjectPath(vec![sha(container), sha(object)]),
            signature: signature.to_owned(),
        },
    }
}

fn not_extracted_inside(container: u8, object: u8) -> Unconfirmed {
    Unconfirmed::NotIndependentlyExtracted {
        container: sha(container),
        object: sha(object),
        verified_links: vec![link_to(container, Extractor::Zip64Entries)],
    }
}

fn unextracted_inside(detections: &[(u8, u8, u8)], signature: &str) -> Proofs {
    detections
        .iter()
        .map(|(input, container, object)| {
            (
                AddedDetection {
                    input: sha(*input),
                    debar_path: ObjectPath(vec![sha(*container), sha(*object)]),
                    signature: signature.to_owned(),
                },
                Proof::NotConfirmed(not_extracted_inside(*container, *object)),
            )
        })
        .collect()
}

fn proved_below(input: u8, object: u8, signature: &str, proof: Proof) -> Proofs {
    [(
        AddedDetection {
            input: sha(input),
            debar_path: ObjectPath(vec![sha(object)]),
            signature: signature.to_owned(),
        },
        proof,
    )]
    .into_iter()
    .collect()
}

#[test]
fn a_persons_decision_never_overrides_a_reference_that_ran_and_did_not_make_the_detection() {
    let contradictions = [
        Unconfirmed::NoProofScan,
        Unconfirmed::InputTrusted { input: sha(1) },
        Unconfirmed::NotReportedInWholeInput {
            object: sha(7),
            reported: BTreeSet::new(),
        },
        Unconfirmed::ExportedContentDiffers {
            object: sha(7),
            exported: sha(8),
        },
        Unconfirmed::AncestorTrusted { ancestor: sha(1) },
        Unconfirmed::TrustNotShown { ancestor: sha(1) },
        Unconfirmed::NeedsItsContext {
            object: sha(7),
            signature: "Html.Big".to_owned(),
        },
        Unconfirmed::NotReportedAlone {
            object: sha(7),
            reported: BTreeSet::new(),
        },
        Unconfirmed::NotReportedInContext {
            object: sha(7),
            scanned_in: sha(1),
            reported: BTreeSet::new(),
        },
        Unconfirmed::ContextBoundSignaturesUnknown,
        Unconfirmed::ObjectNotExported { object: sha(7) },
        Unconfirmed::ProofScanCannotShowItFinished,
        Unconfirmed::ProofScanReachedALimit {
            scanned: sha(1),
            limits: BTreeSet::from(["Heuristics.Limits.Exceeded.MaxRecursion".to_owned()]),
        },
        Unconfirmed::ReachedElsewhereWithoutIt {
            object: sha(7),
            elsewhere: vec![ReachedElsewhere {
                reference_path: ObjectPath(vec![sha(8), sha(7)]),
                reported: BTreeSet::new(),
            }],
        },
        Unconfirmed::ObjectTrusted { object: sha(7) },
    ];
    let listed = additions(&format!(
        "{}\n{}",
        zip64_admission(),
        decided_line(&added_below(1, 7, "Html.Big"))
    ));

    for contradiction in contradictions {
        let judgement = judge(
            &KnownDifferences::default(),
            &listed,
            &proved_below(1, 7, "Html.Big", Proof::NotConfirmed(contradiction.clone())),
            &inputs(&[1]),
            vec![zip64_entry(1, 7), added_below(1, 7, "Html.Big")],
        );

        assert_eq!(
            judgement.additions.failing,
            [failing(
                added_below(1, 7, "Html.Big"),
                AdditionFailure::NotConfirmed(contradiction)
            )]
        );
        assert!(judgement.fails());
    }
}

#[test]
fn a_persons_decision_never_passes_a_detection_whose_bytes_nothing_showed_to_be_in_the_input() {
    let listed = additions(&format!(
        "{}\n{}",
        zip64_admission(),
        decided_line(&added_below(1, 7, "Html.Big"))
    ));

    let judgement = judge(
        &KnownDifferences::default(),
        &listed,
        &proved_below(
            1,
            7,
            "Html.Big",
            Proof::NotConfirmed(Unconfirmed::ObjectNotExported { object: sha(7) }),
        ),
        &inputs(&[1]),
        vec![zip64_entry(1, 7), added_below(1, 7, "Html.Big")],
    );

    assert!(judgement.fails());
}

#[test]
fn an_admitted_kind_names_the_container_type_and_the_cause_its_extractor_verifies() {
    for line in [
        format!(
            r#"{{"kind":"object_only_in_debar","type":"CL_TYPE_HTML",{ZIP64_CAUSE},"extractor":"zip"}}"#
        ),
        format!(
            r#"{{"kind":"object_only_in_debar","container_type":"CL_TYPE_ZIP",{ZIP64_CAUSE}}}"#
        ),
        format!(
            r#"{{"kind":"object_only_in_debar",{ZIP64_CAUSE},"verified_cause":"zip64-entry"}}"#
        ),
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

fn proved_alone_by(extractor: Extractor) -> Proofs {
    proved_below(
        1,
        7,
        "Html.Big",
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: sha(7),
            scanned_in: sha(7),
            links: vec![link_to(7, extractor)],
            reached_elsewhere_without_it: vec![],
        }),
    )
}

#[test]
fn a_lone_proof_passes_only_when_an_extractor_verified_the_admitted_cause_on_the_link() {
    let pdf_attachment_admission = r#"{"kind":"object_only_in_debar","type":"CL_TYPE_HTML","container_type":"CL_TYPE_ZIP","cause":"The reference does not extract a file attached inside a PDF","verified_cause":"pdf-attachment"}"#;
    let differences = vec![zip64_entry(1, 7), added_below(1, 7, "Html.Big")];
    let refused = [
        (zip64_admission(), Extractor::Zip),
        (zip64_admission(), Extractor::PdfAttachments),
        (pdf_attachment_admission.to_owned(), Extractor::Zip64Entries),
    ];

    for (admission, extractor) in refused {
        let judgement = judge(
            &KnownDifferences::default(),
            &additions(&admission),
            &proved_alone_by(extractor),
            &inputs(&[1]),
            differences.clone(),
        );

        assert_eq!(
            judgement.additions.failing,
            [failing(
                added_below(1, 7, "Html.Big"),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(7)]),
                    extractors: BTreeSet::from([extractor]),
                }
            )]
        );
    }
    let verified = judge(
        &KnownDifferences::default(),
        &additions(&zip64_admission()),
        &proved_alone_by(Extractor::Zip64Entries),
        &inputs(&[1]),
        differences,
    );
    assert!(!verified.fails());
}

#[test]
fn an_admitted_kind_covers_only_objects_in_the_container_type_it_names() {
    let in_a_pdf = Difference {
        input: sha(1),
        kind: DifferenceKind::ObjectOnlyInDebar {
            path: ObjectPath(vec![sha(7)]),
            debar_path: ObjectPath(vec![sha(7)]),
            file_type: Some("CL_TYPE_HTML".to_owned()),
            container_type: Some("CL_TYPE_PDF".to_owned()),
            detections: vec!["Html.Big".to_owned()],
        },
    };

    let judgement = judge(
        &KnownDifferences::default(),
        &additions(&zip64_admission()),
        &proved_alone_by(Extractor::Zip64Entries),
        &inputs(&[1]),
        vec![in_a_pdf.clone(), added_below(1, 7, "Html.Big")],
    );

    assert_eq!(
        judgement.additions.failing,
        [
            failing(in_a_pdf, AdditionFailure::NotListed),
            failing(
                added_below(1, 7, "Html.Big"),
                AdditionFailure::NotUnderAnAdmittedKind
            ),
        ]
    );
}

#[test]
fn an_admitted_kind_names_a_cause_the_harness_knows() {
    let line = format!(
        r#"{{"kind":"object_only_in_debar","type":"CL_TYPE_HTML","container_type":"CL_TYPE_RAR",{ZIP64_CAUSE},"verified_cause":"rar-entry"}}"#
    );

    assert!(matches!(
        Additions::read(line.as_bytes()),
        Err(DifferenceListError::Malformed { line: 1, .. })
    ));
}

fn first_match_report(names_by_object: &[(u8, Option<u64>, &[&str])]) -> Report {
    let objects = names_by_object
        .iter()
        .zip(0..)
        .map(|((content, parent, names), id)| Object {
            id: ObjectId(id),
            parent: parent.map(ObjectId),
            depth: u32::from(parent.is_some()),
            file_type: Some("CL_TYPE_ZIP".to_owned()),
            size: 1,
            sha256: sha(*content),
            detections: names.iter().map(|name| (*name).to_owned()).collect(),
        })
        .collect();
    Report::from_parts(
        Scanner {
            name: "test".to_owned(),
            version: "0".to_owned(),
            databases: vec![DatabaseVersion {
                name: "daily".to_owned(),
                version: 1,
            }],
        },
        Verdict::StrongIndicator,
        objects,
    )
    .unwrap()
}

#[test]
fn with_first_match_a_detection_the_reference_never_reports_fails_unless_proved_whatever_the_known_differences_say()
 {
    let reference = first_match_report(&[(1, None, &["Real.A"])]);
    let debar = first_match_report(&[(1, None, &["Evil.FalsePositive"])]);
    let differences =
        compare_first_match(&reference, &reference, &debar, &RunLimits::default()).unwrap();
    let rule_line =
        r#"{"kind":"detection_not_reported_by_reference","gap":"Debar names another signature"}"#;

    let refused = KnownDifferences::read(rule_line.as_bytes());
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &Proofs::default(),
        &inputs(&[1]),
        differences,
    );

    assert!(matches!(
        refused,
        Err(DifferenceListError::Malformed { line: 1, .. })
    ));
    assert_eq!(judgement.known, Vec::<Difference>::new());
    assert_eq!(
        judgement.additions.failing,
        [failing(
            Difference {
                input: sha(1),
                kind: DifferenceKind::DetectionNotReportedByReference {
                    debar_path: ObjectPath(vec![]),
                    signature: "Evil.FalsePositive".to_owned(),
                },
            },
            AdditionFailure::NotConfirmed(Unconfirmed::NoProofScan)
        )]
    );
    assert!(judgement.fails());
}

#[test]
fn the_known_differences_refuse_every_kind_of_addition() {
    for line in [
        r#"{"kind":"detection_only_in_debar"}"#,
        r#"{"kind":"object_only_in_debar"}"#,
        r#"{"kind":"detection_not_reported_by_reference"}"#,
        r#"{"kind":"detection_of_another_class","gap":"a class"}"#,
    ] {
        assert!(
            matches!(
                KnownDifferences::read(line.as_bytes()),
                Err(DifferenceListError::Malformed { line: 1, .. })
            ),
            "{line}"
        );
    }
}

#[test]
fn the_known_differences_refuse_a_stronger_verdict_from_debar_and_keep_a_weaker_one() {
    for stronger in [
        r#"{"input":"abababababababababababababababababababababababababababababababab","kind":"verdict_differs","reference":"nothing_found","debar":"strong_indicator"}"#,
        r#"{"input":"abababababababababababababababababababababababababababababababab","kind":"verdict_differs","reference":"potentially_unwanted","debar":"strong_indicator"}"#,
        r#"{"input":"abababababababababababababababababababababababababababababababab","kind":"verdict_differs","reference":"nothing_found","debar":"potentially_unwanted","gap":"a gap"}"#,
    ] {
        assert!(
            matches!(
                KnownDifferences::read(stronger.as_bytes()),
                Err(DifferenceListError::Malformed { line: 1, .. })
            ),
            "{stronger}"
        );
    }
    for weaker_or_unordered in [
        r#"{"input":"abababababababababababababababababababababababababababababababab","kind":"verdict_differs","reference":"strong_indicator","debar":"nothing_found"}"#,
        r#"{"input":"abababababababababababababababababababababababababababababababab","kind":"verdict_differs","reference":"trusted","debar":"strong_indicator"}"#,
        r#"{"input":"abababababababababababababababababababababababababababababababab","kind":"verdict_differs","reference":"potentially_unwanted","debar":"nothing_found","gap":"a gap"}"#,
    ] {
        assert!(
            KnownDifferences::read(weaker_or_unordered.as_bytes()).is_ok(),
            "{weaker_or_unordered}"
        );
    }
}

#[test]
fn with_first_match_a_detection_of_another_class_passes_when_the_whole_input_run_confirms_it() {
    let another_class = Difference {
        input: sha(1),
        kind: DifferenceKind::DetectionOfAnotherClass {
            debar_path: ObjectPath(vec![]),
            signature: "PUA.Win.Tool.Packed-1".to_owned(),
        },
    };

    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &confirmed(&[(1, "PUA.Win.Tool.Packed-1")]),
        &inputs(&[1]),
        vec![another_class],
    );

    assert!(!judgement.fails());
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
        format!(r#"{open},"decision":"","evidence":"Seen"}}"#),
        format!(r#"{open},"decision":"Kept","evidence":"  "}}"#),
        format!(r#"{open},"decision":" \t","evidence":"\n"}}"#),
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
            ground: Box::new(PassingGround::ConfirmedByReference(
                Confirmation::InWholeInput { object: sha(1) },
            )),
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
                debar_path: path.clone(),
                path,
                file_type,
                container_type: Some("CL_TYPE_ZIP".to_owned()),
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
        r#"{{"kind":"object_only_in_debar","type":"CL_TYPE_TEXT_ASCII","container_type":"CL_TYPE_ZIP",{ZIP64_CAUSE},"verified_cause":"zip64-entry"}}"#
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
        r#"{"kind":"object_only_in_debar","container_type":"CL_TYPE_ZIP","verified_cause":"zip64-entry"}"#,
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

fn upx_lzma_image(input: u8, image: u8) -> Difference {
    Difference {
        input: sha(input),
        kind: DifferenceKind::ObjectOnlyInDebar {
            path: ObjectPath(vec![sha(image)]),
            debar_path: ObjectPath(vec![sha(image)]),
            file_type: Some("CL_TYPE_MSEXE".to_owned()),
            container_type: Some("CL_TYPE_MSEXE".to_owned()),
            detections: vec![],
        },
    }
}

const UPX_LZMA_ADMISSION: &str = r#"{"kind":"object_only_in_debar","path":["0707070707070707070707070707070707070707070707070707070707070707"],"type":"CL_TYPE_MSEXE","container_type":"CL_TYPE_MSEXE","cause":"The reference does not unpack a Windows executable packed by UPX 3.94 or later with its LZMA method","verified_cause":"upx-lzma-image"}"#;

#[test]
fn a_cause_no_extractor_verifies_admits_its_objects_and_never_a_detection_under_them() {
    let admitted = judge(
        &KnownDifferences::default(),
        &additions(UPX_LZMA_ADMISSION),
        &Proofs::default(),
        &inputs(&[1]),
        vec![upx_lzma_image(1, 7)],
    );
    assert!(!admitted.fails());

    for extractor in [
        Extractor::Zip,
        Extractor::Zip64Entries,
        Extractor::PdfAttachments,
    ] {
        let detected_under_it = judge(
            &KnownDifferences::default(),
            &additions(UPX_LZMA_ADMISSION),
            &proved_alone_by(extractor),
            &inputs(&[1]),
            vec![upx_lzma_image(1, 7), added_below(1, 7, "Html.Big")],
        );
        assert_eq!(
            detected_under_it.additions.failing,
            [failing(
                added_below(1, 7, "Html.Big"),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(7)]),
                    extractors: BTreeSet::from([extractor]),
                }
            )]
        );
    }
}

fn image_unpacked_by_upx_lzma(image: Sha256) -> Difference {
    Difference {
        input: sha(1),
        kind: DifferenceKind::ObjectOnlyInDebar {
            path: ObjectPath(vec![image]),
            debar_path: ObjectPath(vec![image]),
            file_type: Some("CL_TYPE_MSEXE".to_owned()),
            container_type: Some("CL_TYPE_MSEXE".to_owned()),
            detections: vec![],
        },
    }
}

#[test]
fn the_committed_additions_admit_only_the_image_debar_unpacks_from_upx_lzma() {
    let committed =
        Additions::read(include_str!("../../debar-additions.jsonl").as_bytes()).unwrap();
    let unpacked: Sha256 = "2db14b47fc351a095bf90330fc5a85cc9b3fd0d831a1a304133c508b921505a9"
        .parse()
        .unwrap();

    let judgement = judge(
        &KnownDifferences::default(),
        &committed,
        &Proofs::default(),
        &inputs(&[1]),
        vec![
            image_unpacked_by_upx_lzma(unpacked),
            image_unpacked_by_upx_lzma(sha(7)),
        ],
    );

    assert_eq!(
        judgement.additions.failing,
        [failing(
            image_unpacked_by_upx_lzma(sha(7)),
            AdditionFailure::NotListed
        )]
    );
    assert_eq!(judgement.additions.passing.len(), 1);
}

#[test]
fn an_admitted_kind_whose_cause_no_extractor_verifies_names_the_content_it_admits() {
    let image_path =
        r#""path":["0707070707070707070707070707070707070707070707070707070707070707"],"#;
    for line in [
        UPX_LZMA_ADMISSION.replace(image_path, ""),
        UPX_LZMA_ADMISSION.replace(image_path, r#""path":[],"#),
    ] {
        assert!(
            matches!(
                Additions::read(line.as_bytes()),
                Err(DifferenceListError::Malformed { line: 1, .. })
            ),
            "{line}"
        );
    }
    assert!(Additions::read(UPX_LZMA_ADMISSION.as_bytes()).is_ok());
    assert!(Additions::read(zip64_admission().as_bytes()).is_ok());
}

const RAR_EXTRA_CONTENT_CAUSE: &str =
    r#""cause":"The reference never scans what a RAR archive it does not read holds""#;
const CARRIER_TYPE: &str = "CL_TYPE_MSEXE";
const RAR_TYPE: &str = "CL_TYPE_RAR";

fn rar_extra_content_admissions() -> String {
    format!(
        "{}\n{}",
        rar_archive_admission(CARRIER_TYPE),
        rar_member_admission()
    )
}

fn rar_archive_admission(container_type: &str) -> String {
    format!(
        r#"{{"kind":"object_only_in_debar","type":"{RAR_TYPE}","container_type":"{container_type}",{RAR_EXTRA_CONTENT_CAUSE},"verified_cause":"rar-extra-content"}}"#
    )
}

fn rar_member_admission() -> String {
    format!(
        r#"{{"kind":"object_only_in_debar","container_type":"{RAR_TYPE}",{RAR_EXTRA_CONTENT_CAUSE},"verified_cause":"rar-extra-content"}}"#
    )
}

fn only_in_debar_at(path: &[u8], file_type: &str, container_type: &str) -> Difference {
    let path = ObjectPath(path.iter().map(|object| sha(*object)).collect());
    Difference {
        input: sha(1),
        kind: DifferenceKind::ObjectOnlyInDebar {
            path: path.clone(),
            debar_path: path,
            file_type: Some(file_type.to_owned()),
            container_type: Some(container_type.to_owned()),
            detections: vec!["Win.Trojan.Trivial-1".to_owned()],
        },
    }
}

fn detected_at(path: &[u8]) -> Difference {
    let path = ObjectPath(path.iter().map(|object| sha(*object)).collect());
    Difference {
        input: sha(1),
        kind: DifferenceKind::DetectionOnlyInDebar {
            path: path.clone(),
            debar_path: path,
            signature: "Win.Trojan.Trivial-1".to_owned(),
        },
    }
}

type Link<'path> = (&'path [u8], Extractor);

fn proved_through(links: &[Link]) -> Proofs {
    let (object_path, _) = links.last().unwrap();
    [(
        AddedDetection {
            input: sha(1),
            debar_path: ObjectPath(object_path.iter().map(|object| sha(*object)).collect()),
            signature: "Win.Trojan.Trivial-1".to_owned(),
        },
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: sha(*object_path.last().unwrap()),
            scanned_in: sha(*object_path.last().unwrap()),
            links: links
                .iter()
                .map(|(path, extractor)| ExtractedLink {
                    debar_path: ObjectPath(path.iter().map(|object| sha(*object)).collect()),
                    extractors: BTreeSet::from([*extractor]),
                })
                .collect(),
            reached_elsewhere_without_it: vec![],
        }),
    )]
    .into_iter()
    .collect()
}

fn a_rar_archive_inside_an_executable_and_its_member() -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], RAR_TYPE, CARRIER_TYPE),
        only_in_debar_at(&[7, 8], "CL_TYPE_TEXT_UTF16BE", RAR_TYPE),
        detected_at(&[7, 8]),
    ]
}

#[test]
fn a_member_of_a_rar_archive_found_inside_another_file_passes_through_both_links_of_its_kind() {
    let judgement = judge(
        &KnownDifferences::default(),
        &additions(&rar_extra_content_admissions()),
        &proved_through(&[
            (&[7], Extractor::RarExtraContent),
            (&[7, 8], Extractor::Rar),
        ]),
        &inputs(&[1]),
        a_rar_archive_inside_an_executable_and_its_member(),
    );

    assert!(!judgement.fails(), "{:?}", judgement.additions.failing);
    assert_eq!(judgement.additions.passing.len(), 3);
}

#[test]
fn a_rar_member_is_extra_content_only_below_a_link_that_verified_the_kind() {
    let refused: [(&[Link], &[u8], Extractor); 3] = [
        (
            &[(&[7], Extractor::Rar), (&[7, 8], Extractor::Rar)],
            &[7],
            Extractor::Rar,
        ),
        (
            &[
                (&[7], Extractor::RarExtraContent),
                (&[7, 8], Extractor::Zip),
            ],
            &[7, 8],
            Extractor::Zip,
        ),
        (
            &[(&[7], Extractor::Zip64Entries), (&[7, 8], Extractor::Rar)],
            &[7],
            Extractor::Zip64Entries,
        ),
    ];

    for (links, unverified, extractor) in refused {
        let judgement = judge(
            &KnownDifferences::default(),
            &additions(&rar_extra_content_admissions()),
            &proved_through(links),
            &inputs(&[1]),
            a_rar_archive_inside_an_executable_and_its_member(),
        );

        assert_eq!(
            judgement.additions.failing,
            [failing(
                detected_at(&[7, 8]),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(unverified.iter().map(|object| sha(*object)).collect()),
                    extractors: BTreeSet::from([extractor]),
                }
            )],
            "{links:?}"
        );
    }
}

#[test]
fn a_rar_member_below_a_link_another_cause_verified_is_not_rar_extra_content() {
    let admissions = format!(
        "{}\n{}",
        r#"{"kind":"object_only_in_debar","type":"CL_TYPE_RAR","container_type":"CL_TYPE_ZIP","cause":"The reference does not extract ZIP64 entries","verified_cause":"zip64-entry"}"#,
        rar_member_admission()
    );

    let judgement = judge(
        &KnownDifferences::default(),
        &additions(&admissions),
        &proved_through(&[(&[7], Extractor::Zip64Entries), (&[7, 8], Extractor::Rar)]),
        &inputs(&[1]),
        vec![
            only_in_debar_at(&[7], RAR_TYPE, "CL_TYPE_ZIP"),
            only_in_debar_at(&[7, 8], "CL_TYPE_TEXT_UTF16BE", RAR_TYPE),
            detected_at(&[7, 8]),
        ],
    );

    assert_eq!(
        judgement.additions.failing,
        [failing(
            detected_at(&[7, 8]),
            AdditionFailure::AdmittedCauseNotVerified {
                debar_path: ObjectPath(vec![sha(7), sha(8)]),
                extractors: BTreeSet::from([Extractor::Rar]),
            }
        )]
    );
}

#[test]
fn a_rar_member_the_extractor_found_as_extra_content_passes_on_its_own_link() {
    let member_of_the_input = || {
        vec![
            only_in_debar_at(&[8], "CL_TYPE_TEXT_UTF16BE", RAR_TYPE),
            detected_at(&[8]),
        ]
    };

    let verified = judge(
        &KnownDifferences::default(),
        &additions(&rar_extra_content_admissions()),
        &proved_through(&[(&[8], Extractor::RarExtraContent)]),
        &inputs(&[1]),
        member_of_the_input(),
    );
    assert!(!verified.fails(), "{:?}", verified.additions.failing);

    for extractor in [Extractor::Rar, Extractor::Zip64Entries, Extractor::Zip] {
        let unverified = judge(
            &KnownDifferences::default(),
            &additions(&rar_extra_content_admissions()),
            &proved_through(&[(&[8], extractor)]),
            &inputs(&[1]),
            member_of_the_input(),
        );
        assert_eq!(
            unverified.additions.failing,
            [failing(
                detected_at(&[8]),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(8)]),
                    extractors: BTreeSet::from([extractor]),
                }
            )],
            "{extractor:?}"
        );
    }

    let under_another_cause = judge(
        &KnownDifferences::default(),
        &additions(&format!(
            r#"{{"kind":"object_only_in_debar","container_type":"{RAR_TYPE}",{ZIP64_CAUSE},"verified_cause":"zip64-entry"}}"#
        )),
        &proved_through(&[(&[8], Extractor::RarExtraContent)]),
        &inputs(&[1]),
        member_of_the_input(),
    );
    assert!(under_another_cause.fails());
}

#[test]
fn the_committed_additions_admit_rar_archives_inside_executables_and_data_and_what_rar_archives_hold()
 {
    let committed =
        Additions::read(include_str!("../../debar-additions.jsonl").as_bytes()).unwrap();
    let admitted = [
        only_in_debar_at(&[7], RAR_TYPE, CARRIER_TYPE),
        only_in_debar_at(&[9], RAR_TYPE, "CL_TYPE_BINARY_DATA"),
        only_in_debar_at(&[7, 8], "CL_TYPE_TEXT_UTF16BE", RAR_TYPE),
    ];
    let not_listed = [
        only_in_debar_at(&[10], RAR_TYPE, "CL_TYPE_PDF"),
        only_in_debar_at(&[11], "CL_TYPE_TEXT_ASCII", "CL_TYPE_BINARY_DATA"),
    ];

    let judgement = judge(
        &KnownDifferences::default(),
        &committed,
        &Proofs::default(),
        &inputs(&[1]),
        admitted.iter().chain(&not_listed).cloned().collect(),
    );

    assert_eq!(
        judgement.additions.failing,
        not_listed.map(|difference| failing(difference, AdditionFailure::NotListed))
    );
    assert_eq!(judgement.additions.passing.len(), admitted.len());
}

const OBJECTS_THE_REFERENCE_DOES_NOT_SEARCH: [&str; 10] = [
    "CL_TYPE_ZIP",
    "CL_TYPE_GZ",
    "CL_TYPE_POSIX_TAR",
    "CL_TYPE_OLD_TAR",
    "CL_TYPE_CPIO_OLD",
    "CL_TYPE_OOXML_WORD",
    "CL_TYPE_OOXML_PPT",
    "CL_TYPE_OOXML_XL",
    "CL_TYPE_OOXML_HWP",
    "CL_TYPE_TNEF",
];

fn a_rar_archive_ending_a_zip_object_and_its_member() -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], RAR_TYPE, "CL_TYPE_ZIP"),
        only_in_debar_at(&[7, 8], "CL_TYPE_TEXT_UTF16BE", RAR_TYPE),
        detected_at(&[7, 8]),
    ]
}

#[test]
fn the_committed_additions_admit_a_rar_archive_ending_each_object_the_reference_does_not_search() {
    let committed =
        Additions::read(include_str!("../../debar-additions.jsonl").as_bytes()).unwrap();
    let admitted: Vec<Difference> = OBJECTS_THE_REFERENCE_DOES_NOT_SEARCH
        .iter()
        .enumerate()
        .map(|(position, container_type)| {
            only_in_debar_at(
                &[100 + u8::try_from(position).unwrap()],
                RAR_TYPE,
                container_type,
            )
        })
        .collect();
    let not_listed = [
        only_in_debar_at(&[120], RAR_TYPE, "CL_TYPE_PDF"),
        only_in_debar_at(&[121], RAR_TYPE, "CL_TYPE_MBR"),
        only_in_debar_at(&[122], RAR_TYPE, "CL_TYPE_PART_ANY"),
    ];

    let judgement = judge(
        &KnownDifferences::default(),
        &committed,
        &Proofs::default(),
        &inputs(&[1]),
        admitted.iter().chain(&not_listed).cloned().collect(),
    );

    assert_eq!(
        judgement.additions.failing,
        not_listed.map(|difference| failing(difference, AdditionFailure::NotListed))
    );
    assert_eq!(judgement.additions.passing.len(), admitted.len());
}

#[test]
fn a_file_in_a_rar_archive_ending_an_object_the_reference_does_not_search_passes_through_both_links_of_its_kind()
 {
    let committed =
        Additions::read(include_str!("../../debar-additions.jsonl").as_bytes()).unwrap();

    let judgement = judge(
        &KnownDifferences::default(),
        &committed,
        &proved_through(&[
            (&[7], Extractor::RarEndingAnUnsearchedObject),
            (&[7, 8], Extractor::Rar),
        ]),
        &inputs(&[1]),
        a_rar_archive_ending_a_zip_object_and_its_member(),
    );

    assert!(!judgement.fails(), "{:?}", judgement.additions.failing);
    assert_eq!(judgement.additions.passing.len(), 3);
}

#[test]
fn a_rar_archive_ending_an_object_the_reference_does_not_search_is_verified_only_by_the_extractor_that_requires_its_end_block_to_end_the_object()
 {
    let committed =
        Additions::read(include_str!("../../debar-additions.jsonl").as_bytes()).unwrap();

    for extractor in [
        Extractor::RarExtraContent,
        Extractor::Rar,
        Extractor::Zip,
        Extractor::Zip64Entries,
    ] {
        let judgement = judge(
            &KnownDifferences::default(),
            &committed,
            &proved_through(&[(&[7], extractor), (&[7, 8], Extractor::Rar)]),
            &inputs(&[1]),
            a_rar_archive_ending_a_zip_object_and_its_member(),
        );

        assert_eq!(
            judgement.additions.failing,
            [failing(
                detected_at(&[7, 8]),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(7)]),
                    extractors: BTreeSet::from([extractor]),
                }
            )],
            "{extractor:?}"
        );
    }
}

#[test]
fn a_rar_archive_found_only_by_the_extractor_that_requires_its_end_block_to_end_the_object_is_not_verified_inside_an_executable()
 {
    let committed =
        Additions::read(include_str!("../../debar-additions.jsonl").as_bytes()).unwrap();

    let judgement = judge(
        &KnownDifferences::default(),
        &committed,
        &proved_through(&[
            (&[7], Extractor::RarEndingAnUnsearchedObject),
            (&[7, 8], Extractor::Rar),
        ]),
        &inputs(&[1]),
        a_rar_archive_inside_an_executable_and_its_member(),
    );

    assert_eq!(
        judgement.additions.failing,
        [failing(
            detected_at(&[7, 8]),
            AdditionFailure::AdmittedCauseNotVerified {
                debar_path: ObjectPath(vec![sha(7)]),
                extractors: BTreeSet::from([Extractor::RarEndingAnUnsearchedObject]),
            }
        )]
    );
}

const MAIL_TYPE: &str = "CL_TYPE_MAIL";

fn mail_part_admission() -> &'static str {
    r#"{"kind":"object_only_in_debar","cause":"The reference scans only some of the parts of a mail message","verified_cause":"mail-part"}"#
}

fn with_the_mail_part_found(proofs: Proofs) -> Proofs {
    proofs.with_objects_found(BTreeSet::from([FoundObject {
        input: sha(1),
        debar_path: ObjectPath(vec![sha(7)]),
        extractor: Extractor::MailParts,
    }]))
}

fn a_mail_part_holding_an_archive_and_its_member() -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_ZIP", MAIL_TYPE),
        only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
        detected_at(&[7, 8]),
    ]
}

#[test]
fn an_object_below_an_admitted_mail_part_is_admitted_with_it_and_its_detection_passes_by_its_own_proof()
 {
    let judgement = judge(
        &KnownDifferences::default(),
        &additions(mail_part_admission()),
        &with_the_mail_part_found(proved_through(&[
            (&[7], Extractor::MailParts),
            (&[7, 8], Extractor::Zip),
        ])),
        &inputs(&[1]),
        a_mail_part_holding_an_archive_and_its_member(),
    );

    assert!(!judgement.fails(), "{:?}", judgement.additions.failing);
    assert_eq!(judgement.additions.passing.len(), 3);
}

#[test]
fn a_detection_below_a_mail_part_fails_while_nothing_proves_it() {
    let judgement = judge(
        &KnownDifferences::default(),
        &additions(mail_part_admission()),
        &with_the_mail_part_found(Proofs::default()),
        &inputs(&[1]),
        a_mail_part_holding_an_archive_and_its_member(),
    );

    assert_eq!(
        judgement.additions.failing,
        [failing(
            detected_at(&[7, 8]),
            AdditionFailure::NotConfirmed(Unconfirmed::NoProofScan)
        )]
    );
}

#[test]
fn an_object_the_mail_extractor_did_not_find_in_the_message_is_not_admitted_nor_is_what_it_holds() {
    let judgement = judge(
        &KnownDifferences::default(),
        &additions(mail_part_admission()),
        &proved_through(&[(&[7], Extractor::Zip), (&[7, 8], Extractor::Zip)]),
        &inputs(&[1]),
        a_mail_part_holding_an_archive_and_its_member(),
    );

    assert_eq!(
        judgement.additions.failing,
        [
            failing(
                only_in_debar_at(&[7], "CL_TYPE_ZIP", MAIL_TYPE),
                AdditionFailure::NotListed
            ),
            failing(
                only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
                AdditionFailure::NotListed
            ),
            failing(
                detected_at(&[7, 8]),
                AdditionFailure::NotUnderAnAdmittedKind
            ),
        ]
    );
}

fn found_in_mail(found: &[Link]) -> impl Fn(Proofs) -> Proofs {
    let found: BTreeSet<FoundObject> = found
        .iter()
        .map(|(path, extractor)| FoundObject {
            input: sha(1),
            debar_path: ObjectPath(path.iter().map(|object| sha(*object)).collect()),
            extractor: *extractor,
        })
        .collect();
    move |proofs| proofs.with_objects_found(found.clone())
}

#[test]
fn content_a_mail_reader_finds_beside_the_parts_is_admitted_and_its_detection_needs_its_own_proof()
{
    let content = || {
        vec![
            only_in_debar_at(&[7], "CL_TYPE_TEXT_ASCII", MAIL_TYPE),
            detected_at(&[7]),
        ]
    };
    let found = found_in_mail(&[(&[7], Extractor::MailContent)]);
    let judged = |proofs| {
        judge(
            &KnownDifferences::default(),
            &additions(mail_part_admission()),
            &found(proofs),
            &inputs(&[1]),
            content(),
        )
    };

    let proved = judged(proved_through(&[(&[7], Extractor::MailContent)]));
    assert!(!proved.fails(), "{:?}", proved.additions.failing);
    assert_eq!(
        judged(Proofs::default()).additions.failing,
        [failing(
            detected_at(&[7]),
            AdditionFailure::NotConfirmed(Unconfirmed::NoProofScan)
        )]
    );
}

#[test]
fn an_encoded_block_is_admitted_only_in_a_text_a_mail_reader_finds() {
    let judged = |found: &[Link]| {
        judge(
            &KnownDifferences::default(),
            &additions(mail_part_admission()),
            &found_in_mail(found)(proved_through(&[(&[7, 8], Extractor::EncodedBlocks)])),
            &inputs(&[1]),
            vec![
                only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_TEXT_ASCII"),
                detected_at(&[7, 8]),
            ],
        )
    };
    let block: Link = (&[7, 8], Extractor::EncodedBlocks);

    for reader in [Extractor::MailParts, Extractor::MailContent] {
        let admitted = judged(&[(&[7], reader), block]);
        assert!(!admitted.fails(), "{:?}", admitted.additions.failing);
    }
    for not_in_a_message in [
        vec![block],
        vec![(&[7][..], Extractor::Zip), block],
        vec![(&[9][..], Extractor::MailParts), block],
        vec![(&[7][..], Extractor::MailParts)],
        vec![
            (&[7][..], Extractor::MailParts),
            (&[7, 8][..], Extractor::Zip),
        ],
    ] {
        let refused = judged(&not_in_a_message);
        assert_eq!(
            refused.additions.failing,
            [
                failing(
                    only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_TEXT_ASCII"),
                    AdditionFailure::NotListed
                ),
                failing(
                    detected_at(&[7, 8]),
                    AdditionFailure::NotUnderAnAdmittedKind
                ),
            ]
        );
    }
}

#[test]
fn an_object_only_debar_reached_outside_a_mail_part_only_debar_reached_still_fails() {
    let beside_the_mail_part = only_in_debar_at(&[9, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP");
    let in_another_input = Difference {
        input: sha(2),
        ..only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP")
    };

    let judgement = judge(
        &KnownDifferences::default(),
        &additions(mail_part_admission()),
        &with_the_mail_part_found(Proofs::default()),
        &inputs(&[1, 2]),
        vec![
            only_in_debar_at(&[7], "CL_TYPE_ZIP", MAIL_TYPE),
            beside_the_mail_part.clone(),
            in_another_input.clone(),
        ],
    );

    assert_eq!(
        judgement.additions.failing,
        [
            failing(beside_the_mail_part, AdditionFailure::NotListed),
            failing(in_another_input, AdditionFailure::NotListed),
        ]
    );
}

#[test]
fn only_a_mail_part_admits_what_lies_below_it() {
    let below_an_attachment = only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP");

    let judgement = judge(
        &KnownDifferences::default(),
        &additions(
            r#"{"kind":"object_only_in_debar","container_type":"CL_TYPE_PDF","cause":"The reference does not extract a file attached inside a PDF","verified_cause":"pdf-attachment"}"#,
        ),
        &Proofs::default(),
        &inputs(&[1]),
        vec![
            only_in_debar_at(&[7], "CL_TYPE_ZIP", "CL_TYPE_PDF"),
            below_an_attachment.clone(),
        ],
    );

    assert_eq!(
        judgement.additions.failing,
        [failing(below_an_attachment, AdditionFailure::NotListed)]
    );
}

#[test]
fn a_rar_member_inside_a_mail_part_passes_when_a_rar_rule_covers_it_too() {
    let judgement = judge(
        &KnownDifferences::default(),
        &additions(&format!(
            "{}\n{}",
            mail_part_admission(),
            rar_member_admission()
        )),
        &with_the_mail_part_found(proved_through(&[
            (&[7], Extractor::MailParts),
            (&[7, 8], Extractor::Rar),
        ])),
        &inputs(&[1]),
        vec![
            only_in_debar_at(&[7], RAR_TYPE, MAIL_TYPE),
            only_in_debar_at(&[7, 8], "CL_TYPE_TEXT_UTF16BE", RAR_TYPE),
            detected_at(&[7, 8]),
        ],
    );

    assert!(!judgement.fails(), "{:?}", judgement.additions.failing);
}

fn an_archive_in_a_zip64_entry_of_an_archive_in_a_mail_part() -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_ZIP", MAIL_TYPE),
        only_in_debar_at(&[7, 8], "CL_TYPE_ZIP", "CL_TYPE_ZIP"),
        only_in_debar_at(&[7, 8, 9], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
        detected_at(&[7, 8, 9]),
    ]
}

fn refused_under_a_mail_and_a_zip64_rule_in_either_order(
    links: &[Link],
    mail_part: impl Fn(Proofs) -> Proofs,
) -> [Vec<FailingAddition>; 2] {
    let mail = mail_part_admission();
    let zip64 = format!(
        r#"{{"kind":"object_only_in_debar","container_type":"CL_TYPE_ZIP",{ZIP64_CAUSE},"verified_cause":"zip64-entry"}}"#
    );
    [format!("{mail}\n{zip64}"), format!("{zip64}\n{mail}")].map(|rules| {
        judge(
            &KnownDifferences::default(),
            &additions(&rules),
            &mail_part(proved_through(links)),
            &inputs(&[1]),
            an_archive_in_a_zip64_entry_of_an_archive_in_a_mail_part(),
        )
        .additions
        .failing
    })
}

#[test]
fn a_member_deep_inside_a_mail_part_passes_when_another_cause_is_verified_on_a_link_above_it_too() {
    let refused = refused_under_a_mail_and_a_zip64_rule_in_either_order(
        &[
            (&[7], Extractor::MailParts),
            (&[7, 8], Extractor::Zip64Entries),
            (&[7, 8, 9], Extractor::Zip),
        ],
        with_the_mail_part_found,
    );

    assert!(refused.iter().all(Vec::is_empty), "{refused:?}");
}

#[test]
fn a_member_below_a_link_only_another_cause_verified_is_not_inside_a_mail_part() {
    let refused = refused_under_a_mail_and_a_zip64_rule_in_either_order(
        &[
            (&[7], Extractor::Zip64Entries),
            (&[7, 8], Extractor::Zip64Entries),
            (&[7, 8, 9], Extractor::Zip),
        ],
        |proofs| proofs,
    );

    let not_found_in_the_message = || {
        vec![
            failing(
                only_in_debar_at(&[7], "CL_TYPE_ZIP", MAIL_TYPE),
                AdditionFailure::NotListed,
            ),
            failing(
                detected_at(&[7, 8, 9]),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(7)]),
                    extractors: BTreeSet::from([Extractor::Zip64Entries]),
                },
            ),
        ]
    };
    assert_eq!(
        refused,
        [not_found_in_the_message(), not_found_in_the_message()]
    );
}

#[test]
fn the_committed_additions_admit_the_parts_of_a_mail_message_and_what_they_hold() {
    let judgement = judge(
        &KnownDifferences::default(),
        &additions(include_str!("../../debar-additions.jsonl")),
        &with_the_mail_part_found(proved_through(&[
            (&[7], Extractor::MailParts),
            (&[7, 8], Extractor::Zip),
        ])),
        &inputs(&[1]),
        a_mail_part_holding_an_archive_and_its_member(),
    );

    assert!(!judgement.fails(), "{:?}", judgement.additions.failing);
}

#[test]
fn a_mail_part_is_admitted_whatever_the_type_of_its_container_and_only_where_the_mail_extractor_finds_it()
 {
    let types = [
        "CL_TYPE_MAIL",
        "CL_TYPE_TEXT_ASCII",
        "CL_TYPE_HTML",
        "CL_TYPE_BINARY_DATA",
    ];
    for container_type in types {
        let part = only_in_debar_at(&[7], "CL_TYPE_ZIP", container_type);
        let beside_it = only_in_debar_at(&[8], "CL_TYPE_ZIP", container_type);
        let judgement = judge(
            &KnownDifferences::default(),
            &additions(include_str!("../../debar-additions.jsonl")),
            &with_the_mail_part_found(Proofs::default()),
            &inputs(&[1]),
            vec![part, beside_it.clone()],
        );

        assert_eq!(
            judgement.additions.failing,
            [failing(beside_it, AdditionFailure::NotListed)],
            "{container_type}"
        );
        assert_eq!(judgement.additions.passing.len(), 1, "{container_type}");
    }
}

const OLE2_TYPE: &str = "CL_TYPE_MSOLE2";

fn ole2_part_admission() -> &'static str {
    r#"{"kind":"object_only_in_debar","container_type":"CL_TYPE_MSOLE2","cause":"The reference leaves some of the streams of an OLE2 document unscanned","verified_cause":"ole2-part"}"#
}

fn an_ole2_stream_holding_an_archive_and_its_member() -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_ZIP", OLE2_TYPE),
        only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
        detected_at(&[7]),
        detected_at(&[7, 8]),
    ]
}

fn judged(rules: &[&str], links: &[Link], differences: Vec<Difference>) -> Vec<FailingAddition> {
    let found = links
        .iter()
        .filter(|(_, extractor)| *extractor == Extractor::MailParts)
        .map(|(path, extractor)| FoundObject {
            input: sha(1),
            debar_path: ObjectPath(path.iter().map(|object| sha(*object)).collect()),
            extractor: *extractor,
        })
        .collect();
    judge(
        &KnownDifferences::default(),
        &additions(&rules.join("\n")),
        &proved_through(links).with_objects_found(found),
        &inputs(&[1]),
        differences,
    )
    .additions
    .failing
}

#[test]
fn what_an_admitted_ole2_part_holds_is_admitted_with_it_and_each_detection_passes_by_its_own_proof()
{
    let stream_alone = &an_ole2_stream_holding_an_archive_and_its_member()[..3];
    assert_eq!(
        judged(
            &[ole2_part_admission()],
            &[(&[7], Extractor::Ole2Parts)],
            stream_alone.to_vec(),
        ),
        []
    );

    let its_member = [0, 1, 3]
        .map(|at| an_ole2_stream_holding_an_archive_and_its_member()[at].clone())
        .to_vec();
    assert_eq!(
        judged(
            &[ole2_part_admission()],
            &[(&[7], Extractor::Ole2Parts), (&[7, 8], Extractor::Zip)],
            its_member,
        ),
        []
    );
}

#[test]
fn a_detection_in_an_ole2_part_fails_while_the_ole2_extractor_did_not_find_the_part() {
    let member_only = [0, 1, 3]
        .map(|at| an_ole2_stream_holding_an_archive_and_its_member()[at].clone())
        .to_vec();

    assert_eq!(
        judged(
            &[ole2_part_admission()],
            &[(&[7], Extractor::Zip), (&[7, 8], Extractor::Zip)],
            member_only,
        ),
        [failing(
            detected_at(&[7, 8]),
            AdditionFailure::AdmittedCauseNotVerified {
                debar_path: ObjectPath(vec![sha(7)]),
                extractors: BTreeSet::from([Extractor::Zip]),
            }
        )]
    );
}

const TNEF_TYPE: &str = "CL_TYPE_TNEF";
const HELP_FILE_TYPE: &str = "CL_TYPE_MSCHM";
const SZDD_TYPE: &str = "CL_TYPE_MSSZDD";
const ONENOTE_TYPE: &str = "CL_TYPE_ONENOTE";
const BINHEX_TYPE: &str = "CL_TYPE_BINHEX";
const SYMBIAN_TYPE: &str = "CL_TYPE_SIS";
const ACTIVE_MIME_TYPE: &str = "CL_TYPE_BINARY_DATA";
const FLASH_TYPE: &str = "CL_TYPE_SWF";
const INSTALL_SHIELD_TYPE: &str = "CL_TYPE_ISHIELD_MSI";
const BZIP2_TYPE: &str = "CL_TYPE_BZ";
const XZ_TYPE: &str = "CL_TYPE_XZ";
const NSIS_TYPE: &str = "CL_TYPE_NULSFT";
const CONTENT_ONLY_DEBAR_READS: [(&str, &str, Extractor, &str); 13] = [
    (
        TNEF_TYPE,
        "tnef-content",
        Extractor::TnefContent,
        include_str!("../../debar-additions.jsonl"),
    ),
    (
        HELP_FILE_TYPE,
        "help-file-part",
        Extractor::HelpFileParts,
        include_str!("../../debar-additions.jsonl"),
    ),
    (
        SZDD_TYPE,
        "szdd-content",
        Extractor::SzddContent,
        include_str!("../../debar-additions.jsonl"),
    ),
    (
        ONENOTE_TYPE,
        "onenote-content",
        Extractor::OneNoteContent,
        include_str!("../../debar-additions.jsonl"),
    ),
    (
        BZIP2_TYPE,
        "compressed-streams",
        Extractor::CompressedStreams,
        include_str!("../../debar-additions-compressed-streams.jsonl"),
    ),
    (
        XZ_TYPE,
        "compressed-streams",
        Extractor::CompressedStreams,
        include_str!("../../debar-additions-compressed-streams.jsonl"),
    ),
    (
        BINHEX_TYPE,
        "binhex-content",
        Extractor::BinHexContent,
        include_str!("../../debar-additions-binhex.jsonl"),
    ),
    (
        SYMBIAN_TYPE,
        "symbian-content",
        Extractor::SymbianContent,
        include_str!("../../debar-additions-symbian.jsonl"),
    ),
    (
        ACTIVE_MIME_TYPE,
        "active-mime-content",
        Extractor::ActiveMimeContent,
        include_str!("../../debar-additions-active-mime.jsonl"),
    ),
    (
        FLASH_TYPE,
        "flash-content",
        Extractor::FlashContent,
        include_str!("../../debar-additions-flash.jsonl"),
    ),
    (
        INSTALL_SHIELD_TYPE,
        "install-shield-content",
        Extractor::InstallShieldContent,
        include_str!("../../debar-additions-install-shield.jsonl"),
    ),
    (
        NSIS_TYPE,
        "nsis-file",
        Extractor::NsisFiles,
        include_str!("../../debar-additions-nsis.jsonl"),
    ),
    (
        NSIS_TYPE,
        "nsis-uninstaller",
        Extractor::NsisUninstallers,
        include_str!("../../debar-additions-nsis.jsonl"),
    ),
];
const ADDITIONS_OF_ONE_JOB: [(&str, &str); 5] = [
    (
        BINHEX_TYPE,
        include_str!("../../debar-additions-binhex.jsonl"),
    ),
    (
        SYMBIAN_TYPE,
        include_str!("../../debar-additions-symbian.jsonl"),
    ),
    (
        ACTIVE_MIME_TYPE,
        include_str!("../../debar-additions-active-mime.jsonl"),
    ),
    (
        FLASH_TYPE,
        include_str!("../../debar-additions-flash.jsonl"),
    ),
    (
        INSTALL_SHIELD_TYPE,
        include_str!("../../debar-additions-install-shield.jsonl"),
    ),
];

fn admission_of(container_type: &str, verified_cause: &str) -> String {
    format!(
        r#"{{"kind":"object_only_in_debar","container_type":"{container_type}","cause":"The reference leaves some of what the file holds unscanned","verified_cause":"{verified_cause}"}}"#
    )
}

fn an_archive_only_debar_reads_and_its_member(container_type: &str) -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_ZIP", container_type),
        only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
        detected_at(&[7]),
        detected_at(&[7, 8]),
    ]
}

#[test]
fn what_only_debar_reads_of_a_file_passes_with_what_it_holds_by_its_own_proof() {
    for (container_type, cause, extractor, committed) in CONTENT_ONLY_DEBAR_READS {
        let admission = admission_of(container_type, cause);
        for rules in [admission.as_str(), committed] {
            for [admitted, detected] in [[1, 2], [1, 3]] {
                let differences = an_archive_only_debar_reads_and_its_member(container_type);
                let links: &[Link] = &[(&[7], extractor), (&[7, 8], Extractor::Zip)];
                let proved = links.get(..detected - 1).unwrap();

                assert_eq!(
                    judged(
                        &[rules],
                        proved,
                        [0, admitted, detected]
                            .map(|at| differences[at].clone())
                            .to_vec(),
                    ),
                    [],
                    "{cause}"
                );
            }
        }
    }
}

#[test]
fn a_detection_in_what_only_debar_reads_fails_while_the_extractor_of_its_kind_did_not_find_it() {
    for (container_type, cause, its_own, _) in CONTENT_ONLY_DEBAR_READS {
        let differences = an_archive_only_debar_reads_and_its_member(container_type);
        for other in Extractor::ALL {
            if other == its_own {
                continue;
            }

            assert_eq!(
                judged(
                    &[&admission_of(container_type, cause)],
                    &[(&[7], other)],
                    differences[..3].to_vec(),
                ),
                [failing(
                    detected_at(&[7]),
                    AdditionFailure::AdmittedCauseNotVerified {
                        debar_path: ObjectPath(vec![sha(7)]),
                        extractors: BTreeSet::from([other]),
                    }
                )],
                "{cause} {other:?}"
            );
        }
    }
}

#[test]
fn an_object_of_a_kind_one_job_admits_fails_every_other_job() {
    for (container_type, _) in ADDITIONS_OF_ONE_JOB {
        let invented = only_in_debar_at(&[7], "CL_TYPE_BINARY_DATA", container_type);

        assert_eq!(
            judged(
                &[include_str!("../../debar-additions.jsonl")],
                &[(&[7], Extractor::Zip)],
                vec![invented.clone()],
            ),
            [failing(invented, AdditionFailure::NotListed)]
        );
    }
}

#[test]
fn what_only_debar_reads_of_a_file_is_admitted_in_no_container_of_another_type() {
    for (container_type, cause, extractor, _) in CONTENT_ONLY_DEBAR_READS {
        let elsewhere = an_archive_only_debar_reads_and_its_member("CL_TYPE_MSCAB");

        let failures = judged(
            &[&admission_of(container_type, cause)],
            &[(&[7], extractor), (&[7, 8], Extractor::Zip)],
            elsewhere,
        );

        assert_eq!(failures.len(), 4, "{cause}");
    }
}

#[test]
fn what_a_file_read_again_holds_passes_below_each_reading_of_it() {
    for (container_type, cause, extractor, _) in CONTENT_ONLY_DEBAR_READS {
        let differences = || {
            vec![
                only_in_debar_at(&[1], container_type, container_type),
                only_in_debar_at(&[1, 7], "CL_TYPE_ZIP", container_type),
                only_in_debar_at(&[1, 7, 7], "CL_TYPE_ZIP", "CL_TYPE_ZIP"),
                only_in_debar_at(&[1, 7, 7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
                detected_at(&[1, 7, 7, 8]),
            ]
        };
        let rules: &[&str] = &[&admission_of(container_type, cause)];

        assert_eq!(
            judged(
                rules,
                &[(&[1, 7], extractor), (&[1, 7, 7, 8], Extractor::Zip)],
                differences(),
            ),
            [],
            "{cause}"
        );
        assert_eq!(
            judged(
                rules,
                &[(&[1, 7], Extractor::Zip), (&[1, 7, 7, 8], Extractor::Zip)],
                differences(),
            )
            .len(),
            1,
            "{cause}"
        );
    }
}

#[test]
fn an_ole2_document_attached_to_a_mail_message_is_admitted_as_both_kinds_say() {
    let differences = || {
        vec![
            only_in_debar_at(&[7], OLE2_TYPE, MAIL_TYPE),
            only_in_debar_at(&[7, 8], "CL_TYPE_ZIP", OLE2_TYPE),
            only_in_debar_at(&[7, 8, 9], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
            detected_at(&[7, 8, 9]),
        ]
    };
    let links: &[Link] = &[
        (&[7], Extractor::MailParts),
        (&[7, 8], Extractor::Ole2Parts),
        (&[7, 8, 9], Extractor::Zip),
    ];

    for rules in [
        [mail_part_admission(), ole2_part_admission()],
        [ole2_part_admission(), mail_part_admission()],
    ] {
        assert_eq!(judged(&rules, links, differences()), [], "{rules:?}");
    }
}

#[test]
fn only_a_mail_part_is_admitted_without_naming_the_type_of_its_container_and_it_never_names_one() {
    for line in [
        r#"{"kind":"object_only_in_debar","container_type":"CL_TYPE_MAIL","cause":"A cause","verified_cause":"mail-part"}"#,
        r#"{"kind":"object_only_in_debar","container_type":7,"cause":"A cause","verified_cause":"mail-part"}"#,
    ] {
        assert!(Additions::read(line.as_bytes()).is_err(), "{line}");
    }
    for cause in [
        "zip64-entry",
        "pdf-attachment",
        "ole2-part",
        "help-file-part",
        "szdd-content",
        "onenote-content",
        "disk-image-file",
        "zip-content-before-damage",
        "arj-part",
        "lha-part",
        "egg-part",
        "alz-part",
        "xml-or-xar-part",
        "tnef-content",
        "zip-member-listed-behind-bytes",
        "compressed-streams",
        "active-mime-content",
        "flash-content",
        "rar-extra-content",
        "rar-ending-an-unsearched-object",
        "upx-lzma-image",
    ] {
        let line = format!(
            r#"{{"kind":"object_only_in_debar","cause":"A cause","verified_cause":"{cause}"}}"#
        );
        let refused = Additions::read(line.as_bytes()).unwrap_err().to_string();
        assert!(
            refused.contains("names the type of the container"),
            "{cause}: {refused}"
        );
    }
}

#[test]
fn an_object_another_rule_admits_is_no_mail_part_while_the_mail_extractor_did_not_find_it() {
    let zip64 = format!(
        r#"{{"kind":"object_only_in_debar","container_type":"{MAIL_TYPE}",{ZIP64_CAUSE},"verified_cause":"zip64-entry"}}"#
    );

    let failures = judged(
        &[&zip64, mail_part_admission()],
        &[(&[7], Extractor::Zip64Entries), (&[7, 8], Extractor::Zip)],
        a_mail_part_holding_an_archive_and_its_member(),
    );

    assert!(
        failures.contains(&failing(
            only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
            AdditionFailure::NotListed
        )),
        "{failures:?}"
    );
}

#[test]
fn every_rule_covering_an_object_admits_it_whichever_comes_first() {
    let zip64 = format!(
        r#"{{"kind":"object_only_in_debar","container_type":"CL_TYPE_ZIP",{ZIP64_CAUSE},"verified_cause":"zip64-entry"}}"#
    );
    let parts_of_a_zip = ole2_part_admission().replace(OLE2_TYPE, "CL_TYPE_ZIP");

    for rules in [
        [zip64.as_str(), parts_of_a_zip.as_str()],
        [parts_of_a_zip.as_str(), zip64.as_str()],
    ] {
        for extractor in [Extractor::Zip64Entries, Extractor::Ole2Parts] {
            let judgement = judge(
                &KnownDifferences::default(),
                &additions(&rules.join("\n")),
                &proved_through(&[(&[7], extractor)]),
                &inputs(&[1]),
                vec![
                    only_in_debar_at(&[7], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
                    detected_at(&[7]),
                ],
            );

            assert_eq!(judgement.additions.failing, [], "{extractor:?} {rules:?}");
            assert_eq!(judgement.additions.passing.len(), 2);
            assert_eq!(judgement.additions.rules_not_used.len(), 0);
        }
    }
}

#[test]
fn the_committed_additions_admit_the_parts_of_an_ole2_document_and_what_they_hold() {
    let member_only = [0, 1, 3]
        .map(|at| an_ole2_stream_holding_an_archive_and_its_member()[at].clone())
        .to_vec();

    assert_eq!(
        judged(
            &[include_str!("../../debar-additions.jsonl")],
            &[(&[7], Extractor::Ole2Parts), (&[7, 8], Extractor::Zip)],
            member_only,
        ),
        []
    );
}

const ZIP_TYPE: &str = "CL_TYPE_ZIP";

fn damaged_member_admission() -> &'static str {
    r#"{"kind":"object_only_in_debar","container_type":"CL_TYPE_ZIP","cause":"The reference drops what a ZIP member decodes to when its data is damaged","verified_cause":"zip-content-before-damage"}"#
}

fn a_damaged_member_holding_an_archive_and_its_member() -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_ZIP", ZIP_TYPE),
        only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
        detected_at(&[7]),
        detected_at(&[7, 8]),
    ]
}

#[test]
fn what_a_damaged_zip_member_held_admits_what_lies_in_it_and_each_detection_passes_by_its_own_proof()
 {
    let member_alone = &a_damaged_member_holding_an_archive_and_its_member()[..3];
    assert_eq!(
        judged(
            &[damaged_member_admission()],
            &[(&[7], Extractor::ZipContentBeforeDamage)],
            member_alone.to_vec(),
        ),
        []
    );

    let its_member = [0, 1, 3]
        .map(|at| a_damaged_member_holding_an_archive_and_its_member()[at].clone())
        .to_vec();
    assert_eq!(
        judged(
            &[damaged_member_admission()],
            &[
                (&[7], Extractor::ZipContentBeforeDamage),
                (&[7, 8], Extractor::Zip)
            ],
            its_member,
        ),
        []
    );
}

#[test]
fn a_detection_in_a_damaged_zip_member_fails_while_only_7_zip_found_what_it_held() {
    let member_only = [0, 1, 3]
        .map(|at| a_damaged_member_holding_an_archive_and_its_member()[at].clone())
        .to_vec();

    assert_eq!(
        judged(
            &[damaged_member_admission()],
            &[(&[7], Extractor::Zip), (&[7, 8], Extractor::Zip)],
            member_only,
        ),
        [failing(
            detected_at(&[7, 8]),
            AdditionFailure::AdmittedCauseNotVerified {
                debar_path: ObjectPath(vec![sha(7)]),
                extractors: BTreeSet::from([Extractor::Zip]),
            }
        )]
    );
}

#[test]
fn a_zip_attached_to_a_mail_message_is_admitted_as_both_kinds_say() {
    let differences = || {
        vec![
            only_in_debar_at(&[7], ZIP_TYPE, MAIL_TYPE),
            only_in_debar_at(&[7, 8], "CL_TYPE_ZIP", ZIP_TYPE),
            only_in_debar_at(&[7, 8, 9], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
            detected_at(&[7, 8, 9]),
        ]
    };
    let links: &[Link] = &[
        (&[7], Extractor::MailParts),
        (&[7, 8], Extractor::ZipContentBeforeDamage),
        (&[7, 8, 9], Extractor::Zip),
    ];

    for rules in [
        [mail_part_admission(), damaged_member_admission()],
        [damaged_member_admission(), mail_part_admission()],
    ] {
        assert_eq!(judged(&rules, links, differences()), [], "{rules:?}");
    }
}

#[test]
fn the_committed_additions_admit_what_a_damaged_zip_member_held_and_what_lies_in_it() {
    let member_only = [0, 1, 3]
        .map(|at| a_damaged_member_holding_an_archive_and_its_member()[at].clone())
        .to_vec();

    assert_eq!(
        judged(
            &[include_str!("../../debar-additions-zip-damage.jsonl")],
            &[
                (&[7], Extractor::ZipContentBeforeDamage),
                (&[7, 8], Extractor::Zip)
            ],
            member_only,
        ),
        []
    );
}

#[test]
fn an_object_only_debar_reached_in_a_zip_archive_fails_every_job_but_the_one_over_damaged_members()
{
    let invented = only_in_debar_at(&[7], "CL_TYPE_BINARY_DATA", ZIP_TYPE);

    assert_eq!(
        judged(
            &[include_str!("../../debar-additions.jsonl")],
            &[(&[7], Extractor::Zip)],
            vec![invented.clone()],
        ),
        [failing(invented.clone(), AdditionFailure::NotListed)]
    );
    assert_eq!(
        judged(
            &[include_str!("../../debar-additions-zip-damage.jsonl")],
            &[(&[7], Extractor::Zip)],
            vec![invented],
        ),
        []
    );
}

const LISTED_BEHIND_BYTES: &str = include_str!("../../debar-additions-zip-behind-bytes.jsonl");
const OTHER_BYTES_TYPE: &str = "CL_TYPE_BINARY_DATA";

fn a_listed_member_with_what_it_holds() -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_ZIP", OTHER_BYTES_TYPE),
        only_in_debar_at(&[7, 8], "CL_TYPE_ZIP", "CL_TYPE_ZIP"),
        only_in_debar_at(&[7, 8, 9], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
        detected_at(&[7]),
        detected_at(&[7, 8]),
        detected_at(&[7, 8, 9]),
    ]
}

#[test]
fn a_member_listed_behind_bytes_admits_what_it_holds_and_each_detection_passes_by_its_own_proof() {
    let member = Extractor::ZipMembersListedBehindBytes;
    let differences = a_listed_member_with_what_it_holds();
    let judged_as_far_as = |links: &[Link], detection: usize| {
        let objects_and_detection = [0, 1, 2, detection].map(|at| differences[at].clone());
        judged(
            &[LISTED_BEHIND_BYTES],
            links,
            objects_and_detection.to_vec(),
        )
    };
    let links: &[Link] = &[
        (&[7], member),
        (&[7, 8], Extractor::ZipMemberRecord),
        (&[7, 8, 9], Extractor::Zip),
    ];

    assert_eq!(judged_as_far_as(&links[..1], 3), []);
    assert_eq!(judged_as_far_as(&links[..2], 4), []);
    assert_eq!(judged_as_far_as(links, 5), []);
}

#[test]
fn a_detection_behind_bytes_fails_while_no_extractor_found_its_member_listed_there() {
    let differences = [0, 1, 4]
        .map(|at| a_listed_member_with_what_it_holds()[at].clone())
        .to_vec();

    for extractor in [Extractor::Zip, Extractor::ZipMemberRecord] {
        assert_eq!(
            judged(
                &[LISTED_BEHIND_BYTES],
                &[(&[7], extractor), (&[7, 8], Extractor::ZipMemberRecord)],
                differences.clone(),
            ),
            [failing(
                detected_at(&[7, 8]),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(7)]),
                    extractors: BTreeSet::from([extractor]),
                }
            )]
        );
    }
}

#[test]
fn a_member_listed_behind_bytes_is_admitted_only_by_the_job_that_asks_for_it() {
    let member = only_in_debar_at(&[7], "CL_TYPE_ZIP", OTHER_BYTES_TYPE);
    let links: &[Link] = &[(&[7], Extractor::ZipMembersListedBehindBytes)];

    assert_eq!(
        judged(
            &[include_str!("../../debar-additions.jsonl")],
            links,
            vec![member.clone()],
        ),
        [failing(member, AdditionFailure::NotListed)]
    );
    for (invented, container) in [
        ("CL_TYPE_HTML", OTHER_BYTES_TYPE),
        ("CL_TYPE_ZIP", "CL_TYPE_ZIP"),
    ] {
        let invented = only_in_debar_at(&[7], invented, container);
        assert_eq!(
            judged(&[LISTED_BEHIND_BYTES], links, vec![invented.clone()]),
            [failing(invented, AdditionFailure::NotListed)]
        );
    }
}

const READ_BY_PROGRAMS: &str = include_str!("../../debar-additions-zip-read-by-programs.jsonl");

fn packed_data_with_what_it_holds(container_type: &str) -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_ZIP", container_type),
        only_in_debar_at(&[7, 8], "CL_TYPE_ZIP", "CL_TYPE_ZIP"),
        only_in_debar_at(&[7, 8, 9], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
        detected_at(&[7]),
        detected_at(&[7, 8]),
        detected_at(&[7, 8, 9]),
    ]
}

#[test]
fn packed_data_a_program_extracts_admits_what_it_holds_and_each_detection_passes_by_its_own_proof()
{
    let links: &[Link] = &[
        (&[7], Extractor::ZipDataProgramsExtract),
        (&[7, 8], Extractor::ZipPackedData),
        (&[7, 8, 9], Extractor::Zip),
    ];

    for container_type in ["CL_TYPE_ZIP", OTHER_BYTES_TYPE] {
        let differences = packed_data_with_what_it_holds(container_type);
        for (links_proved, detection) in [(1, 3), (2, 4), (3, 5)] {
            assert_eq!(
                judged(
                    &[READ_BY_PROGRAMS],
                    &links[..links_proved],
                    [0, 1, 2, detection]
                        .map(|at| differences[at].clone())
                        .to_vec(),
                ),
                []
            );
        }
    }
}

#[test]
fn a_detection_in_packed_data_fails_while_no_program_was_shown_to_extract_it() {
    let differences = [0, 1, 4]
        .map(|at| packed_data_with_what_it_holds("CL_TYPE_ZIP")[at].clone())
        .to_vec();

    for extractor in [
        Extractor::Zip,
        Extractor::ZipPackedData,
        Extractor::ZipMembersListedBehindBytes,
    ] {
        assert_eq!(
            judged(
                &[READ_BY_PROGRAMS],
                &[(&[7], extractor), (&[7, 8], Extractor::ZipPackedData)],
                differences.clone(),
            ),
            [failing(
                detected_at(&[7, 8]),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(7)]),
                    extractors: BTreeSet::from([extractor]),
                }
            )]
        );
    }
}

#[test]
fn packed_data_a_program_extracts_is_admitted_only_by_the_job_that_asks_for_it() {
    let links: &[Link] = &[(&[7], Extractor::ZipDataProgramsExtract)];
    let packed = only_in_debar_at(&[7], "CL_TYPE_ZIP", "CL_TYPE_ZIP");

    for additions in [
        include_str!("../../debar-additions.jsonl"),
        LISTED_BEHIND_BYTES,
    ] {
        assert_eq!(
            judged(&[additions], links, vec![packed.clone()]),
            [failing(packed.clone(), AdditionFailure::NotListed)]
        );
    }
    for (invented, container) in [
        ("CL_TYPE_HTML", "CL_TYPE_ZIP"),
        ("CL_TYPE_ZIP", "CL_TYPE_MAIL"),
    ] {
        let invented = only_in_debar_at(&[7], invented, container);
        assert_eq!(
            judged(&[READ_BY_PROGRAMS], links, vec![invented.clone()]),
            [failing(invented, AdditionFailure::NotListed)]
        );
    }
}

#[test]
fn an_object_only_debar_reached_in_a_compressed_file_fails_every_job_but_the_one_over_later_streams()
 {
    for container_type in [BZIP2_TYPE, XZ_TYPE] {
        let invented = only_in_debar_at(&[7], "CL_TYPE_BINARY_DATA", container_type);
        let judged_by = |additions| {
            judged(
                &[additions],
                &[(&[7], Extractor::CompressedStreams)],
                vec![invented.clone()],
            )
        };

        assert_eq!(
            judged_by(include_str!("../../debar-additions.jsonl")),
            [failing(invented.clone(), AdditionFailure::NotListed)]
        );
        assert_eq!(
            judged_by(include_str!(
                "../../debar-additions-compressed-streams.jsonl"
            )),
            []
        );
    }
}

const PDF_TYPE: &str = "CL_TYPE_PDF";
const PDF_STREAM_ADDITIONS: [&str; 2] = [
    include_str!("../../debar-additions-pdf-streams.jsonl"),
    include_str!("../../debar-additions-pdf-objects-past-the-count.jsonl"),
];

fn a_pdf_stream_holding_an_archive_and_its_member() -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_ZIP", PDF_TYPE),
        only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
        detected_at(&[7]),
        detected_at(&[7, 8]),
    ]
}

#[test]
fn the_committed_additions_admit_a_stream_of_a_pdf_and_what_lies_in_it() {
    let member_only = [0, 1, 3]
        .map(|at| a_pdf_stream_holding_an_archive_and_its_member()[at].clone())
        .to_vec();

    for additions in PDF_STREAM_ADDITIONS {
        assert_eq!(
            judged(
                &[additions],
                &[(&[7], Extractor::PdfStreams), (&[7, 8], Extractor::Zip)],
                member_only.clone(),
            ),
            []
        );
    }
}

#[test]
fn a_detection_in_a_stream_of_a_pdf_fails_while_only_another_extractor_found_the_stream() {
    let member_only = [0, 1, 3]
        .map(|at| a_pdf_stream_holding_an_archive_and_its_member()[at].clone())
        .to_vec();

    for additions in PDF_STREAM_ADDITIONS {
        assert_eq!(
            judged(
                &[additions],
                &[(&[7], Extractor::Zip), (&[7, 8], Extractor::Zip)],
                member_only.clone(),
            ),
            [failing(
                detected_at(&[7, 8]),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(7)]),
                    extractors: BTreeSet::from([Extractor::Zip]),
                }
            )]
        );
    }
}

#[test]
fn an_object_only_debar_reached_in_a_pdf_fails_every_job_but_those_that_ask_for_its_streams() {
    let invented = only_in_debar_at(&[7], "CL_TYPE_BINARY_DATA", PDF_TYPE);

    assert_eq!(
        judged(
            &[include_str!("../../debar-additions.jsonl")],
            &[(&[7], Extractor::Zip)],
            vec![invented.clone()],
        ),
        [failing(invented, AdditionFailure::NotListed)]
    );
}

#[test]
fn an_object_only_debar_reached_in_an_nsis_installer_fails_every_job_but_the_one_over_them() {
    let invented = only_in_debar_at(&[7], "CL_TYPE_BINARY_DATA", NSIS_TYPE);

    assert_eq!(
        judged(
            &[include_str!("../../debar-additions.jsonl")],
            &[(&[7], Extractor::NsisFiles)],
            vec![invented.clone()],
        ),
        [failing(invented, AdditionFailure::NotListed)]
    );
}

#[test]
fn a_detection_in_an_nsis_installer_fails_while_a_program_was_only_found_to_hold_an_installer() {
    assert_eq!(
        judged(
            &[include_str!("../../debar-additions-nsis.jsonl")],
            &[(&[7], Extractor::NsisInstallers)],
            vec![
                only_in_debar_at(&[7], "CL_TYPE_NULSFT", NSIS_TYPE),
                detected_at(&[7]),
            ],
        ),
        [failing(
            detected_at(&[7]),
            AdditionFailure::AdmittedCauseNotVerified {
                debar_path: ObjectPath(vec![sha(7)]),
                extractors: BTreeSet::from([Extractor::NsisInstallers]),
            }
        )]
    );
}

#[test]
fn a_rule_that_admits_nothing_in_a_run_is_reported_and_one_that_admits_an_object_is_not() {
    let judgement = judge(
        &KnownDifferences::default(),
        &additions(&format!("{}\n{}", zip64_admission(), mail_part_admission())),
        &Proofs::default(),
        &inputs(&[1]),
        vec![only_in_debar_at(&[7], "CL_TYPE_HTML", "CL_TYPE_ZIP")],
    );

    let not_used: Vec<String> = judgement
        .additions
        .rules_not_used
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(not_used, [r#"{"kind":"object_only_in_debar"}"#]);
    assert!(!judgement.fails());
}

#[test]
fn an_admitted_object_that_names_an_input_is_admitted_on_that_input_and_no_other() {
    let object = |input| Difference {
        input: sha(input),
        ..only_in_debar_at(&[7], "CL_TYPE_HTML", "CL_TYPE_ZIP")
    };
    let line = format!(
        r#"{},{ZIP64_CAUSE},"verified_cause":"zip64-entry"}}"#,
        serde_json::to_string(&object(1))
            .unwrap()
            .strip_suffix('}')
            .unwrap()
    );
    let additions = additions(&line);

    let judgement = judge(
        &KnownDifferences::default(),
        &additions,
        &Proofs::default(),
        &inputs(&[1, 2]),
        vec![object(2), object(1)],
    );

    assert_eq!(additions.len(), 1);
    assert_eq!(
        judgement.additions.failing,
        [failing(object(2), AdditionFailure::NotListed)]
    );
    assert_eq!(judgement.additions.passing.len(), 1);
    assert_eq!(judgement.additions.rules_not_used.len(), 0);
}

#[test]
fn the_additions_count_their_rules_with_the_lines_that_name_an_input() {
    let additions = additions(&zip64_admission());

    assert_eq!(additions.len(), 1);
    assert!(!additions.is_empty());
}

const OLD_ARCHIVES: [(&str, Extractor); 4] = [
    ("CL_TYPE_ARJ", Extractor::ArjParts),
    ("CL_TYPE_LHA_LZH", Extractor::LhaParts),
    ("CL_TYPE_EGG", Extractor::EggParts),
    ("CL_TYPE_ALZ", Extractor::AlzParts),
];

fn an_archive_in_an_old_archive_and_its_member(old_archive: &str) -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_ZIP", old_archive),
        only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
        detected_at(&[7, 8]),
    ]
}

#[test]
fn the_committed_additions_admit_a_part_of_an_old_archive_and_what_lies_in_it() {
    for (old_archive, extractor) in OLD_ARCHIVES {
        assert_eq!(
            judged(
                &[include_str!("../../debar-additions-old-archives.jsonl")],
                &[(&[7], extractor), (&[7, 8], Extractor::Zip)],
                an_archive_in_an_old_archive_and_its_member(old_archive),
            ),
            [],
            "{old_archive}"
        );
    }
}

#[test]
fn a_detection_in_a_part_of_an_old_archive_fails_while_only_another_extractor_found_the_part() {
    let another = Extractor::Ole2Parts;
    for (old_archive, _) in OLD_ARCHIVES {
        assert_eq!(
            judged(
                &[include_str!("../../debar-additions-old-archives.jsonl")],
                &[(&[7], another), (&[7, 8], Extractor::Zip)],
                an_archive_in_an_old_archive_and_its_member(old_archive),
            ),
            [failing(
                detected_at(&[7, 8]),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(7)]),
                    extractors: BTreeSet::from([another]),
                }
            )],
            "{old_archive}"
        );
    }
}

#[test]
fn an_object_only_debar_reached_in_an_old_archive_fails_every_job_but_the_one_over_old_archives() {
    for (old_archive, extractor) in OLD_ARCHIVES {
        let invented = only_in_debar_at(&[7], "CL_TYPE_BINARY_DATA", old_archive);

        assert_eq!(
            judged(
                &[include_str!("../../debar-additions.jsonl")],
                &[(&[7], extractor)],
                vec![invented.clone()],
            ),
            [failing(invented, AdditionFailure::NotListed)]
        );
    }
}

fn judged_with_the_zip64_cause_too(
    links: &[Link],
    differences: Vec<Difference>,
) -> Vec<FailingAddition> {
    let zip64 = format!(
        r#"{{"kind":"object_only_in_debar","container_type":"CL_TYPE_ZIP",{ZIP64_CAUSE},"verified_cause":"zip64-entry"}}"#
    );
    judged(
        &[
            include_str!("../../debar-additions-old-archives.jsonl").trim_end(),
            &zip64,
        ],
        links,
        differences,
    )
}

#[test]
fn a_part_only_another_extractor_found_in_an_old_archive_whose_own_cause_is_another_fails() {
    let another = Extractor::Zip;
    for (old_archive, extractor) in OLD_ARCHIVES {
        let through = |part| {
            judged_with_the_zip64_cause_too(
                &[(&[7], Extractor::Zip64Entries), (&[7, 8], part)],
                vec![
                    only_in_debar_at(&[7], old_archive, "CL_TYPE_ZIP"),
                    only_in_debar_at(&[7, 8], "CL_TYPE_HTML", old_archive),
                    detected_at(&[7, 8]),
                ],
            )
        };

        assert_eq!(through(extractor), [], "{old_archive}");
        assert_eq!(
            through(another),
            [failing(
                detected_at(&[7, 8]),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(7), sha(8)]),
                    extractors: BTreeSet::from([another]),
                },
            )],
            "{old_archive}"
        );
    }
}

#[test]
fn a_member_whose_own_container_no_extractor_found_is_not_inside_a_part_of_an_old_archive() {
    for (old_archive, extractor) in OLD_ARCHIVES {
        let mut differences = an_archive_in_an_old_archive_and_its_member(old_archive);
        differences.truncate(2);
        differences.push(only_in_debar_at(&[7, 8, 9], "CL_TYPE_HTML", "CL_TYPE_ZIP"));
        differences.push(detected_at(&[7, 8, 9]));

        assert_ne!(
            judged_with_the_zip64_cause_too(
                &[(&[7], extractor), (&[7, 8, 9], Extractor::Zip)],
                differences,
            ),
            [],
            "{old_archive}"
        );
    }
}

const ISO_9660_TYPE: &str = "CL_TYPE_ISO9660";
const UDF_TYPE: &str = "CL_TYPE_UDF";

fn an_archive_in_a_disk_image_and_its_member(image: &str) -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_ZIP", image),
        only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_ZIP"),
        detected_at(&[7, 8]),
    ]
}

#[test]
fn the_committed_additions_admit_a_file_of_a_disk_image_and_what_lies_in_it() {
    for image in [ISO_9660_TYPE, UDF_TYPE] {
        assert_eq!(
            judged(
                &[include_str!("../../debar-additions-disk-images.jsonl")],
                &[(&[7], Extractor::DiskImageFiles), (&[7, 8], Extractor::Zip)],
                an_archive_in_a_disk_image_and_its_member(image),
            ),
            []
        );
    }
}

#[test]
fn a_detection_in_a_file_of_a_disk_image_fails_while_only_another_extractor_found_the_file() {
    assert_eq!(
        judged(
            &[include_str!("../../debar-additions-disk-images.jsonl")],
            &[(&[7], Extractor::Zip), (&[7, 8], Extractor::Zip)],
            an_archive_in_a_disk_image_and_its_member(ISO_9660_TYPE),
        ),
        [failing(
            detected_at(&[7, 8]),
            AdditionFailure::AdmittedCauseNotVerified {
                debar_path: ObjectPath(vec![sha(7)]),
                extractors: BTreeSet::from([Extractor::Zip]),
            }
        )]
    );
}

#[test]
fn an_object_only_debar_reached_in_a_disk_image_fails_every_job_but_the_one_over_disk_images() {
    for image in [ISO_9660_TYPE, UDF_TYPE] {
        let invented = only_in_debar_at(&[7], "CL_TYPE_BINARY_DATA", image);

        assert_eq!(
            judged(
                &[include_str!("../../debar-additions.jsonl")],
                &[(&[7], Extractor::DiskImageFiles)],
                vec![invented.clone()],
            ),
            [failing(invented, AdditionFailure::NotListed)]
        );
    }
}

const CONTAINERS_OF_XML_AND_XAR_PARTS: [&str; 4] = [
    "CL_TYPE_XML_WORD",
    "CL_TYPE_XML_XL",
    "CL_TYPE_XDP",
    "CL_TYPE_XAR",
];

fn a_part_of_a_document_or_an_archive(container: &str) -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_TEXT_ASCII", container),
        detected_at(&[7]),
    ]
}

#[test]
fn the_committed_additions_admit_a_part_of_an_xml_document_or_a_xar_archive() {
    for container in CONTAINERS_OF_XML_AND_XAR_PARTS {
        assert_eq!(
            judged(
                &[include_str!("../../debar-additions-xml-and-xar.jsonl")],
                &[(&[7], Extractor::XmlAndXarParts)],
                a_part_of_a_document_or_an_archive(container),
            ),
            []
        );
    }
}

#[test]
fn the_committed_additions_admit_what_a_part_of_an_xml_document_or_a_xar_archive_holds() {
    for container in CONTAINERS_OF_XML_AND_XAR_PARTS {
        assert_eq!(
            judged(
                &[include_str!("../../debar-additions-xml-and-xar.jsonl")],
                &[(&[7], Extractor::XmlAndXarParts), (&[7, 8], Extractor::Zip),],
                vec![
                    only_in_debar_at(&[7], "CL_TYPE_ZIP", container),
                    only_in_debar_at(&[7, 8], "CL_TYPE_TEXT_ASCII", "CL_TYPE_ZIP"),
                    detected_at(&[7, 8]),
                ],
            ),
            []
        );
    }
}

#[test]
fn a_detection_in_a_part_of_a_document_fails_while_only_another_extractor_found_the_part() {
    assert_eq!(
        judged(
            &[include_str!("../../debar-additions-xml-and-xar.jsonl")],
            &[(&[7], Extractor::Zip)],
            a_part_of_a_document_or_an_archive("CL_TYPE_XML_WORD"),
        ),
        [failing(
            detected_at(&[7]),
            AdditionFailure::AdmittedCauseNotVerified {
                debar_path: ObjectPath(vec![sha(7)]),
                extractors: BTreeSet::from([Extractor::Zip]),
            }
        )]
    );
}

#[test]
fn an_object_only_debar_reached_in_a_document_or_an_archive_fails_every_other_job() {
    for container in CONTAINERS_OF_XML_AND_XAR_PARTS {
        let invented = only_in_debar_at(&[7], "CL_TYPE_BINARY_DATA", container);

        assert_eq!(
            judged(
                &[include_str!("../../debar-additions.jsonl")],
                &[(&[7], Extractor::XmlAndXarParts)],
                vec![invented.clone()],
            ),
            [failing(invented, AdditionFailure::NotListed)]
        );
    }
}

const FORMATS_WITH_A_PROVED_END: [&str; 8] = [
    "CL_TYPE_ZIP",
    "CL_TYPE_7Z",
    "CL_TYPE_RAR",
    "CL_TYPE_ARJ",
    "CL_TYPE_MSOLE2",
    "CL_TYPE_PDF",
    "CL_TYPE_RTF",
    "CL_TYPE_SWF",
];

const OBJECTS_BEHIND_AN_END: &str = include_str!("../../debar-additions-behind-an-end.jsonl");

fn an_archive_behind_the_end_of(outer: &str) -> Vec<Difference> {
    vec![
        only_in_debar_at(&[7], "CL_TYPE_EGG", outer),
        only_in_debar_at(&[7, 8], "CL_TYPE_HTML", "CL_TYPE_EGG"),
        detected_at(&[7, 8]),
    ]
}

#[test]
fn the_committed_additions_admit_an_object_behind_an_end_and_what_it_holds() {
    for outer in FORMATS_WITH_A_PROVED_END {
        assert_eq!(
            judged(
                &[OBJECTS_BEHIND_AN_END],
                &[
                    (&[7], Extractor::ObjectsBehindAnEnd),
                    (&[7, 8], Extractor::EggParts),
                ],
                an_archive_behind_the_end_of(outer),
            ),
            [],
            "{outer}"
        );
    }
}

#[test]
fn a_detection_behind_an_end_fails_while_only_another_extractor_found_the_object() {
    let another = Extractor::Zip;
    for outer in FORMATS_WITH_A_PROVED_END {
        assert_eq!(
            judged(
                &[OBJECTS_BEHIND_AN_END],
                &[(&[7], another), (&[7, 8], Extractor::EggParts)],
                an_archive_behind_the_end_of(outer),
            ),
            [failing(
                detected_at(&[7, 8]),
                AdditionFailure::AdmittedCauseNotVerified {
                    debar_path: ObjectPath(vec![sha(7)]),
                    extractors: BTreeSet::from([another]),
                }
            )],
            "{outer}"
        );
    }
}

#[test]
fn an_object_behind_an_end_no_extractor_proves_is_not_admitted() {
    for outer in [
        "CL_TYPE_LHA_LZH",
        "CL_TYPE_EGG",
        "CL_TYPE_ALZ",
        "CL_TYPE_AUTOIT",
    ] {
        let invented = only_in_debar_at(&[7], "CL_TYPE_ZIP", outer);

        assert_eq!(
            judged(
                &[OBJECTS_BEHIND_AN_END],
                &[(&[7], Extractor::ObjectsBehindAnEnd)],
                vec![invented.clone()],
            ),
            [failing(invented, AdditionFailure::NotListed)],
            "{outer}"
        );
    }
}

#[test]
fn an_object_only_debar_reached_behind_an_end_fails_every_other_job() {
    for outer in ["CL_TYPE_7Z", "CL_TYPE_ARJ", "CL_TYPE_RTF", "CL_TYPE_SWF"] {
        let invented = only_in_debar_at(&[7], "CL_TYPE_EGG", outer);

        assert_eq!(
            judged(
                &[include_str!("../../debar-additions.jsonl")],
                &[(&[7], Extractor::ObjectsBehindAnEnd)],
                vec![invented.clone()],
            ),
            [failing(invented, AdditionFailure::NotListed)],
            "{outer}"
        );
    }
}

const FORGOTTEN_FIRST_PARTS: &str =
    include_str!("../../debar-additions-forgotten-first-parts.jsonl");

fn proved_in_every_copy(input: u8, signature: &str) -> (Confirmation, Proofs) {
    let confirmation = Confirmation::InEveryCopyWithSevenLaterFirstPartsLeft {
        object: sha(input),
        copies: vec![sha(98), sha(99)],
        first_part_ends_at: 4,
        second_part_starts_at: 44,
        later_occurrences: 8,
    };
    let proofs = [(
        detection(input, signature),
        Proof::Confirmed(confirmation.clone()),
    )]
    .into_iter()
    .collect();
    (confirmation, proofs)
}

#[test]
fn a_detection_whose_first_part_the_reference_forgets_passes_only_where_that_cause_is_admitted() {
    let added = || added_detection(1, "Body.Repeated");
    let (confirmation, proofs) = proved_in_every_copy(1, "Body.Repeated");
    let judged_by = |lines: &str| {
        judge(
            &KnownDifferences::default(),
            &additions(lines),
            &proofs,
            &inputs(&[1]),
            vec![added()],
        )
    };

    let admitted = judged_by(FORGOTTEN_FIRST_PARTS);
    assert!(!admitted.fails());
    assert_eq!(
        admitted.additions.passing,
        [PassingAddition {
            difference: added(),
            ground: PassingGround::ConfirmedByReference(confirmation.clone()),
        }]
    );
    assert_eq!(admitted.additions.rules_not_used.len(), 0);

    for lines in [
        include_str!("../../debar-additions.jsonl").to_owned(),
        decided_line(&added()),
    ] {
        assert_eq!(
            judged_by(&lines).additions.failing,
            [failing(
                added(),
                AdditionFailure::ForgottenFirstPartNotAdmitted(confirmation.clone())
            )]
        );
    }
}

#[test]
fn admitting_forgotten_first_parts_passes_no_detection_without_its_proof() {
    let not_reported = Unconfirmed::NotReportedInWholeInput {
        object: sha(1),
        reported: BTreeSet::new(),
    };
    let proofs = [(
        detection(1, "Body.Repeated"),
        Proof::NotConfirmed(not_reported.clone()),
    )]
    .into_iter()
    .collect();
    let judgement = judge(
        &KnownDifferences::default(),
        &additions(FORGOTTEN_FIRST_PARTS),
        &proofs,
        &inputs(&[1]),
        vec![added_detection(1, "Body.Repeated")],
    );

    assert_eq!(
        judgement.additions.failing,
        [failing(
            added_detection(1, "Body.Repeated"),
            AdditionFailure::NotConfirmed(not_reported)
        )]
    );
    assert_eq!(judgement.additions.rules_not_used.len(), 1);
}

#[test]
fn a_line_admits_forgotten_first_parts_with_its_cause_and_nothing_else() {
    for line in [
        r#"{"kind":"detection_only_in_debar","verified_cause":"forgotten-first-part"}"#,
        r#"{"kind":"detection_only_in_debar","cause":" ","verified_cause":"forgotten-first-part"}"#,
        r#"{"kind":"detection_only_in_debar","cause":"A defect","verified_cause":"mail-part"}"#,
        r#"{"kind":"detection_only_in_debar","signature":"Body.Repeated","cause":"A defect","verified_cause":"forgotten-first-part"}"#,
        r#"{"kind":"detection_of_another_class","cause":"A defect","verified_cause":"forgotten-first-part"}"#,
        r#"{"kind":"object_only_in_debar","container_type":"CL_TYPE_ZIP","cause":"A defect","verified_cause":"forgotten-first-part"}"#,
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
fn one_job_alone_admits_forgotten_first_parts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let admitting: Vec<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| {
            Path::new(name)
                .extension()
                .is_some_and(|kind| kind == "jsonl")
        })
        .filter(|name| {
            fs::read_to_string(root.join(name))
                .unwrap()
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .any(|line| line["verified_cause"] == "forgotten-first-part")
        })
        .collect();
    let jobs = include_str!("../../debar-comparisons.jsonl")
        .lines()
        .filter(|line| line.contains("debar-additions-forgotten-first-parts.jsonl"))
        .count();

    assert_eq!(admitting, ["debar-additions-forgotten-first-parts.jsonl"]);
    assert_eq!(jobs, 1);
}

const PROGRAMS_TURNED_OFF: &str = include_str!("../../debar-additions-programs-turned-off.jsonl");

#[test]
fn a_detection_of_a_program_another_turned_off_passes_only_where_that_cause_is_admitted() {
    let added = || added_detection(1, "Beside.Program");
    let confirmation = Confirmation::InWholeInputWithoutStartUpPrograms { object: sha(1) };
    let proofs = [(
        detection(1, "Beside.Program"),
        Proof::Confirmed(confirmation.clone()),
    )]
    .into_iter()
    .collect();
    let judged_by = |lines: &str, proofs: &Proofs| {
        judge(
            &KnownDifferences::default(),
            &additions(lines),
            proofs,
            &inputs(&[1]),
            vec![added()],
        )
    };

    let admitted = judged_by(PROGRAMS_TURNED_OFF, &proofs);
    assert!(!admitted.fails());
    assert_eq!(
        admitted.additions.passing,
        [PassingAddition {
            difference: added(),
            ground: PassingGround::ConfirmedByReference(confirmation.clone()),
        }]
    );
    assert_eq!(admitted.additions.rules_not_used.len(), 0);
    for lines in [
        include_str!("../../debar-additions.jsonl").to_owned(),
        FORGOTTEN_FIRST_PARTS.to_owned(),
        decided_line(&added()),
    ] {
        assert_eq!(
            judged_by(&lines, &proofs).additions.failing,
            [failing(
                added(),
                AdditionFailure::ProgramsTurnedOffNotAdmitted(confirmation.clone())
            )]
        );
    }

    let not_reported = Unconfirmed::NotReportedInWholeInput {
        object: sha(1),
        reported: BTreeSet::new(),
    };
    let unproved = [(
        detection(1, "Beside.Program"),
        Proof::NotConfirmed(not_reported.clone()),
    )]
    .into_iter()
    .collect();
    let refused = judged_by(PROGRAMS_TURNED_OFF, &unproved);
    assert_eq!(
        refused.additions.failing,
        [failing(
            added(),
            AdditionFailure::NotConfirmed(not_reported)
        )]
    );
    assert_eq!(refused.additions.rules_not_used.len(), 1);
}

const TYPES_NEVER_SCANNED: &str = include_str!("../../debar-additions-types-never-scanned.jsonl");

#[test]
fn a_detection_in_a_file_typed_as_never_scanned_passes_only_where_that_cause_is_admitted() {
    let added = || added_detection(1, "Win.Generic");
    let confirmation = Confirmation::ScannedAsData { object: sha(1) };
    let proofs = [(
        detection(1, "Win.Generic"),
        Proof::Confirmed(confirmation.clone()),
    )]
    .into_iter()
    .collect();
    let judged_by = |lines: &str| {
        judge(
            &KnownDifferences::default(),
            &additions(lines),
            &proofs,
            &inputs(&[1]),
            vec![added()],
        )
    };

    for lines in [
        TYPES_NEVER_SCANNED.to_owned(),
        format!("{FORGOTTEN_FIRST_PARTS}{TYPES_NEVER_SCANNED}"),
    ] {
        let admitted = judged_by(&lines);
        assert!(!admitted.fails());
        assert_eq!(
            admitted.additions.passing,
            [PassingAddition {
                difference: added(),
                ground: PassingGround::ConfirmedByReference(confirmation.clone()),
            }]
        );
        assert_eq!(
            admitted.additions.rules_not_used.len(),
            lines.lines().count() - 1
        );
    }
    for lines in [
        include_str!("../../debar-additions.jsonl").to_owned(),
        FORGOTTEN_FIRST_PARTS.to_owned(),
        decided_line(&added()),
    ] {
        assert_eq!(
            judged_by(&lines).additions.failing,
            [failing(
                added(),
                AdditionFailure::TypeNeverScannedNotAdmitted(confirmation.clone())
            )]
        );
    }
}

#[test]
fn admitting_types_never_scanned_passes_no_other_cause_and_nothing_without_its_proof() {
    let added = || added_detection(1, "Body.Repeated");
    let (forgotten, proofs) = proved_in_every_copy(1, "Body.Repeated");
    let not_reported = Unconfirmed::NotReportedInWholeInput {
        object: sha(1),
        reported: BTreeSet::new(),
    };
    let unproved = [(
        detection(1, "Body.Repeated"),
        Proof::NotConfirmed(not_reported.clone()),
    )]
    .into_iter()
    .collect();
    for (proofs, failure) in [
        (
            proofs,
            AdditionFailure::ForgottenFirstPartNotAdmitted(forgotten),
        ),
        (unproved, AdditionFailure::NotConfirmed(not_reported)),
    ] {
        let judgement = judge(
            &KnownDifferences::default(),
            &additions(TYPES_NEVER_SCANNED),
            &proofs,
            &inputs(&[1]),
            vec![added()],
        );
        assert_eq!(judgement.additions.failing, [failing(added(), failure)]);
        assert_eq!(judgement.additions.rules_not_used.len(), 1);
    }
}

#[test]
fn a_line_admits_types_never_scanned_with_its_cause_and_nothing_else() {
    assert_eq!(additions(TYPES_NEVER_SCANNED).len(), 1);
    assert!(!additions(TYPES_NEVER_SCANNED).is_empty());
    for line in [
        r#"{"kind":"detection_only_in_debar","verified_cause":"type-never-scanned"}"#,
        r#"{"kind":"detection_only_in_debar","cause":" ","verified_cause":"type-never-scanned"}"#,
        r#"{"kind":"detection_only_in_debar","signature":"Win.Generic","cause":"A defect","verified_cause":"type-never-scanned"}"#,
        r#"{"kind":"detection_only_in_debar","container_type":"CL_TYPE_ZIP","cause":"A defect","verified_cause":"type-never-scanned"}"#,
        r#"{"kind":"detection_of_another_class","cause":"A defect","verified_cause":"type-never-scanned"}"#,
        r#"{"kind":"object_only_in_debar","container_type":"CL_TYPE_ZIP","cause":"A defect","verified_cause":"type-never-scanned"}"#,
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
fn the_jobs_over_files_typed_as_never_scanned_alone_admit_them() {
    const THEIRS: &str = "debar-additions-types-never-scanned.jsonl";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let admitting: Vec<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| {
            Path::new(name)
                .extension()
                .is_some_and(|kind| kind == "jsonl")
        })
        .filter(|name| {
            fs::read_to_string(root.join(name))
                .unwrap()
                .contains("type-never-scanned")
        })
        .collect();
    let (theirs, others): (Vec<serde_json::Value>, Vec<serde_json::Value>) =
        include_str!("../../debar-comparisons.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .partition(|job: &serde_json::Value| job["additions"] == THEIRS);
    let judged: Vec<(&str, &str)> = theirs
        .iter()
        .map(|job| {
            (
                job["fixture-sets"].as_str().unwrap(),
                job["matching"].as_str().unwrap_or("every"),
            )
        })
        .collect();

    let in_the_nightly_run: Vec<&str> = include_str!("../../.github/workflows/live-databases.yml")
        .lines()
        .filter(|line| line.contains(THEIRS))
        .map(str::trim)
        .collect();

    assert_eq!(admitting, [THEIRS]);
    assert_eq!(
        in_the_nightly_run,
        [format!(
            "ADDITIONS={THEIRS} FIXTURE_SETS=types-never-scanned \\"
        )]
    );
    assert_eq!(
        judged,
        [
            ("types-never-scanned", "every"),
            ("types-never-scanned", "first")
        ]
    );
    assert!(!others.iter().any(|job| {
        job["fixture-sets"]
            .as_str()
            .is_some_and(|sets| sets.contains("types-never-scanned"))
            && !job["scan-options"]
                .as_str()
                .is_some_and(|options| options.contains("--raw-only"))
    }));
}
