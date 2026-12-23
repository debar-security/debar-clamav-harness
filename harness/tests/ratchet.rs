#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::proof::Proofs;
use harness::ratchet::{Additions, DifferenceListError, Judgement, KnownDifferences, judge};
use harness_report::{Limit, Sha256, Verdict};

fn sha(fill: u8) -> Sha256 {
    Sha256::from_digest([fill; 32])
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

fn known(differences: &[Difference]) -> KnownDifferences {
    let text = differences
        .iter()
        .map(|difference| serde_json::to_string(difference).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    KnownDifferences::read(text.as_bytes()).unwrap()
}

fn judge_known(
    known: &KnownDifferences,
    inputs: &BTreeSet<Sha256>,
    differences: Vec<Difference>,
) -> Judgement {
    judge(
        known,
        &Additions::default(),
        &Proofs::default(),
        inputs,
        differences,
    )
}

fn inputs(fills: &[u8]) -> BTreeSet<Sha256> {
    fills.iter().map(|fill| sha(*fill)).collect()
}

#[test]
fn a_difference_on_the_known_list_does_not_fail_the_run() {
    let judgement = judge_known(
        &known(&[missed_detection(1, "Eicar")]),
        &inputs(&[1]),
        vec![missed_detection(1, "Eicar")],
    );

    assert_eq!(judgement.new, Vec::<Difference>::new());
    assert_eq!(judgement.known, [missed_detection(1, "Eicar")]);
    assert_eq!(judgement.no_longer_occurring, Vec::<Difference>::new());
    assert!(!judgement.fails());
}

#[test]
fn a_difference_missing_from_the_known_list_fails_the_run() {
    let judgement = judge_known(
        &known(&[]),
        &inputs(&[1]),
        vec![missed_detection(1, "Eicar")],
    );

    assert_eq!(judgement.new, [missed_detection(1, "Eicar")]);
    assert!(judgement.fails());
}

#[test]
fn a_known_difference_that_no_longer_occurs_is_reported_without_failing() {
    let judgement = judge_known(
        &known(&[missed_detection(1, "Eicar")]),
        &inputs(&[1]),
        vec![],
    );

    assert_eq!(
        judgement.no_longer_occurring,
        [missed_detection(1, "Eicar")]
    );
    assert!(!judgement.fails());
}

#[test]
fn known_differences_of_inputs_not_compared_are_left_alone() {
    let judgement = judge_known(
        &known(&[missed_detection(2, "Eicar")]),
        &inputs(&[1]),
        vec![],
    );

    assert_eq!(judgement.no_longer_occurring, Vec::<Difference>::new());
}

#[test]
fn each_known_entry_covers_one_occurrence() {
    let judgement = judge_known(
        &known(&[missed_detection(1, "Eicar")]),
        &inputs(&[1]),
        vec![missed_detection(1, "Eicar"), missed_detection(1, "Eicar")],
    );

    assert_eq!(judgement.known, [missed_detection(1, "Eicar")]);
    assert_eq!(judgement.new, [missed_detection(1, "Eicar")]);
}

#[test]
fn a_known_entry_must_match_the_difference_exactly() {
    let judgement = judge_known(
        &known(&[missed_detection(1, "Eicar")]),
        &inputs(&[1]),
        vec![missed_detection(1, "Eicar-Signature")],
    );

    assert_eq!(judgement.new, [missed_detection(1, "Eicar-Signature")]);
    assert_eq!(
        judgement.no_longer_occurring,
        [missed_detection(1, "Eicar")]
    );
}

#[test]
fn blank_lines_in_the_known_list_are_ignored() {
    let line = serde_json::to_string(&missed_detection(1, "Eicar")).unwrap();
    let list = KnownDifferences::read(format!("\n{line}\n\n").as_bytes()).unwrap();

    assert_eq!(list.len(), 1);
}

#[test]
fn a_malformed_line_in_the_known_list_is_named() {
    let line = serde_json::to_string(&missed_detection(1, "Eicar")).unwrap();
    let outcome = KnownDifferences::read(format!("{line}\nnot json\n").as_bytes());

    assert!(matches!(
        outcome,
        Err(DifferenceListError::Malformed { line: 2, .. })
    ));
}

fn refusal(line: &str) -> String {
    let refused = KnownDifferences::read(line.as_bytes()).unwrap_err();
    assert!(
        matches!(refused, DifferenceListError::Malformed { line: 1, .. }),
        "{line}: {refused}"
    );
    refused.to_string()
}

#[test]
fn a_known_difference_that_names_no_input_is_refused_whatever_it_names_besides() {
    for line in [
        r#"{"kind":"detection_only_in_reference"}"#,
        r#"{"kind":"detection_only_in_reference","path":[],"signature":"Eicar","gap":"not built"}"#,
        r#"{"kind":"verdict_differs","reference":"strong_indicator","debar":"nothing_found"}"#,
        r#"{"kind":"type_differs","debar":null}"#,
        r#"{"kind":"limit_only_in_debar","limit":"damaged-structure"}"#,
        r#"{"signature":"Eicar"}"#,
        r"{}",
    ] {
        assert!(refusal(line).contains("names the one input"), "{line}");
    }
    assert!(refusal(r#"{"input":null,"kind":"type_differs"}"#).contains("names the one input"));
}

#[test]
fn a_known_difference_that_names_an_input_and_not_all_it_excuses_is_refused() {
    let input = sha(1);
    for rest in [
        String::new(),
        r#","kind":"detection_only_in_reference""#.to_owned(),
        r#","kind":"detection_only_in_reference","path":[]"#.to_owned(),
        r#","kind":"detection_only_in_reference","signature":"Eicar""#.to_owned(),
        r#","kind":"verdict_differs","debar":"nothing_found""#.to_owned(),
        r#","kind":"object_only_in_reference","path":[]"#.to_owned(),
        r#","kind":"object_only_in_reference","path":[],"detections":[]"#.to_owned(),
        r#","kind":"type_differs","path":[],"debar":null"#.to_owned(),
        r#","kind":"limit_only_in_debar""#.to_owned(),
        r#","kind":"limit_only_in_debar","limit":"patience""#.to_owned(),
        r#","kind":"detection_only_in_reference","path":[],"signature":"Eicar","any_signature":true"#
            .to_owned(),
    ] {
        refusal(&format!(r#"{{"input":"{input}"{rest}}}"#));
    }
}

#[test]
fn a_verdict_that_names_no_detection_is_never_a_known_difference() {
    let line = serde_json::to_string(&on(
        sha(1),
        DifferenceKind::VerdictWithoutItsDetection {
            debar: Verdict::StrongIndicator,
        },
    ))
    .unwrap();

    assert!(refusal(&line).contains("contradicts itself"), "{line}");
}

#[test]
fn the_gap_a_line_names_is_read_as_its_explanation_and_not_matched() {
    let mut line = serde_json::to_value(missed_detection(1, "Eicar")).unwrap();
    line["gap"] = "normalised text is not built yet".into();
    let known = KnownDifferences::read(line.to_string().as_bytes()).unwrap();

    let judgement = judge_known(&known, &inputs(&[1]), vec![missed_detection(1, "Eicar")]);

    assert_eq!(judgement.known.len(), 1);
    assert!(!judgement.fails());
}

#[test]
fn a_gap_that_is_not_text_is_malformed() {
    let mut line = serde_json::to_value(missed_detection(1, "Eicar")).unwrap();
    line["gap"] = 3.into();

    assert!(refusal(&line.to_string()).contains("sentence of text"));
}

fn limit_only_in_debar(input: u8, limit: Limit) -> Difference {
    Difference {
        input: sha(input),
        kind: DifferenceKind::LimitOnlyInDebar { limit },
    }
}

#[test]
fn a_limit_only_debar_reached_is_judged_by_the_known_differences_not_as_an_addition() {
    let unknown = judge_known(
        &KnownDifferences::default(),
        &inputs(&[1]),
        vec![limit_only_in_debar(1, Limit::HeldBytes)],
    );
    assert_eq!(unknown.new, [limit_only_in_debar(1, Limit::HeldBytes)]);
    assert_eq!(unknown.additions.failing.len(), 0);
    assert!(unknown.fails());

    let listed = judge_known(
        &known(&[limit_only_in_debar(1, Limit::HeldBytes)]),
        &inputs(&[1]),
        vec![limit_only_in_debar(1, Limit::HeldBytes)],
    );
    assert_eq!(listed.new, Vec::<Difference>::new());
    assert_eq!(listed.known, [limit_only_in_debar(1, Limit::HeldBytes)]);
}

fn on(input: Sha256, kind: DifferenceKind) -> Difference {
    Difference { input, kind }
}

#[test]
fn a_limit_on_the_known_list_is_known_on_its_own_input_and_no_other() {
    let encrypted = |input| limit_only_in_debar(input, Limit::Encrypted);
    let held_bytes = limit_only_in_debar(1, Limit::HeldBytes);

    let judgement = judge_known(
        &known(&[encrypted(1)]),
        &inputs(&[1, 2]),
        vec![encrypted(2), encrypted(1), held_bytes.clone()],
    );

    assert_eq!(judgement.known, [encrypted(1)]);
    assert_eq!(judgement.new, [encrypted(2), held_bytes]);
    assert!(judgement.fails());
}

#[test]
fn a_detection_in_a_file_whose_limit_is_known_still_fails_the_run() {
    let encrypted = limit_only_in_debar(1, Limit::Encrypted);
    let unextracted = on(
        sha(1),
        DifferenceKind::ObjectOnlyInReference {
            path: ObjectPath(vec![sha(0xdd)]),
            file_type: Some("CL_TYPE_BINARY_DATA".to_owned()),
            detections: vec!["Test.InsideAnArchive".to_owned()],
        },
    );
    let missed = missed_detection(1, "Test.InsideAnArchive");

    let judgement = judge_known(
        &known(std::slice::from_ref(&encrypted)),
        &inputs(&[1]),
        vec![encrypted.clone(), unextracted.clone(), missed.clone()],
    );

    assert_eq!(judgement.known, [encrypted]);
    assert_eq!(judgement.new, [unextracted, missed]);
    assert!(judgement.fails());
}

#[test]
fn every_list_of_known_differences_here_is_read() {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let lists: Vec<PathBuf> = std::fs::read_dir(repository)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_stem().unwrap().to_str().unwrap();
            name.contains("known-differences") && path.extension() == Some("jsonl".as_ref())
        })
        .collect();
    assert_ne!(lists, Vec::<PathBuf>::new());
    for list in lists {
        let text = std::fs::read(&list).unwrap();
        let read = KnownDifferences::read(text.as_slice());
        assert!(read.is_ok(), "{}: {read:?}", list.display());
    }
}
