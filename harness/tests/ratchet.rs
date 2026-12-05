#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::proof::Proofs;
use harness::ratchet::{Additions, DifferenceListError, Judgement, KnownDifferences, judge};
use harness_report::{Limit, Sha256};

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

fn rules(lines: &str) -> KnownDifferences {
    KnownDifferences::read(lines.as_bytes()).unwrap()
}

#[test]
fn a_line_without_an_input_is_a_rule_covering_every_difference_with_its_fields() {
    let known = rules(r#"{"kind":"detection_only_in_reference","signature":"Eicar"}"#);

    let judgement = judge_known(
        &known,
        &inputs(&[1, 2]),
        vec![
            missed_detection(1, "Eicar"),
            missed_detection(1, "Eicar"),
            missed_detection(2, "Eicar"),
            missed_detection(2, "Other"),
        ],
    );

    assert_eq!(judgement.known.len(), 3);
    assert_eq!(judgement.new, [missed_detection(2, "Other")]);
    assert_eq!(judgement.rules_not_used, Vec::new());
}

#[test]
fn a_rule_that_covers_nothing_in_a_run_is_reported_without_failing() {
    let judgement = judge_known(
        &rules(r#"{"kind":"type_differs","debar":null}"#),
        &inputs(&[1]),
        vec![],
    );

    assert_eq!(judgement.rules_not_used.len(), 1);
    assert!(!judgement.fails());
}

#[test]
fn a_line_with_neither_an_input_nor_a_kind_is_malformed() {
    assert!(matches!(
        KnownDifferences::read(r#"{"signature":"Eicar"}"#.as_bytes()),
        Err(DifferenceListError::Malformed { line: 1, .. })
    ));
}

#[test]
fn the_gap_a_line_names_is_read_as_its_explanation_and_not_matched() {
    let known = rules(
        r#"{"kind":"detection_only_in_reference","signature":"Eicar","gap":"normalised text is not built yet"}"#,
    );

    let judgement = judge_known(&known, &inputs(&[1]), vec![missed_detection(1, "Eicar")]);

    assert_eq!(judgement.known.len(), 1);
    assert!(!judgement.fails());
}

#[test]
fn a_gap_that_is_not_text_is_malformed() {
    assert!(matches!(
        KnownDifferences::read(r#"{"kind":"type_differs","gap":3}"#.as_bytes()),
        Err(DifferenceListError::Malformed { line: 1, .. })
    ));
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

#[test]
fn a_known_difference_rule_can_name_a_limit() {
    let rule = KnownDifferences::read(
        r#"{"kind":"limit_only_in_debar","limit":"email-headers","gap":"Mail headers are capped differently"}"#
            .as_bytes(),
    )
    .unwrap();
    let judgement = judge_known(
        &rule,
        &inputs(&[1, 2]),
        vec![
            limit_only_in_debar(1, Limit::EmailHeaders),
            limit_only_in_debar(2, Limit::Files),
        ],
    );
    assert_eq!(
        judgement.known,
        [limit_only_in_debar(1, Limit::EmailHeaders)]
    );
    assert_eq!(judgement.new, [limit_only_in_debar(2, Limit::Files)]);
}

#[test]
fn a_limit_rule_without_a_limit_is_refused() {
    let read = KnownDifferences::read(r#"{"kind":"limit_only_in_debar"}"#.as_bytes());
    assert!(matches!(
        read,
        Err(DifferenceListError::Malformed { line: 1, .. })
    ));
}

#[test]
fn a_limit_rule_naming_an_unknown_limit_is_refused() {
    for line in [
        r#"{"kind":"limit_only_in_debar","limit":"patience"}"#,
        r#"{"kind":"limit_only_in_debar","limit":3}"#,
    ] {
        let read = KnownDifferences::read(line.as_bytes());
        assert!(
            matches!(read, Err(DifferenceListError::Malformed { line: 1, .. })),
            "{line}"
        );
    }
}

#[test]
fn every_undecoded_compression_limit_debar_names_is_counted_as_a_known_gap_in_both_lists() {
    for (list, text) in [
        (
            "debar-known-differences.jsonl",
            include_str!("../../debar-known-differences.jsonl"),
        ),
        (
            "debar-known-differences-first-match.jsonl",
            include_str!("../../debar-known-differences-first-match.jsonl"),
        ),
    ] {
        let judgement = judge_known(
            &KnownDifferences::read(text.as_bytes()).unwrap(),
            &inputs(&[1, 2]),
            vec![
                limit_only_in_debar(1, Limit::UndecodedCompression),
                limit_only_in_debar(2, Limit::UndecodedCompression),
            ],
        );
        assert_eq!(judgement.new, Vec::<Difference>::new(), "{list}");
        assert_eq!(judgement.known.len(), 2, "{list}");
        assert!(!judgement.fails(), "{list}");
    }
}
