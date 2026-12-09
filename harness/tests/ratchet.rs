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
        r#"{"kind":"limit_only_in_debar","limit":"damaged-structure","gap":"The input's damage is left to the run"}"#
            .as_bytes(),
    )
    .unwrap();
    let judgement = judge_known(
        &rule,
        &inputs(&[1, 2]),
        vec![
            limit_only_in_debar(1, Limit::DamagedStructure),
            limit_only_in_debar(2, Limit::Files),
        ],
    );
    assert_eq!(
        judgement.known,
        [limit_only_in_debar(1, Limit::DamagedStructure)]
    );
    assert_eq!(judgement.new, [limit_only_in_debar(2, Limit::Files)]);
}

#[test]
fn a_limit_line_without_an_input_is_refused_unless_its_limit_is_left_to_the_run_on_every_input() {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../../schema/report.schema.json")).unwrap();
    let names = schema["$defs"]["limits"]["items"]["enum"]
        .as_array()
        .unwrap();
    assert_ne!(*names, Vec::<serde_json::Value>::new());
    for name in names {
        let limit = Limit::named(name.as_str().unwrap()).unwrap();
        let wholesale = format!(r#"{{"kind":"limit_only_in_debar","limit":"{limit}"}}"#);
        let read = KnownDifferences::read(wholesale.as_bytes());
        if limit == Limit::DamagedStructure {
            assert!(read.is_ok(), "{limit}");
            continue;
        }
        assert!(
            matches!(
                &read,
                Err(DifferenceListError::Malformed { line: 1, reason })
                    if reason.contains("names the one input it covers")
            ),
            "{limit}"
        );
        let pinned = format!(
            r#"{{"input":"{}","kind":"limit_only_in_debar","limit":"{limit}"}}"#,
            "ab".repeat(32)
        );
        assert!(KnownDifferences::read(pinned.as_bytes()).is_ok(), "{limit}");
    }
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

const DEBAR_LISTS: [(&str, &str); 1] = [(
    "debar-known-differences.jsonl",
    include_str!("../../debar-known-differences.jsonl"),
)];

fn inputs_listed_with_undecoded_compression(text: &str) -> Vec<Sha256> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|line| {
            line.get("limit").and_then(serde_json::Value::as_str) == Some("undecoded-compression")
        })
        .map(|line| {
            line.get("input")
                .and_then(serde_json::Value::as_str)
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect()
}

fn on(input: Sha256, kind: DifferenceKind) -> Difference {
    Difference { input, kind }
}

#[test]
fn undecoded_compression_is_known_only_on_the_inputs_the_debar_lists_pin_it_to() {
    for (list, text) in DEBAR_LISTS {
        let known = KnownDifferences::read(text.as_bytes()).unwrap();
        let pinned = inputs_listed_with_undecoded_compression(text);
        assert!(!pinned.is_empty(), "{list}");
        let unlisted = sha(0xee);
        assert!(!pinned.contains(&unlisted), "{list}");
        let undecoded = DifferenceKind::LimitOnlyInDebar {
            limit: Limit::UndecodedCompression,
        };
        let held_bytes = DifferenceKind::LimitOnlyInDebar {
            limit: Limit::HeldBytes,
        };
        let compared: BTreeSet<Sha256> = pinned.iter().copied().chain([unlisted]).collect();
        let mut differences: Vec<Difference> = pinned
            .iter()
            .map(|input| on(*input, undecoded.clone()))
            .collect();
        differences.push(on(unlisted, undecoded.clone()));
        differences.push(on(pinned[0], held_bytes.clone()));

        let judgement = judge(
            &known,
            &Additions::default(),
            &Proofs::default(),
            &compared,
            differences,
        );

        assert_eq!(judgement.known.len(), pinned.len(), "{list}");
        assert_eq!(
            judgement.new,
            [on(unlisted, undecoded.clone()), on(pinned[0], held_bytes)],
            "{list}"
        );
        assert!(judgement.fails(), "{list}");
    }
}

#[test]
fn a_detection_in_a_file_debar_left_undecoded_still_fails_the_run() {
    for (list, text) in DEBAR_LISTS {
        let known = KnownDifferences::read(text.as_bytes()).unwrap();
        let input = inputs_listed_with_undecoded_compression(text)[0];
        let undecoded = on(
            input,
            DifferenceKind::LimitOnlyInDebar {
                limit: Limit::UndecodedCompression,
            },
        );
        let unextracted = on(
            input,
            DifferenceKind::ObjectOnlyInReference {
                path: ObjectPath(vec![sha(0xdd)]),
                file_type: Some("CL_TYPE_BINARY_DATA".to_owned()),
                detections: vec!["Test.InsideAnLzxFolder".to_owned()],
            },
        );
        let missed = on(
            input,
            DifferenceKind::DetectionOnlyInReference {
                path: ObjectPath(vec![]),
                signature: "Test.InsideAnLzxFolder".to_owned(),
            },
        );

        let judgement = judge(
            &known,
            &Additions::default(),
            &Proofs::default(),
            &BTreeSet::from([input]),
            vec![undecoded.clone(), unextracted.clone(), missed.clone()],
        );

        assert_eq!(judgement.known, [undecoded], "{list}");
        assert_eq!(judgement.new, [unextracted, missed], "{list}");
        assert!(judgement.fails(), "{list}");
    }
}
