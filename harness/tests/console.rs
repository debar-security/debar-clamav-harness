#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use harness::clean::judge_clean;
use harness::console::{print_failures, print_outcome};
use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::expectations::Expectations;
use harness::proof::Proofs;
use harness::ratchet::{Additions, KnownDifferences};
use harness::run::{ComparedInput, Judged, Outcome, judge};
use harness_report::{Limit, Sha256};

fn input(fill: u8, said: bool, left_to_the_run: &[Limit]) -> ComparedInput {
    ComparedInput {
        name: format!("input-{fill}"),
        input: Sha256::from_digest([fill; 32]),
        differences: Vec::new(),
        reference_detections: BTreeSet::new(),
        debar_detections: BTreeSet::new(),
        debar_said_which_limits_it_reached: said,
        limits_left_to_the_run: left_to_the_run.iter().copied().collect(),
    }
}

fn printed(compared: Vec<ComparedInput>) -> String {
    let outcome = judge(
        &KnownDifferences::default(),
        &Additions::default(),
        &Proofs::default(),
        compared,
    );
    let mut output = Vec::new();
    print_outcome(&outcome, &mut output).unwrap();
    String::from_utf8(output).unwrap()
}

#[test]
fn the_outcome_counts_the_debar_reports_that_did_not_say_which_limits_they_reached() {
    let text = printed(vec![
        input(1, false, &[]),
        input(2, true, &[]),
        input(3, false, &[]),
    ]);
    assert!(
        text.contains(
            "2 of 3 Debar reports did not say which limits their scans reached, so they were not judged on limits."
        ),
        "{text}"
    );
}

#[test]
fn the_outcome_lists_each_limit_left_to_the_run_with_its_inputs() {
    let text = printed(vec![
        input(1, true, &[Limit::Files, Limit::FileSize]),
        input(2, true, &[Limit::Files]),
    ]);
    assert!(
        text.contains("Limits Debar reached that this run leaves unjudged:"),
        "{text}"
    );
    assert!(text.contains("  file-size: input-1"), "{text}");
    assert!(text.contains("  files: input-1, input-2"), "{text}");
}

#[test]
fn the_outcome_says_nothing_of_limits_when_every_report_said_and_none_was_left_to_the_run() {
    let text = printed(vec![input(1, true, &[])]);
    assert!(!text.contains("limit"), "{text}");
}

#[test]
fn a_name_with_control_characters_is_printed_escaped() {
    let mut hostile = input(1, true, &[Limit::Files]);
    hostile.name = "evil\u{1b}[2J\nname".to_owned();
    let text = printed(vec![hostile]);
    assert!(text.contains(r"  files: evil\u{1b}[2J\nname"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
}

#[test]
fn a_plain_name_is_printed_as_it_is() {
    let mut plain = input(1, true, &[Limit::Files]);
    plain.name = r#"dir/it's "a" file\name.txt"#.to_owned();
    let text = printed(vec![plain]);
    assert!(
        text.contains(r#"  files: dir/it's "a" file\name.txt"#),
        "{text}"
    );
}

#[test]
fn a_difference_names_its_input_escaped() {
    let mut hostile = input(1, true, &[]);
    hostile.name = "evil\u{7}name".to_owned();
    hostile.differences = vec![harness::difference::Difference {
        input: hostile.input,
        kind: harness::difference::DifferenceKind::LimitOnlyInDebar {
            limit: Limit::ScanTime,
        },
    }];
    let text = printed(vec![hostile]);
    assert!(text.contains(r"  evil\u{7}name: "), "{text}");
    assert!(!text.contains('\u{7}'), "{text}");
}

#[test]
fn a_clean_file_run_prints_the_limits_without_failing_on_them() {
    let mut stopped = input(1, true, &[Limit::Files]);
    stopped.differences = vec![Difference {
        input: stopped.input,
        kind: DifferenceKind::LimitOnlyInDebar {
            limit: Limit::HeldBytes,
        },
    }];
    let compared = vec![stopped, input(2, false, &[])];
    let judgement = judge_clean(&compared);
    assert!(!judgement.fails());
    let outcome = Outcome {
        judged: Judged::CleanInputs(judgement),
        compared,
        built_inputs: None,
    };
    let mut output = Vec::new();
    print_outcome(&outcome, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();

    assert!(
        text.contains("Limits only Debar reached, not judged in a clean-file run:"),
        "{text}"
    );
    assert!(text.contains("  held-bytes: input-1"), "{text}");
    assert!(text.contains("  files: input-1"), "{text}");
    assert!(
        text.contains("1 of 2 Debar reports did not say which limits their scans reached"),
        "{text}"
    );
}

fn failures(outcome: &Outcome, expectations: &str) -> String {
    let compared = outcome.compared.iter().map(|input| input.input).collect();
    let unmet = Expectations::read(expectations.as_bytes())
        .unwrap()
        .check(&compared, &[]);
    let mut output = Vec::new();
    print_failures(outcome, &unmet, &mut output).unwrap();
    String::from_utf8(output).unwrap()
}

fn judged(known: &str, compared: Vec<ComparedInput>) -> Outcome {
    judge(
        &KnownDifferences::read(known.as_bytes()).unwrap(),
        &Additions::default(),
        &Proofs::default(),
        compared,
    )
}

fn missed(fill: u8, signature: &str) -> ComparedInput {
    let mut missed = input(fill, true, &[Limit::Files]);
    missed.differences = vec![Difference {
        input: missed.input,
        kind: DifferenceKind::LimitOnlyInDebar {
            limit: Limit::ScanTime,
        },
    }];
    signature.clone_into(&mut missed.name);
    missed
}

#[test]
fn the_failures_are_the_new_differences_without_the_known_ones_or_what_is_left_to_the_run() {
    let accepted = missed(1, "accepted");
    let line = serde_json::to_string(&accepted.differences[0]).unwrap();
    let known = format!(
        "{},\"gap\":\"accepted\"}}\n",
        line.strip_suffix('}').unwrap()
    );

    let text = failures(&judged(&known, vec![accepted, missed(2, "unexpected")]), "");

    assert!(text.contains("  unexpected: "), "{text}");
    assert!(!text.contains("accepted: "), "{text}");
    assert!(!text.contains("leaves unjudged"), "{text}");
}

#[test]
fn a_run_that_passes_has_no_failures_to_write() {
    let text = failures(&judged("", vec![input(1, false, &[Limit::Files])]), "");

    assert_eq!(text, "");
}

#[test]
fn the_failures_name_an_expectation_that_is_not_met() {
    let expectation = format!(
        "{{\"kind\":\"extra_content_refused\",\"input\":\"{}\"}}\n",
        Sha256::from_digest([9; 32])
    );

    let text = failures(&judged("", vec![input(1, true, &[])]), &expectation);

    assert!(text.contains("Expectations not met."), "{text}");
}

#[test]
fn the_failures_name_an_addition_that_fails_and_a_false_positive_on_a_clean_file() {
    let mut added = input(1, true, &[]);
    added.differences = vec![Difference {
        input: added.input,
        kind: DifferenceKind::DetectionOnlyInDebar {
            path: ObjectPath::default(),
            debar_path: ObjectPath::default(),
            signature: "Made.Up".to_owned(),
        },
    }];
    added.debar_detections = BTreeSet::from(["Made.Up".to_owned()]);
    let judgement = judge_clean(std::slice::from_ref(&added));
    let clean = Outcome {
        judged: Judged::CleanInputs(judgement),
        compared: vec![],
        built_inputs: None,
    };

    assert!(failures(&clean, "").contains("Made.Up"));
    assert!(failures(&judged("", vec![added]), "").contains("Made.Up"));
}
