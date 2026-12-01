#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use harness::console::print_outcome;
use harness::ratchet::KnownDifferences;
use harness::run::{ComparedInput, judge};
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
    let outcome = judge(&KnownDifferences::default(), compared);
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
        text.contains("Limits Debar reached that this run sets, not judged by limit:"),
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
