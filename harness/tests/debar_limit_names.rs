#![allow(clippy::unwrap_used)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn debar_naming(test: &str, names: &[&str]) -> PathBuf {
    let mut arms = String::new();
    for (index, name) in names.iter().enumerate() {
        writeln!(arms, "        Limit::Named{index} => \"{name}\",").unwrap();
    }
    debar_with_arms(test, &arms)
}

fn debar_with_arms(test: &str, arms: &str) -> PathBuf {
    let checkout = std::env::temp_dir().join(format!(
        "harness-debar-limit-names-test-{}-{test}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&checkout);
    let source = checkout.join("crates/interfaces/src");
    fs::create_dir_all(&source).unwrap();
    fs::write(
        source.join("comparison_report.rs"),
        format!(
            "pub(crate) const fn limit_name(limit: Limit) -> &'static str {{\n    match limit {{\n{arms}    }}\n}}\n\nfn verdict_name() {{\n    \"not-a-limit\"\n}}\n"
        ),
    )
    .unwrap();
    checkout
}

fn checked(checkout: &Path) -> Output {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../check-debar-limit-names");
    Command::new("sh")
        .arg(script)
        .arg(checkout)
        .output()
        .unwrap()
}

#[test]
fn every_limit_name_debar_emits_that_the_schema_knows_passes() {
    let output = checked(&debar_naming(
        "known",
        &[
            "scan-time",
            "encrypted",
            "extra-depth",
            "regular-expression-steps",
        ],
    ));
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn a_limit_name_the_schema_does_not_know_is_refused_by_its_name() {
    let output = checked(&debar_naming("unknown", &["scan-time", "patience"]));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("unknown limit: patience"), "{message}");
    assert!(message.contains("schema/report.schema.json"), "{message}");
    assert!(!message.contains("scan-time"), "{message}");
}

#[test]
fn a_debar_whose_limit_names_cannot_be_found_is_refused() {
    let output = checked(&debar_naming("none", &[]));
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn a_name_rustfmt_wraps_onto_the_next_line_is_still_read() {
    let wrapped = debar_with_arms(
        "wrapped",
        "        Limit::ScanTime => \"scan-time\",\n        Limit::RegularExpressionInstructionsPerStep =>\n            \"patience\",\n",
    );
    let output = checked(&wrapped);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("patience"),
        "{output:?}"
    );
}

#[test]
fn an_arm_whose_name_cannot_be_read_is_refused() {
    let unreadable = debar_with_arms(
        "unreadable",
        "        Limit::ScanTime => \"scan-time\",\n        Limit::Encrypted => ENCRYPTED_NAME,\n",
    );
    assert_eq!(checked(&unreadable).status.code(), Some(2));
}

#[test]
fn a_name_with_characters_the_schema_never_uses_is_refused_by_its_name() {
    let output = checked(&debar_naming("characters", &["scan-time", "Scan Time"]));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Scan Time"),
        "{output:?}"
    );
}
