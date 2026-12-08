#![allow(clippy::unwrap_used)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn debar_naming(test: &str, names: &[&str]) -> PathBuf {
    let checkout = std::env::temp_dir().join(format!(
        "harness-debar-limit-names-test-{}-{test}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&checkout);
    let source = checkout.join("crates/interfaces/src");
    fs::create_dir_all(&source).unwrap();
    let mut arms = String::new();
    for (index, name) in names.iter().enumerate() {
        writeln!(arms, "        Limit::Named{index} => \"{name}\",").unwrap();
    }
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
    assert!(message.contains("patience"), "{message}");
    assert!(!message.contains("scan-time"), "{message}");
}

#[test]
fn a_debar_whose_limit_names_cannot_be_found_is_refused() {
    let output = checked(&debar_naming("none", &[]));
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}
