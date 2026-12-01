#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "harness-compare-command-test-{}-{test}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        Self(directory)
    }

    fn report(&self, name: &str, limits: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(
            &path,
            format!(
                r#"{{"schema":1,"id":0,"parent":null,"depth":0,"type":null,"size":1,"sha256":"{}","detections":[],"limits":{limits},"verdict":"nothing_found","scanner":{{"name":"test","version":"0","databases":[]}}}}"#,
                "ab".repeat(32)
            ),
        )
        .unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn compare(scratch: &Scratch) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_harness"))
        .arg("compare")
        .arg("--reference")
        .arg(scratch.0.join("reference.jsonl"))
        .arg("--debar")
        .arg(scratch.0.join("debar.jsonl"))
        .output()
        .unwrap()
}

#[test]
fn the_compare_command_judges_a_debar_only_bound_as_a_difference() {
    let scratch = Scratch::new("debar-only");
    scratch.report("reference.jsonl", "[]");
    scratch.report("debar.jsonl", r#"["held-bytes"]"#);

    let outcome = compare(&scratch);

    assert_eq!(outcome.status.code(), Some(1), "{outcome:?}");
    assert!(
        String::from_utf8_lossy(&outcome.stdout)
            .contains(r#""kind":"limit_only_in_debar","limit":"held-bytes""#),
        "{outcome:?}"
    );
}

#[test]
fn the_compare_command_judges_as_a_run_without_limit_alerts_and_leaves_a_shared_limit_to_it() {
    let scratch = Scratch::new("shared");
    scratch.report("reference.jsonl", "[]");
    scratch.report("debar.jsonl", r#"["files"]"#);

    let outcome = compare(&scratch);

    assert_eq!(outcome.status.code(), Some(0), "{outcome:?}");
    let printed = String::from_utf8_lossy(&outcome.stdout);
    assert!(printed.contains("  files: "), "{outcome:?}");
    assert!(!printed.contains("limit_only_in_debar"), "{outcome:?}");
}
