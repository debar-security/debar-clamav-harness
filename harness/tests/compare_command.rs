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

#[test]
fn the_compare_command_judges_every_limit_debar_names_as_no_run_set_one() {
    let scratch = Scratch::new("limits");
    let reference = scratch.report("reference.jsonl", "[]");
    let debar = scratch.report("debar.jsonl", r#"["files"]"#);

    let outcome = Command::new(env!("CARGO_BIN_EXE_harness"))
        .arg("compare")
        .arg("--reference")
        .arg(&reference)
        .arg("--debar")
        .arg(&debar)
        .output()
        .unwrap();

    assert_eq!(outcome.status.code(), Some(1), "{outcome:?}");
    assert!(
        String::from_utf8_lossy(&outcome.stdout)
            .contains(r#""kind":"limit_only_in_debar","limit":"files""#),
        "{outcome:?}"
    );
}
