#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

const SCAN: &str = r#"#!/bin/sh
set -eu
side="$1" input="$2" report="$3" type="${4:-null}"
content="$(cat "$input")"
names= verdict=nothing_found
case "$side:$content" in
    *:both*) names='"Both"' ;;
    reference:lost*) names='"Lost"' ;;
    debar:made-up*) names='"Made.Up"' ;;
    debar:recording*) names='"Held"' type='"CL_TYPE_IGNORED"' ;;
    reference:recording*) if [ "$type" = null ]; then type='"CL_TYPE_IGNORED"'; else names='"Held"'; fi ;;
esac
if [ -n "$names" ]; then verdict=strong_indicator; fi
hash="$(sha256sum < "$input")"
printf '{"schema":1,"id":0,"parent":null,"depth":0,"type":%s,"size":%s,"sha256":"%s","detections":[%s],"verdict":"%s","limits":[],"scanner":{"name":"%s","version":"1","databases":[]}}\n' \
    "$type" "$(stat -c %s "$input")" "${hash%% *}" "$names" "$verdict" "$side" > "$report"
"#;

const DOCKER: &str = r#"#!/bin/sh
set -eu
here="$(dirname "$0")"
type=null
given=" $* "
case "$1" in
    create) echo databases; exit ;;
    cp) touch "$3/main.cvd"; exit ;;
    run) ;;
    *) exit ;;
esac
while [ $# -gt 0 ]; do
    case "$1" in
        --entrypoint) exit ;;
        --volume)
            volume="${2%:ro}"
            case "$volume" in
                *:/input) input="${volume%:/input}" ;;
                *:/reports) reports="${volume%:/reports}" ;;
            esac
            shift
            ;;
        --input-type)
            for wanted in ${AS_DATA_WANTS}; do
                case "$given" in *" $wanted "*) ;; *) exit 1 ;; esac
            done
            case "$given" in *" --first-match "*) exit 1 ;; esac
            type="\"$2\"" && shift
            ;;
        *"${UNREPORTED}") shift ;;
        /input/*)
            "$here/scan" reference "$input/${1#/input/}" "$reports/${2#/reports/}" "$type"
            shift
            ;;
    esac
    shift
done
"#;

struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let directory =
            std::env::temp_dir().join(format!("harness-whole-run-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("inputs")).unwrap();
        fs::create_dir_all(directory.join("bin")).unwrap();
        for (name, text) in [("scan", SCAN), ("docker", DOCKER)] {
            let path = directory.join("bin").join(name);
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let scratch = Self(directory);
        for number in 0..30 {
            scratch.input(&format!("{number:02}"), &format!("clean {number}"));
        }
        scratch
    }

    fn input(&self, name: &str, content: &str) {
        fs::write(self.0.join("inputs").join(name), content).unwrap();
    }

    fn run(&self, at_once: &str, unreported: &str, more: &[&str]) -> (Output, Option<String>) {
        let failures = self.0.join("failures");
        let _ = fs::remove_file(&failures);
        let bin = self.0.join("bin");
        let output = Command::new(env!("CARGO_BIN_EXE_harness"))
            .args(["run", "--at-once", at_once, "--debar-command"])
            .arg(format!(
                r#"{}/scan debar "$HARNESS_INPUT" "$HARNESS_REPORT""#,
                bin.display()
            ))
            .arg("--input")
            .arg(self.0.join("inputs"))
            .arg("--work-directory")
            .arg(self.0.join("work"))
            .arg("--failures")
            .arg(&failures)
            .args(more)
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .env("UNREPORTED", unreported)
            .env(
                "AS_DATA_WANTS",
                "--alert-exceeds-max --max-files --max-scan-size --max-file-size --max-recursion --disable-cache",
            )
            .output()
            .unwrap();
        (output, fs::read_to_string(&failures).ok())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn said(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn a_run_compares_every_input_and_names_what_fails_whether_one_or_several_are_scanned_at_once() {
    let scratch = Scratch::new("every-input");
    scratch.input("07-lost", "lost");
    scratch.input("19-made-up", "made-up");
    scratch.input("23-both", "both");

    for (at_once, matching, new, lost) in [
        (
            "1",
            "every",
            2,
            "detection only in reference at top level: Lost",
        ),
        (
            "4",
            "every",
            2,
            "detection only in reference at top level: Lost",
        ),
        (
            "4",
            "first",
            1,
            "verdict differs: reference strong_indicator, Debar nothing_found",
        ),
    ] {
        let (output, failures) = scratch.run(at_once, "/none", &["--matching", matching]);

        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(
            said(&output).contains(&format!(
                "33 inputs compared: {new} new, 0 known, 0 no longer occurring; additions: 2 failing"
            )),
            "{output:?}"
        );
        let failures = failures.unwrap();
        assert!(failures.contains(&format!("07-lost: {lost}")));
        assert!(failures.contains("19-made-up: detection only in Debar at top level: Made.Up"));
        assert!(!failures.contains("23-both"));
    }
}

#[test]
fn a_run_with_nothing_to_report_passes_with_an_empty_file_of_failures() {
    let scratch = Scratch::new("passes");
    scratch.input("both", "both");

    let (output, failures) = scratch.run("4", "/none", &[]);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(said(&output).contains("31 inputs compared: 0 new"));
    assert_eq!(failures.as_deref(), Some(""));
}

#[test]
fn a_run_whose_only_failure_is_an_expectation_fails_and_writes_it_to_the_failures() {
    let scratch = Scratch::new("expectation");
    let expectations = scratch.0.join("expectations");
    fs::write(
        &expectations,
        format!(
            "{{\"kind\":\"extra_content_refused\",\"input\":\"{}\"}}\n",
            "ab".repeat(32)
        ),
    )
    .unwrap();

    let (output, failures) = scratch.run(
        "4",
        "/none",
        &["--expectations", expectations.to_str().unwrap()],
    );

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(failures.unwrap().contains("Expectations not met."));
}

#[test]
fn a_run_in_which_the_reference_leaves_an_input_out_is_no_comparison() {
    let scratch = Scratch::new("left-out");

    let (output, failures) = scratch.run("4", "/13", &[]);

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(failures, None);
}

#[test]
fn a_file_the_reference_never_scans_for_its_type_is_told_to_be_data_and_passes_where_admitted() {
    let scratch = Scratch::new("never-scanned");
    scratch.input("recording", "recording");
    let admitted = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../debar-additions-types-never-scanned.jsonl"
    );

    let (output, failures) = scratch.run("4", "/none", &["--additions", admitted]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(failures.as_deref(), Some(""));
    assert!(said(&output).contains("when told it is binary data"));

    let (output, failures) = scratch.run("4", "/none", &[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        failures
            .unwrap()
            .contains("no line of the additions admits a detection in an object of a type the reference never scans")
    );
}
