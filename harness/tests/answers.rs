#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

use harness::answers::{
    LONGEST_SCAN_WHOSE_ANSWER_IS_KEPT, is_whole, times_of_scans_run_one_after_another,
};
use harness::matching::Matching;
use harness::observer::{Observation, question_of};
use harness::question::Databases;

const IMAGE: &str =
    "reference@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const ANOTHER_IMAGE: &str =
    "reference@sha256:2222222222222222222222222222222222222222222222222222222222222222";

const SCAN: &str = r#"#!/bin/sh
set -eu
side="$1" input="$2" report="$3"
content="$(cat "$input")"
names= verdict=nothing_found hidden=
case "$content" in
    detected*) names='"Found"' ;;
esac
case "$side:$content" in
    reference:never-the-same*) names="\"Number.$(ls "$SEEN" | wc -l)\""; mktemp "$SEEN/unstable.XXXXXX" > /dev/null ;;
    reference:signed*) if [ "${EXPIRED:-}" ]; then names='"Found"'; fi ;;
    debar:lost-by-debar*) names= ;;
    debar:hiding*) hidden="within $content" ;;
    reference:lost-by-debar*) names='"Lost"' ;;
    debar:turned-off*) names='"Beside.Program"' ;;
    reference:turned-off*)
        if [ ! -e "$DATABASES/start-up.cbc" ]; then
            names='"Another.First","Beside.Program"'
            if [ "$FIRST" ]; then names='"Another.First"'; fi
        fi
        ;;
esac
if [ -n "$names" ]; then verdict=strong_indicator; fi
hash="$(sha256sum < "$input")"
printf '{"schema":1,"id":0,"parent":null,"depth":0,"type":null,"size":%s,"sha256":"%s","detections":[%s],"verdict":"%s","limits":[],"scanner":{"name":"%s","version":"1","databases":[]}}\n' \
    "$(stat -c %s "$input")" "${hash%% *}" "$names" "$verdict" "$side" > "$report"
if [ -n "$hidden" ]; then
    child="$(printf %s "$hidden" | sha256sum)"
    cp "$input" "$HARNESS_OBJECTS/${hash%% *}"
    printf %s "$hidden" > "$HARNESS_OBJECTS/${child%% *}"
    printf '{"schema":1,"id":1,"parent":0,"depth":1,"type":null,"size":%s,"sha256":"%s","detections":["Hidden"]}\n' \
        "${#hidden}" "${child%% *}" >> "$report"
fi
"#;

const DEBAR: &str = r#"#!/bin/sh
set -eu
echo "$(basename "$HARNESS_INPUT") $HARNESS_JUDGED_AT" >> "$SEEN/debar"
exec "$(dirname "$0")/scan" debar "$HARNESS_INPUT" "$HARNESS_REPORT"
"#;

const DOCKER: &str = r#"#!/bin/sh
set -eu
here="$(dirname "$0")"
case "$1" in
    create) echo databases; exit ;;
    cp) echo "${DATABASE:-official}" > "$3/main.cvd"; exit ;;
    run) ;;
    *) exit ;;
esac
echo container >> "$SEEN/containers"
while [ $# -gt 0 ]; do
    case "$1" in
        --entrypoint)
            case "$2" in
                *context-bound*) echo listed >> "$SEEN/lists"; echo "Bound.${LISTS_DIFFER:+$(wc -l < "$SEEN/lists")}" ;;
                *extract*) for unpacked; do :; done; mkdir -p "$extracted/${unpacked#/extracted/}"; touch "$extracted/${unpacked#/extracted/}/extraction.finished" ;;
            esac
            exit
            ;;
        --volume)
            volume="${2%:ro}"
            case "$volume" in
                *:/input) input="${volume%:/input}" ;;
                *:/var/lib/clamav) databases="${volume%:/var/lib/clamav}" ;;
                *:/reports) reports="${volume%:/reports}" ;;
                *:/extracted) extracted="${volume%:/extracted}" ;;
            esac
            shift
            ;;
        *"${UNREPORTED:-/none}") shift ;;
        --first-match) first=1 ;;
        /input/*)
            echo "${1#/input/}" >> "$SEEN/reference"
            DATABASES="${databases:-}" FIRST="${first:-}" "$here/scan" reference "$input/${1#/input/}" "$reports/${2#/reports/}"
            shift
            ;;
    esac
    shift
done
if [ "${UNREPORTED:-}" ]; then exit 1; fi
"#;

struct Scratch(PathBuf);

#[derive(Default)]
struct Asked {
    of_the_reference: Vec<String>,
    of_debar: Vec<String>,
    containers: usize,
    lists: usize,
}

impl Scratch {
    fn new(test: &str) -> Self {
        let directory =
            std::env::temp_dir().join(format!("harness-answers-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        for part in ["inputs", "bin", "seen"] {
            fs::create_dir_all(directory.join(part)).unwrap();
        }
        for (name, text) in [("scan", SCAN), ("debar", DEBAR), ("docker", DOCKER)] {
            let path = directory.join("bin").join(name);
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let scratch = Self(directory);
        scratch.input("clean", "nothing in it");
        scratch.input("found", "detected");
        scratch
    }

    fn input(&self, name: &str, content: &str) {
        fs::write(self.0.join("inputs").join(name), content).unwrap();
    }

    fn answers(&self) -> PathBuf {
        self.0.join("answers")
    }

    fn run_in(&self, image: &str, environment: &[(&str, &str)], more: &[&str]) -> (Output, Asked) {
        let bin = self.0.join("bin");
        let seen = self.0.join("seen");
        let _ = fs::remove_dir_all(&seen);
        fs::create_dir_all(&seen).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_harness"))
            .args(["run", "--observer-image", image, "--debar-command"])
            .arg(bin.join("debar"))
            .arg("--input")
            .arg(self.0.join("inputs"))
            .arg("--work-directory")
            .arg(self.0.join("work"))
            .args(more)
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .env("SEEN", &seen)
            .envs(environment.iter().copied())
            .output()
            .unwrap();
        let lines = |name: &str| -> Vec<String> {
            fs::read_to_string(seen.join(name))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        };
        let asked = Asked {
            of_the_reference: lines("reference"),
            of_debar: lines("debar"),
            containers: lines("containers").len(),
            lists: lines("lists").len(),
        };
        (output, asked)
    }

    fn run(&self, more: &[&str]) -> (Output, Asked) {
        self.run_in(IMAGE, &[], more)
    }

    fn write_answers(&self, more: &[&str]) -> (Output, Asked) {
        let answers = self.answers();
        let mut arguments = vec!["--write-answers", answers.to_str().unwrap()];
        arguments.extend(more);
        self.run(&arguments)
    }

    fn with_kept_answers(
        &self,
        image: &str,
        environment: &[(&str, &str)],
        more: &[&str],
    ) -> (Output, Asked) {
        let answers = self.answers();
        let mut arguments = vec!["--kept-answers", answers.to_str().unwrap()];
        arguments.extend(more);
        self.run_in(image, environment, &arguments)
    }

    fn change_the_answers(&self, change: impl Fn(&str) -> String) {
        for entry in fs::read_dir(self.answers()).unwrap() {
            let path = entry.unwrap().path();
            let changed = change(&fs::read_to_string(&path).unwrap());
            fs::write(&path, changed).unwrap();
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn the_scan_without_the_start_up_programs_goes_on_past_the_first_match() {
    let scratch = Scratch::new("without-start-up-programs");
    scratch.input("turned-off", "turned-off");
    let databases = scratch.0.join("databases");
    fs::create_dir_all(&databases).unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for name in ["start-up.cbc", "beside.ndb"] {
        fs::copy(
            fixtures
                .join("fixtures/start-up-program-databases")
                .join(name),
            databases.join(name),
        )
        .unwrap();
    }
    let additions = fixtures.join("debar-additions-programs-turned-off.jsonl");

    let (output, _) = scratch.run(&[
        "--databases",
        databases.to_str().unwrap(),
        "--additions",
        additions.to_str().unwrap(),
    ]);

    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
}

#[test]
fn an_input_the_reference_has_answered_starts_no_container_and_debar_scans_it_all_the_same() {
    for matching in ["every", "first"] {
        let scratch = Scratch::new(matching);
        scratch.input("lost", "lost-by-debar");
        let (before, _) = scratch.write_answers(&["--matching", matching]);

        let (after, asked) = scratch.with_kept_answers(IMAGE, &[], &["--matching", matching]);

        assert_eq!(asked.containers, 0);
        assert_eq!(asked.of_debar.len(), 3);
        assert_eq!(before.status.code(), Some(1), "{before:?}");
        assert_eq!(after.status.code(), Some(1), "{after:?}");
        assert_eq!(before.stdout, after.stdout);
    }
}

#[test]
fn only_an_input_whose_bytes_or_name_are_new_is_asked_about() {
    let scratch = Scratch::new("new-input");
    scratch.write_answers(&[]);
    scratch.input("found", "detected, and more");
    fs::copy(
        scratch.0.join("inputs/clean"),
        scratch.0.join("inputs/renamed"),
    )
    .unwrap();

    let (output, asked) = scratch.with_kept_answers(IMAGE, &[], &[]);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(asked.of_the_reference, ["found", "renamed"]);
    assert_eq!(asked.of_debar.len(), 3);
}

#[test]
fn another_image_database_way_to_match_or_scan_option_is_asked_about_every_input() {
    let scratch = Scratch::new("new-setting");
    scratch.write_answers(&[]);

    for (image, environment, more, times) in [
        (ANOTHER_IMAGE, None, vec![], 1),
        (IMAGE, Some(("DATABASE", "tomorrow's")), vec![], 1),
        (IMAGE, None, vec!["--matching", "first"], 2),
        (IMAGE, None, vec!["--scan-options", "--raw-only"], 1),
        (IMAGE, None, vec!["--scan-options", "--max-files 9"], 1),
        (IMAGE, None, vec!["--scan-options", "--max-files 8"], 1),
    ] {
        let environment: Vec<_> = environment.into_iter().collect();
        let (output, asked) = scratch.with_kept_answers(image, &environment, &more);

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(
            asked.of_the_reference,
            ["clean", "found"].repeat(times),
            "{image} {environment:?} {more:?}"
        );
    }
}

#[test]
fn every_part_of_what_the_observer_is_handed_is_part_of_the_question() {
    let scratch = Scratch::new("every-part");
    let file = |name: &str, content: &str| {
        let path = scratch.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    };
    file("one/main.cvd", "official");
    file("same-elsewhere/main.cvd", "official");
    file("renamed/mail.cvd", "official");
    file("other/main.cvd", "tomorrow's");
    let probe = file("probe", "a:1:Probe");
    let same_probe = file("same-probe", "a:1:Probe");
    let another_probe = file("another-probe", "b:1:Probe");
    let words = |text: &str| -> Vec<String> { text.split(' ').map(str::to_owned).collect() };
    let written = |image: &str,
                   databases: &str,
                   reports: &str,
                   matching,
                   words: &[String],
                   probe: Option<&Path>| {
        question_of(
            image,
            &Observation {
                reports: Path::new(reports),
                databases: &Databases::read(&scratch.0.join(databases)).unwrap(),
                matching,
                scan_words: words,
                trust_probe: probe,
            },
        )
        .unwrap()
        .written()
        .unwrap()
    };
    let every = Matching::EveryMatch;
    let limits = words("--max-files 9");
    let first = written(IMAGE, "one", "/a", every, &limits, Some(&probe));

    assert_eq!(
        first,
        written(
            IMAGE,
            "same-elsewhere",
            "/b",
            every,
            &limits,
            Some(&same_probe)
        )
    );
    assert!(first.contains(std::env::consts::ARCH));
    assert!(first.contains(r#""report_schema":1"#));
    for word in ["8g", "256", "LC_ALL=C", "/tmp:size=4g", "--disable-cache"] {
        assert!(first.contains(&format!(r#"{{"word":"{word}"}}"#)), "{word}");
    }
    for other in [
        written(ANOTHER_IMAGE, "one", "/a", every, &limits, Some(&probe)),
        written(IMAGE, "renamed", "/a", every, &limits, Some(&probe)),
        written(IMAGE, "other", "/a", every, &limits, Some(&probe)),
        written(
            IMAGE,
            "one",
            "/a",
            Matching::FirstMatch,
            &limits,
            Some(&probe),
        ),
        written(
            IMAGE,
            "one",
            "/a",
            every,
            &words("--max-files 8"),
            Some(&probe),
        ),
        written(IMAGE, "one", "/a", every, &[], Some(&probe)),
        written(IMAGE, "one", "/a", every, &limits, Some(&another_probe)),
        written(IMAGE, "one", "/a", every, &limits, None),
    ] {
        assert_ne!(first, other);
    }
}

#[test]
fn a_new_answer_is_scanned_for_twice_in_two_orders_and_kept_only_when_both_scans_agree() {
    let scratch = Scratch::new("twice");
    scratch.input("unstable", "never-the-same");

    let (output, asked) = scratch.write_answers(&[]);

    assert_eq!(
        asked.of_the_reference,
        ["clean", "found", "unstable", "unstable", "found", "clean"]
    );
    assert!(said(&output).contains("/input/unstable"), "{output:?}");
    let (_, asked) = scratch.with_kept_answers(IMAGE, &[], &[]);
    assert_eq!(asked.of_the_reference, ["unstable"]);
}

#[test]
fn an_answer_is_whole_only_when_a_scan_is_known_to_have_ended_well_within_its_time_limits() {
    let answered = |answer: &str, time| (answer.to_owned(), time);
    let short = Some(Duration::from_millis(5));
    let longest = Some(LONGEST_SCAN_WHOSE_ANSWER_IS_KEPT);
    let long = Some(LONGEST_SCAN_WHOSE_ANSWER_IS_KEPT + Duration::from_millis(1));

    assert_eq!(longest, Some(Duration::from_secs(10)));
    assert!(is_whole(&[answered("a", longest), answered("a", longest)]));

    assert!(is_whole(&[answered("a", long), answered("a", short)]));
    assert!(!is_whole(&[answered("a", short), answered("b", short)]));
    assert!(!is_whole(&[answered("a", long), answered("a", long)]));
    assert!(!is_whole(&[answered("a", None), answered("a", None)]));
    assert!(!is_whole(&[]));
}

#[test]
fn a_scan_took_the_time_since_the_one_before_it_ended() {
    let started = SystemTime::UNIX_EPOCH;
    let at = |seconds| Some(started + Duration::from_secs(seconds));

    assert_eq!(
        times_of_scans_run_one_after_another(started, &[at(9), at(10), None, at(12), at(11)]),
        [
            Some(Duration::from_secs(9)),
            Some(Duration::from_secs(1)),
            None,
            None,
            None
        ]
    );
}

#[test]
fn a_run_in_which_the_reference_failed_leaves_no_answer() {
    let scratch = Scratch::new("failed");
    let answers = scratch.answers();

    let (output, _) = scratch.run_in(
        IMAGE,
        &[("UNREPORTED", "/found")],
        &["--write-answers", answers.to_str().unwrap()],
    );

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(!answers.exists());
}

#[test]
fn a_run_that_uses_and_writes_answers_writes_the_kept_and_the_new_ones() {
    let scratch = Scratch::new("kept-and-new");
    scratch.write_answers(&[]);
    scratch.input("new", "detected as well");
    let together = scratch.0.join("together");

    let (_, asked) =
        scratch.with_kept_answers(IMAGE, &[], &["--write-answers", together.to_str().unwrap()]);
    assert_eq!(asked.of_the_reference, ["new", "new"]);

    let (_, asked) = scratch.run(&["--kept-answers", together.to_str().unwrap()]);
    assert_eq!(asked.containers, 0);
}

#[test]
fn a_run_that_cannot_write_its_answers_fails() {
    let scratch = Scratch::new("not-written");
    let under_a_file = scratch.0.join("inputs/clean/answers");

    let (output, _) = scratch.run(&["--write-answers", under_a_file.to_str().unwrap()]);

    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn the_list_of_signatures_bound_to_a_container_is_kept_by_the_same_rule_as_a_report() {
    let scratch = Scratch::new("lists");
    scratch.input("hiding", "hiding");

    let (output, asked) = scratch.write_answers(&[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(asked.lists, 2);
    let (_, asked) = scratch.with_kept_answers(IMAGE, &[], &[]);
    assert_eq!((asked.lists, asked.of_the_reference.len()), (0, 0));
    let (_, asked) = scratch.with_kept_answers(IMAGE, &[("DATABASE", "tomorrow's")], &[]);
    assert_eq!(asked.lists, 1);
    let again = ["--ask", "everything"];
    let (output, asked) = scratch.with_kept_answers(IMAGE, &[], &again);
    assert_eq!((output.status.code(), asked.lists), (Some(1), 1));

    scratch.change_the_answers(|text| text.replace("Bound", "Planted"));
    let (output, _) = scratch.with_kept_answers(IMAGE, &[], &again);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(said(&output).contains("answers otherwise on the databases"));
}

#[test]
fn a_list_of_signatures_bound_to_a_container_that_differs_the_second_time_is_not_kept() {
    let scratch = Scratch::new("lists-differ");
    scratch.input("hiding", "hiding");
    let answers = scratch.answers();

    let (output, _) = scratch.run_in(
        IMAGE,
        &[("LISTS_DIFFER", "yes")],
        &["--write-answers", answers.to_str().unwrap()],
    );

    assert!(
        said(&output).contains("on the databases is not kept"),
        "{output:?}"
    );
    let (_, asked) = scratch.with_kept_answers(IMAGE, &[], &[]);
    assert_eq!(asked.lists, 1);
}

#[test]
fn a_wrong_kept_answer_stops_the_run_that_asks_everything_again() {
    let scratch = Scratch::new("planted");
    scratch.write_answers(&[]);
    let again = ["--ask", "everything"];
    let (true_ones, asked) = scratch.with_kept_answers(IMAGE, &[], &again);
    assert_eq!(true_ones.status.code(), Some(0), "{true_ones:?}");
    assert_eq!(asked.of_the_reference, ["clean", "found"]);

    scratch.change_the_answers(|text| text.replace("Found", "Planted"));

    let (output, _) = scratch.with_kept_answers(IMAGE, &[], &again);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(said(&output).contains("answers otherwise on /input/found"));
}

#[test]
fn debar_judges_an_input_at_the_moment_the_reference_was_asked_about_it() {
    let scratch = Scratch::new("moment");
    scratch.write_answers(&["--asked-at", "1000"]);
    scratch.input("signed", "signed");

    let (_, asked) = scratch.with_kept_answers(IMAGE, &[], &["--asked-at", "2000"]);

    assert_eq!(asked.of_debar, ["clean 1000", "found 1000", "signed 2000"]);
}

#[test]
fn a_first_match_is_never_judged_beside_every_match_of_another_moment() {
    let scratch = Scratch::new("two-moments");
    let answers = scratch.answers();
    let first = scratch.0.join("first");
    scratch.write_answers(&["--asked-at", "1000", "--matching", "first"]);
    fs::rename(&answers, &first).unwrap();
    scratch.write_answers(&["--asked-at", "2000"]);
    for entry in fs::read_dir(&answers).unwrap() {
        let path = entry.unwrap().path();
        fs::copy(&path, first.join(path.file_name().unwrap())).unwrap();
    }

    let (output, asked) = scratch.run(&[
        "--kept-answers",
        first.to_str().unwrap(),
        "--matching",
        "first",
        "--asked-at",
        "3000",
    ]);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(asked.of_the_reference, ["clean", "found", "clean", "found"]);
    assert_eq!(asked.of_debar, ["clean 3000", "found 3000"]);
}

#[test]
fn kept_answers_that_are_damaged_answer_twice_or_answer_another_question_stop_the_run() {
    type Change = fn(&str) -> String;
    let changes: [(&str, Change, &str); 5] = [
        (
            "damaged",
            |text| text.replace("asked_at", "asked"),
            ":2: this is no kept answer",
        ),
        (
            "cut-short",
            |text| text.trim_end_matches(['}', '"', '\n']).to_owned(),
            ":3: this is no kept answer",
        ),
        ("empty", |_| String::new(), ":1: this is no kept answer"),
        (
            "twice",
            |text| format!("{text}{}\n", text.lines().last().unwrap()),
            "twice",
        ),
        (
            "another",
            |text| text.replacen("8g", "9g", 1),
            "another question",
        ),
    ];
    for (name, change, complaint) in changes {
        let scratch = Scratch::new(name);
        scratch.write_answers(&[]);
        scratch.change_the_answers(change);

        let (output, _) = scratch.with_kept_answers(IMAGE, &[], &[]);

        assert_eq!(output.status.code(), Some(2), "{name}: {output:?}");
        assert!(said(&output).contains(complaint), "{name}: {output:?}");
    }
}

#[test]
fn a_directory_of_kept_answers_that_is_not_there_stops_the_run() {
    let scratch = Scratch::new("not-there");

    let (output, _) = scratch.with_kept_answers(IMAGE, &[], &[]);

    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn an_image_not_named_by_its_digest_neither_uses_nor_leaves_an_answer() {
    let scratch = Scratch::new("by-tag");
    let answers = scratch.answers();
    let by_tag = "reference:latest";

    let (output, asked) =
        scratch.run_in(by_tag, &[], &["--write-answers", answers.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(asked.of_the_reference, ["clean", "found"]);
    assert_eq!(fs::read_dir(&answers).unwrap().count(), 0);

    let (_, asked) = scratch.with_kept_answers(by_tag, &[], &[]);
    assert_eq!(asked.of_the_reference, ["clean", "found"]);
}
