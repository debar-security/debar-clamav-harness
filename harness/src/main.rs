use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use harness::answers::{AnswerBook, Asking};
use harness::console::{print_failures, print_outcome, print_unmet_expectations};
use harness::coverage::{ResultsFile, tabulate};
use harness::debar_command::DebarCommand;
use harness::expectations::{Expectations, Unmet};
use harness::matching::Matching;
use harness::moment::Moment;
use harness::observer::Observer;
use harness::proof::Proofs;
use harness::ratchet::{Additions, KnownDifferences};
use harness::run::{
    CoverageSettings, Judging, Outcome, RunSettings, compare_reports, judge,
    lies_where_the_work_directory_setup_deletes, measure_coverage, run,
};
use harness::scan_options::ScanOptions;

const USAGE: &str = "usage:
  harness compare --reference REPORT --debar REPORT [--known-differences FILE]
                  [--additions FILE] [--reference-every-match REPORT]
  harness run --input FILE_OR_DIRECTORY --debar-command COMMAND
              [--known-differences FILE] [--additions FILE] [--observer-image IMAGE]
              [--expectations FILE]...
              [--databases DIRECTORY] [--work-directory DIRECTORY]
              [--manifest FILE] [--matching every|first] [--scan-options OPTIONS]
              [--judge differences|clean-inputs] [--failures FILE]
              [--at-once COUNT] [--kept-answers DIRECTORY]
              [--ask what-is-not-kept|everything] [--write-answers DIRECTORY]
              [--asked-at SECONDS]
  harness coverage --input DIRECTORY --debar-command COMMAND [--results FILE]
                   [--observer-image IMAGE] [--work-directory DIRECTORY]
                   [--container-label KEY=VALUE]

harness run scans every file of the input with the reference observer and with COMMAND,
which runs under sh -c with HARNESS_INPUT, HARNESS_REPORT, HARNESS_DATABASES,
HARNESS_MATCHING and HARNESS_JUDGED_AT (when the reference was asked about it, in
seconds since 1970) set, and
must write the report of HARNESS_INPUT to HARNESS_REPORT.
With --matching first the reference scans without all-match, so each scan stops at its
first strong detection, and scans again with it: Debar's detection must be one the
reference reports for the input with all-match, of a class the reference reported without
it. The default, every, scans with all-match only, and compares each object's detections as
a set. harness compare judges a report made without all-match that way when
--reference-every-match names the reference's report of the same input with all-match. It
takes no scan options, so it judges limits as a run that sets none and does not alert on
them: a held-bytes, decoded-script-size, undecoded-compression, not-built, encrypted,
decoder, decoded-folder-size, section-hash, executable-imports, rtf-object-data-depth, regular-expression,
waiting-candidates, signature-trust-memory, spill-space, program-work, program-time, program-state, program-buffers, type-finds,
type-finds-left-out, results, regenerated-reading-memory, solid-blocks-kept, picture, script, missing-volume, alternate-data-stream, service-data or extra-content limit Debar names, Debar-only bounds,
is a difference unless the reference's reports name it; damaged-structure, damage in the
input, and every other limit, one the reference shares, is printed as left to
the run. In a run with --alert-exceeds-max, a shared limit is
a difference unless the reference names it, gives its alert, or spent its one shared limit
alert on the input, and a limit the run sets is left to the run. With --manifest, the builder's
manifest of the inputs, it also counts how many inputs each scanner detected under the
signature the input was built for. --scan-options gives both scanners the same settings, as
one argument of space-separated words: --max-files N, --max-scan-size N, --max-file-size N
and --max-recursion N set a limit, each at most once (0 switches the first three off and
leaves the last at its default), --alert-exceeds-max
reports a limit reached as a detection, --unsigned-programs also runs the bytecode programs a
database directory holds as files of their own, and --raw-only scans raw-only: every parser and heuristic off, each
object typed and then matched once against the signatures for any type. The observer takes
them as they are, and COMMAND finds them in HARNESS_SCAN_OPTIONS.

A detection only Debar makes, an object only Debar reached, or a stronger verdict, is an
addition, never judged by the known differences, which refuse every addition kind. A detection
only Debar makes, with every match or without, passes when the reference makes it under the same
name on the same content (equal SHA-256) in its own run over the whole input, with every limit
raised and --alert-exceeds-max on; a proof scan that reports a limit reached proves nothing, and a
raw-only run, which cannot report one, proves nothing. Without all-match, a name the reference
did not report, or reported in another class, passes only that way. Otherwise, where that run
never reaches the object, it passes only under an admitted kind of object only Debar reached (a rule line of --additions naming
its container type, its cause and the cause an extractor verifies), and only when: an independent
extractor finds the object in the input, link by link from the input, and verifies the admitted
cause on each link Debar alone reached (the objects Debar's command wrote under HARNESS_OBJECTS,
named by their SHA-256, are only a cross-check); no ancestor the reference reached or an extractor
found is trusted by the reference scanning it alone with a trust probe; the run over the whole
input reaches the same content nowhere else without the detection, unless the signature is bound
to its container; and every scan alone that reaches the object makes the detection (every
ancestor shown to be in the input is scanned alone, and the object's own scan is skipped only for
a signature bound to its container). Otherwise it passes only by a person's decision on that one
detection, under an admitted kind, listed in --additions with its decision and evidence, and only
when the object's own container is the admitted object, found by extractors with the admitted
cause verified on every link to it, no extractor could open that container, every ancestor shown
to be in the input was probed untrusted and scanned alone, and nothing in the reference's runs
contradicted it. An extractor that opened the container (including one that refused every
member) and did not extract the object is evidence against the detection, which no decision
passes, and an extraction that did not finish stops the proof with an error. An object only
Debar reached passes when --additions admits its kind, and a stronger verdict when a passing
detection of its class on the same input explains it. harness compare makes no proof, so every
detection only Debar makes fails there, and no decision passes one: a decision passes only what a
proof run tried and could not check.

With --judge clean-inputs every input is known to be clean: the run fails on any detection
Debar reports for an input that the reference does not report anywhere in it, and on any
stronger verdict from Debar; nothing else is judged, and no proof, decision or known
difference passes one.

harness coverage scans every file of the input with both scanners, with all-match and the
default settings, and prints, per the reference's type of each file, how many files the
reference detects and of those how many Debar detects under a name the reference reports.
A file COMMAND fails on, does not finish within five minutes of wall-clock time, or reports
as other content, counts as one Debar failed to scan. A file the reference fails on, or on
which the observer reports nothing for five minutes, counts as one the reference failed to
scan, left out of the share; either way the measurement goes on.
With --results it also writes one JSON line per file as soon as the file is measured: its
kind, both scanners' names and, for a file on which Debar misses a name the reference
reports, the inferred reason. It exits 1 when Debar loaded other databases than the
reference on any file, since the table then does not compare like with like.
--container-label adds KEY=VALUE to every container it starts, beside the harness's own label,
so a run's containers can be found, removed and checked by it.

An --expectations FILE (repeatable) holds lines that fail the run whatever the known differences and additions say, each naming an input by its SHA-256: extra_content_required (an archive and its files, by their SHA-256) fails unless Debar reports each as an object the reference did not reach, directly under the input for the archive and under the archive for each file; extra_object_required (debar_path, the SHA-256 of every object on the path below the input, and detections) fails unless Debar reports the last object of the path, there and unreached by the reference, with each of the detections; and extra_content_refused fails if Debar reports any object the reference did not reach on that input. An input an expectation names that the run did not compare fails too.

--at-once COUNT runs that many scans at once, 1 unless given: of the reference's containers, each
of up to 2,000 inputs, then of COMMAND. It changes no result.

--kept-answers DIRECTORY holds answers of the reference from earlier runs: it is asked only
about an input, or under a setting, they do not answer. --ask everything asks it about every
input all the same, and stops the run when an answer is another than the one kept.
--write-answers DIRECTORY writes every answer the run used that is whole, each new one scanned
for twice. --asked-at SECONDS is the moment new answers are kept under and signatures judged at,
now unless given. An observer image not named by its digest neither uses nor leaves an answer.

--failures FILE also writes what fails the run, and nothing else, to FILE: an empty file when
the run passes.

Exit status: 0 when every difference is a known one and every addition passes, 1 when a new
difference or a failing addition (or, on clean inputs, a false positive) was found, 2 when the
comparison could not be made.";

const EXIT_NEW_DIFFERENCES: u8 = 1;
const EXIT_NOT_COMPARED: u8 = 2;
const DEFAULT_WORK_DIRECTORY_NAME: &str = "debar-clamav-harness";
const COVERAGE_TIME_LIMIT_PER_SAMPLE: Duration = Duration::from_secs(300);

enum Task {
    Compare {
        reference: PathBuf,
        reference_every_match: Option<PathBuf>,
        debar: PathBuf,
        known_differences: Option<PathBuf>,
        additions: Option<PathBuf>,
    },
    Run {
        input: PathBuf,
        debar_command: String,
        known_differences: Option<PathBuf>,
        additions: Option<PathBuf>,
        expectations: Vec<PathBuf>,
        observer_image: Option<String>,
        databases: Option<PathBuf>,
        work_directory: Option<PathBuf>,
        manifest: Option<PathBuf>,
        matching: Matching,
        scan_options: ScanOptions,
        judging: Judging,
        failures: Option<PathBuf>,
        at_once: NonZeroUsize,
        answers: Box<AnswerBook>,
    },
    Coverage {
        input: PathBuf,
        debar_command: String,
        observer_image: Option<String>,
        work_directory: Option<PathBuf>,
        results: Option<PathBuf>,
        container_label: Option<String>,
    },
}

fn main() -> ExitCode {
    match parse_task(std::env::args_os().skip(1).collect()).and_then(perform) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(EXIT_NEW_DIFFERENCES),
        Err(reason) => {
            eprintln!("harness: {reason}");
            ExitCode::from(EXIT_NOT_COMPARED)
        }
    }
}

fn perform(task: Task) -> Result<bool, String> {
    let outcome = match task {
        Task::Coverage {
            input,
            debar_command,
            observer_image,
            work_directory,
            results,
            container_label,
        } => {
            return perform_coverage(
                input,
                debar_command,
                observer_image,
                work_directory,
                results.as_deref(),
                container_label,
            );
        }
        Task::Compare {
            reference,
            reference_every_match,
            debar,
            known_differences,
            additions,
        } => {
            let known = read_known_differences(known_differences.as_deref())?;
            let additions = read_additions(additions.as_deref())?;
            let compared = compare_reports(
                debar.display().to_string(),
                &reference,
                reference_every_match.as_deref(),
                &debar,
                &ScanOptions::default(),
            )
            .map_err(|error| error.to_string())?;
            (
                judge(&known, &additions, &Proofs::default(), vec![compared]),
                Vec::new(),
            )
        }
        Task::Run {
            input,
            debar_command,
            known_differences,
            additions,
            expectations,
            observer_image,
            databases,
            work_directory,
            manifest,
            matching,
            scan_options,
            judging,
            failures,
            at_once,
            answers,
        } => {
            let settings = RunSettings {
                input,
                debar_command: DebarCommand::new(debar_command),
                observer: observer(observer_image)
                    .with_containers_at_once(at_once)
                    .with_answers(*answers),
                databases,
                matching,
                scan_options,
                known_differences: read_known_differences(known_differences.as_deref())?,
                additions: read_additions(additions.as_deref())?,
                judging,
                work_directory: work_directory_or_default(work_directory),
                manifest,
                at_once,
            };
            let outcome = run(&settings).map_err(|error| error.to_string())?;
            let unmet = unmet_expectations(&expectations, &outcome)?;
            if let Some(path) = failures {
                write_failures(&path, &outcome, &unmet)
                    .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
            }
            (outcome, unmet)
        }
    };
    let (outcome, unmet) = outcome;
    print_outcome(&outcome, &mut io::stdout().lock()).map_err(|error| error.to_string())?;
    print_unmet_expectations(&outcome, &unmet, &mut io::stdout().lock())
        .map_err(|error| error.to_string())?;
    Ok(!outcome.fails() && unmet.is_empty())
}

fn write_failures(path: &Path, outcome: &Outcome, unmet: &[Unmet]) -> io::Result<()> {
    let mut file = BufWriter::new(File::create(path)?);
    print_failures(outcome, unmet, &mut file)?;
    file.flush()
}

fn observer(image: Option<String>) -> Observer {
    image.map_or_else(Observer::pinned, |image| Observer::new(&image))
}

fn work_directory_or_default(work_directory: Option<PathBuf>) -> PathBuf {
    work_directory.unwrap_or_else(|| std::env::temp_dir().join(DEFAULT_WORK_DIRECTORY_NAME))
}

fn read_known_differences(path: Option<&Path>) -> Result<KnownDifferences, String> {
    let Some(path) = path else {
        return Ok(KnownDifferences::default());
    };
    let file =
        File::open(path).map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    KnownDifferences::read(BufReader::new(file))
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn read_additions(path: Option<&Path>) -> Result<Additions, String> {
    let Some(path) = path else {
        return Ok(Additions::default());
    };
    let file =
        File::open(path).map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    Additions::read(BufReader::new(file)).map_err(|error| format!("{}: {error}", path.display()))
}

fn parse_task(arguments: Vec<OsString>) -> Result<Task, String> {
    let mut arguments = arguments.into_iter();
    let task = arguments.next();
    let mut options = Options::default();
    while let Some(flag) = arguments.next() {
        let value = arguments
            .next()
            .ok_or_else(|| format!("{} needs a value\n{USAGE}", flag.display()))?;
        options.set(&flag, value)?;
    }
    let answers = Box::new(options.answer_book()?);
    match task.as_ref().and_then(|task| task.to_str()) {
        Some("compare") => Ok(Task::Compare {
            reference: required("--reference", options.reference.clone())?.into(),
            reference_every_match: options.reference_every_match.map(PathBuf::from),
            debar: required("--debar", options.debar.clone())?.into(),
            known_differences: options.known_differences.map(PathBuf::from),
            additions: options.additions.map(PathBuf::from),
        }),
        Some("run") => Ok(Task::Run {
            input: required("--input", options.input.clone())?.into(),
            debar_command: required("--debar-command", options.debar_command.clone())?
                .into_string()
                .map_err(|_| "--debar-command must be valid UTF-8".to_owned())?,
            known_differences: options.known_differences.map(PathBuf::from),
            additions: options.additions.map(PathBuf::from),
            expectations: options
                .expectations
                .into_iter()
                .map(PathBuf::from)
                .collect(),
            observer_image: options
                .observer_image
                .map(OsString::into_string)
                .transpose()
                .map_err(|_| "--observer-image must be valid UTF-8".to_owned())?,
            databases: options.databases.map(PathBuf::from),
            work_directory: options.work_directory.map(PathBuf::from),
            manifest: options.manifest.map(PathBuf::from),
            matching: options
                .matching
                .map_or(Some(Matching::EveryMatch), |word| {
                    word.to_str().and_then(Matching::from_word)
                })
                .ok_or_else(|| format!("--matching must be every or first\n{USAGE}"))?,
            scan_options: options
                .scan_settings
                .map(OsString::into_string)
                .transpose()
                .map_err(|_| "--scan-options must be valid UTF-8".to_owned())?
                .map_or_else(
                    || Ok(ScanOptions::default()),
                    |text| ScanOptions::parse(&text),
                )
                .map_err(|error| format!("{error}\n{USAGE}"))?,
            judging: match options.judge.as_ref().map(|word| word.to_str()) {
                None | Some(Some("differences")) => Judging::Differences,
                Some(Some("clean-inputs")) => Judging::CleanInputs,
                Some(_) => {
                    return Err(format!(
                        "--judge must be differences or clean-inputs\n{USAGE}"
                    ));
                }
            },
            failures: options.failures.map(PathBuf::from),
            at_once: options
                .at_once
                .map_or(Some(NonZeroUsize::MIN), |count| {
                    count.to_str().and_then(|count| count.parse().ok())
                })
                .ok_or_else(|| format!("--at-once must be a count, 1 or more\n{USAGE}"))?,
            answers,
        }),
        Some("coverage") => Ok(Task::Coverage {
            input: required("--input", options.input.clone())?.into(),
            debar_command: required("--debar-command", options.debar_command.clone())?
                .into_string()
                .map_err(|_| "--debar-command must be valid UTF-8".to_owned())?,
            observer_image: options
                .observer_image
                .map(OsString::into_string)
                .transpose()
                .map_err(|_| "--observer-image must be valid UTF-8".to_owned())?,
            work_directory: options.work_directory.map(PathBuf::from),
            results: options.results.map(PathBuf::from),
            container_label: options
                .container_label
                .map(OsString::into_string)
                .transpose()
                .map_err(|_| "--container-label must be valid UTF-8".to_owned())?,
        }),
        _ => Err(USAGE.to_owned()),
    }
}

#[derive(Default)]
struct Options {
    reference: Option<OsString>,
    reference_every_match: Option<OsString>,
    debar: Option<OsString>,
    input: Option<OsString>,
    debar_command: Option<OsString>,
    known_differences: Option<OsString>,
    additions: Option<OsString>,
    expectations: Vec<OsString>,
    observer_image: Option<OsString>,
    databases: Option<OsString>,
    work_directory: Option<OsString>,
    manifest: Option<OsString>,
    matching: Option<OsString>,
    scan_settings: Option<OsString>,
    results: Option<OsString>,
    container_label: Option<OsString>,
    judge: Option<OsString>,
    failures: Option<OsString>,
    at_once: Option<OsString>,
    kept_answers: Option<OsString>,
    ask: Option<OsString>,
    write_answers: Option<OsString>,
    asked_at: Option<OsString>,
}

impl Options {
    fn answer_book(&self) -> Result<AnswerBook, String> {
        let asking = match self.ask.as_ref().map(|word| word.to_str()) {
            None | Some(Some("what-is-not-kept")) => Asking::WhatIsNotKept,
            Some(Some("everything")) => Asking::Everything,
            Some(_) => {
                return Err(format!(
                    "--ask must be what-is-not-kept or everything\n{USAGE}"
                ));
            }
        };
        let asked_at = self
            .asked_at
            .as_ref()
            .map_or(Some(Moment::now()), |seconds| {
                seconds.to_str().and_then(|seconds| seconds.parse().ok())
            })
            .ok_or_else(|| format!("--asked-at must be seconds since 1970\n{USAGE}"))?;
        Ok(AnswerBook::new(
            self.kept_answers.as_ref().map(PathBuf::from),
            asking,
            asked_at,
            self.write_answers.as_ref().map(PathBuf::from),
        ))
    }

    fn set(&mut self, flag: &OsString, value: OsString) -> Result<(), String> {
        if flag.to_str() == Some("--expectations") {
            self.expectations.push(value);
            return Ok(());
        }
        let slot = match flag.to_str() {
            Some("--reference") => &mut self.reference,
            Some("--reference-every-match") => &mut self.reference_every_match,
            Some("--debar") => &mut self.debar,
            Some("--input") => &mut self.input,
            Some("--debar-command") => &mut self.debar_command,
            Some("--known-differences") => &mut self.known_differences,
            Some("--additions") => &mut self.additions,
            Some("--observer-image") => &mut self.observer_image,
            Some("--databases") => &mut self.databases,
            Some("--work-directory") => &mut self.work_directory,
            Some("--manifest") => &mut self.manifest,
            Some("--matching") => &mut self.matching,
            Some("--scan-options") => &mut self.scan_settings,
            Some("--results") => &mut self.results,
            Some("--container-label") => &mut self.container_label,
            Some("--judge") => &mut self.judge,
            Some("--failures") => &mut self.failures,
            Some("--at-once") => &mut self.at_once,
            Some("--kept-answers") => &mut self.kept_answers,
            Some("--ask") => &mut self.ask,
            Some("--write-answers") => &mut self.write_answers,
            Some("--asked-at") => &mut self.asked_at,
            _ => return Err(format!("unknown option {}\n{USAGE}", flag.display())),
        };
        *slot = Some(value);
        Ok(())
    }
}

fn required(flag: &str, value: Option<OsString>) -> Result<OsString, String> {
    value.ok_or_else(|| format!("{flag} is required\n{USAGE}"))
}

fn unmet_expectations(files: &[PathBuf], outcome: &Outcome) -> Result<Vec<Unmet>, String> {
    let mut expectations = Expectations::default();
    for path in files {
        let file =
            File::open(path).map_err(|error| format!("cannot open {}: {error}", path.display()))?;
        let read = Expectations::read(BufReader::new(file))
            .map_err(|error| format!("{}: {error}", path.display()))?;
        expectations = expectations.and(read);
    }
    let inputs_compared = outcome.compared.iter().map(|input| input.input).collect();
    let differences: Vec<_> = outcome
        .compared
        .iter()
        .flat_map(|input| input.differences.iter().cloned())
        .collect();
    Ok(expectations.check(&inputs_compared, &differences))
}

fn perform_coverage(
    input: PathBuf,
    debar_command: String,
    observer_image: Option<String>,
    work_directory: Option<PathBuf>,
    results: Option<&Path>,
    container_label: Option<String>,
) -> Result<bool, String> {
    let observer =
        observer(observer_image).with_time_limit_per_input(COVERAGE_TIME_LIMIT_PER_SAMPLE);
    let observer = match container_label {
        Some(label) => observer.with_run_label(label),
        None => observer,
    };
    let settings = CoverageSettings {
        input,
        debar_command: DebarCommand::with_time_limit(debar_command, COVERAGE_TIME_LIMIT_PER_SAMPLE),
        observer,
        work_directory: work_directory_or_default(work_directory),
    };
    if let Some(path) = results
        .filter(|path| lies_where_the_work_directory_setup_deletes(&settings.work_directory, path))
    {
        return Err(format!(
            "--results {} lies where the work directory's setup deletes; name a file outside {}'s databases, reference, reference-every-match and debar",
            path.display(),
            settings.work_directory.display()
        ));
    }
    let mut results = results
        .map(ResultsFile::create)
        .transpose()
        .map_err(|error| error.to_string())?;
    let samples = measure_coverage(&settings, |sample| {
        results
            .as_mut()
            .map_or(Ok(()), |results| results.record(sample))
            .map_err(|error| error.to_string())
    })
    .map_err(|error| error.to_string())?;
    let table = tabulate(&samples);
    print!("{table}");
    Ok(table.samples_with_other_databases() == 0)
}
