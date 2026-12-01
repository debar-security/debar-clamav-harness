# debar-clamav-harness

The comparison harness for [Debar](https://github.com/debar-security/debar) and the ClamAV signature format. It scans the same files with ClamAV 1.5.4, the reference scanner the ClamAV databases were written for, and with Debar, lines up what each one reached inside every file and what each one detected, object by object, and names every difference. A committed list of known differences lets it run on every Debar change while most of Debar is still to be built: a run fails only on a difference not on the list.

## The parts

| Path | What it is |
| --- | --- |
| `observer/` | The reference observer: a C program linked to libclamav 1.5.4 through its public API, and the image it runs in |
| `observer-image` | The observer image the harness runs, pinned by digest |
| `schema/` | The report schema (`report.schema.json`) and the `harness-report` crate that reads and writes it |
| `harness/` | The `harness` command: `compare` two reports, or `run` both scanners over inputs and compare |
| `builder/` | The input builder: turns each pattern signature into a file it must match, and proves those files against the reference scanner |
| `stand-in/` | `debar-stand-in`, which writes a valid report of the top-level object alone, to prove the Debar side until Debar can scan |
| `known-differences.jsonl` | The ratchet for the stand-in: every difference already known |
| `known-differences-first-match.jsonl` | The stand-in's ratchet when both scanners stop at their first strong detection |
| `debar-known-differences.jsonl` | The ratchet for Debar, which the comparison of Debar judges its fixtures and its inputs built from extended and logical signatures of targets 0 and 4 by |
| `debar-known-differences-first-match.jsonl` | Debar's ratchet when both scanners stop at their first strong detection, for its fixtures and its target-0 inputs |
| `debar-known-differences-web-pages.jsonl` | Debar's ratchet for inputs built from extended and logical signatures of target 3, whose detections come only from a page's normalised views, which Debar does not build yet |
| `debar-known-differences-text.jsonl` | Debar's ratchet for inputs built from extended and logical signatures of target 7: only an input typed HTML, whose detection comes from the page's normalised JavaScript |
| `debar-known-differences-scan-core.jsonl` | Debar's ratchet for the scan-core fixtures under default and lowered limits, and for raw-only runs: only what pieces after the scan core deliver |
| `fixtures/build` | Builds the small fixture files CI compares: the EICAR test file, a zip holding it beside a clean file, a clean text file and a file too small to scan |
| `fixtures/build-scan-core` | Builds the scan-core fixtures, kinds that need no format parser: binary data with an official generic signature at its start, across and after the first 128 KiB, at its end and past 2 MiB; compiled Python and an AI model; three ignored kinds; RAR and 7z markers inside binary data, eleven of them, one across the first 128 KiB and one holding 1 MiB; and binary data an official handler-type signature rescans as PDF |
| `fixtures/build-containers` | Builds small containers, for raw-only runs: ZIP, gzip, tar and PDF holding the EICAR test file, a ZIP inside binary data, and PE, ELF and OLE2 headers before the generic signature |
| `builder/build-inputs.sh` | Unpacks the pinned databases and builds a sample of inputs with the builder |
| `builder/prove-against-reference.sh` | Proves built inputs against the reference scanner |
| `.github/workflows/compare.yml` | The reusable workflow that compares one Debar commit with the reference on amd64 and arm64 |
| `.github/workflows/compare-debar.yml` | Judges one Debar commit with every ratchet: the commit that closed a Debar issue, Debar's `main` after a push here that changes what judging means, or any ref on demand |
| `poll-debar-issues`, `.github/workflows/poll-debar-issues.yml` | Hourly, find the Debar issues closed as completed since the last poll and ask for the judgement of the commit that closed each, once per issue |
| `report-judgement` | Keeps one issue labelled `debar` open here while Debar's `main` fails, which Debar mirrors into its own issues |
| `follow-debar-issues`, `.github/workflows/follow-debar-issues.yml` | Reflect how Debar closed its mirror of a regression issue on the issue here: a close by a commit is judged by the poll, a close with no commit labels the issue `needs-decision` |
| `malware-coverage/`, `.github/workflows/malware-coverage.yml` | Measures what share of the reference's detections Debar makes on a pinned set of real malware from MalwareBazaar, per file kind |
| `publish-databases`, `.github/workflows/databases-release.yml` | Publish the observer image's databases, unchanged, as a release of this repository: the only way Debar fetches the pinned databases |

## Running it locally

Everything runs in containers; Docker is the only requirement. On macOS a Linux virtual machine such as OrbStack or Docker Desktop provides it.

```sh
fixtures/build target/fixtures
./run-harness run \
  --input target/fixtures \
  --debar-command 'debar-stand-in --databases "$HARNESS_DATABASES" "$HARNESS_INPUT" "$HARNESS_REPORT"' \
  --known-differences known-differences.jsonl
```

`./run-harness` builds the workspace in Debar's toolchain image (`./in-toolchain`, pinned in `toolchain-image`), then runs `target/release/harness` in a small Debian container that can reach the host's Docker, with this repository and the current directory mounted at their own paths. Inputs, the work directory and anything the Debar command touches must lie under one of those two. The work directory defaults to `target/tmp/debar-clamav-harness`; it keeps the databases, both reports of every input and nothing else, so a difference can be inspected after the run.

`./in-toolchain ./check` runs every check CI runs: formatting, clippy, tests, cargo-deny and zizmor.

### `harness run`

```text
harness run --input FILE_OR_DIRECTORY --debar-command COMMAND
            [--known-differences FILE] [--observer-image IMAGE] [--work-directory DIRECTORY]
            [--manifest FILE] [--matching every|first] [--scan-options OPTIONS]
```

1. Every regular file under the input is an input, in name order.
2. The databases are copied out of the observer image, so both scanners load the same files.
3. The observer scans every input in one container, with no network. With `--matching first` it scans without all-match, so each scan stops at its first strong detection, and then scans every input again with all-match, to know every name the reference reports for it; the default, `every`, scans with all-match only.
4. `COMMAND` runs under `sh -c` once per input, with `HARNESS_INPUT` (the file to scan), `HARNESS_REPORT` (where to write its report), `HARNESS_DATABASES` (the directory of databases), `HARNESS_MATCHING` (`every` or `first`, as given to the observer) and `HARNESS_SCAN_OPTIONS` (the scan options, below) set. It must write a report in the schema below and exit 0; any other exit stops the run.
5. Each pair of reports is compared, as [below](#matching-objects-and-naming-differences), and the differences are judged against the known differences.
6. With `--scan-options`, one argument of words separated by spaces, both scanners run with the same settings: `--max-files N`, `--max-scan-size N`, `--max-file-size N` and `--max-recursion N` set a limit (0 switches the first three off), `--alert-exceeds-max` reports the first limit reached as a detection, and `--raw-only` scans raw-only. The observer takes the words as they are and the Debar command finds them in `HARNESS_SCAN_OPTIONS`; any other word, or `--raw-only` with `--alert-exceeds-max`, stops the run before it starts.
7. With `--manifest`, the builder's `manifest.tsv` for the inputs, the run also counts how many inputs each scanner detected under the signature the input was built for.

### `harness compare`

```text
harness compare --reference REPORT --debar REPORT [--known-differences FILE]
                [--reference-every-match REPORT]
```

Compares two reports already written. With `--reference-every-match`, the reference's report of the same input with all-match, the two reports are judged as made without all-match.

Both commands print the new differences, the known ones and the known ones that no longer occur, each with the line that names it in the known differences. They exit 0 when every difference is known, 1 when a new difference was found, and 2 when the comparison could not be made.

## The report schema

A report describes one scanned input in [JSON Lines](https://jsonlines.org/): one record per object, the top-level object first and every other object after its parent. [`schema/report.schema.json`](schema/report.schema.json) is the JSON Schema of one record. Schema version 1:

| Field | Meaning |
| --- | --- |
| `schema` | `1` |
| `id` | The object's identifier, unique within the report |
| `parent` | The parent's `id`; `null` for the top-level object only |
| `depth` | How deep the scanner was when it reached the object; the top level is 0, and a child is deeper than its parent |
| `type` | The file type the scanner settled on, by ClamAV's type names such as `CL_TYPE_ZIP`; `null` when it was not typed |
| `size` | The object's length in bytes |
| `sha256` | The SHA-256 of the object's bytes, lowercase hexadecimal |
| `detections` | Each signature name reported on the object, once per report, in order |
| `verdict` | Top-level only: `nothing_found`, `trusted`, `strong_indicator` or `potentially_unwanted` |
| `scanner` | Top-level only: `name`, `version`, and `databases`, each with its `name` (file name without extension) and the `version` in its header, sorted by name |

```json
{"schema":1,"id":0,"parent":null,"depth":0,"type":"CL_TYPE_ZIP","size":314,"sha256":"fe27bd4c…","detections":[],"verdict":"strong_indicator","scanner":{"name":"ClamAV","version":"1.5.4","databases":[{"name":"bytecode","version":339},{"name":"daily","version":28165},{"name":"main","version":63}]}}
{"schema":1,"id":1,"parent":0,"depth":1,"type":"CL_TYPE_TEXT_ASCII","size":68,"sha256":"275a021b…","detections":["Eicar-Test-Signature","Eicar-Test-Signature","Eicar-Signature"]}
```

The `harness-report` crate reads a report into a type that can only hold a valid one: one top-level object first, unique ids, every parent recorded before its children, every child deeper than its parent, hashes of 64 lowercase hex digits, no unknown fields. Debar writes its reports with the same crate or to the same schema.

## What the observer records

The observer loads every database in the pinned image's `/var/lib/clamav` (`main`, `daily` and `bytecode`), through the copy of them the harness took from that image and mounts read-only over that path, so the observer can run as the invoking user although the image keeps its own copy readable only by its `clamav` user, as `clamscan` does by default, and scans each input with `clamscan`'s default options plus `--allmatch`, or with `--first-match` (the observer's option that `harness run --matching first` passes) without it: every parser on, heuristic alerts on, the library's default limits, the clean cache on. The limit options set the engine's `CL_ENGINE_MAX_FILES`, `CL_ENGINE_MAX_SCANSIZE`, `CL_ENGINE_MAX_FILESIZE` and `CL_ENGINE_MAX_RECURSION`, and `--alert-exceeds-max` adds `CL_SCAN_HEURISTIC_EXCEEDS_MAX`. `--raw-only` scans with no parse, heuristic, mail or developer option and no general option but all-match, which is libclamav's raw-only mode: each object is typed and pattern-matched once as `CL_TYPE_ANY`, with no parser, no file-type recognition inside it and no second pass; handler-type rescans still happen. It registers three of libclamav's scan callbacks:

- **`CL_SCAN_CALLBACK_FILE_TYPE`** records an object the first time it is typed: its id, its nearest recorded ancestor as parent, its depth, size and SHA-256. Each later call updates its type. This callback also fires for objects answered from the clean cache, which never reach the others.
- **`CL_SCAN_CALLBACK_POST_SCAN`** records the type the object finally settled on.
- **`CL_SCAN_CALLBACK_ALERT`** attributes each detection to the object it was raised on, taking the exact name from the virus-found callback that libclamav calls just before it, and accepts the alert.

So an object, in the reference's reports, is something libclamav typed. Content it pattern-matches without typing, such as the normalised views of an HTML file, is not an object; a detection raised on such a view is attributed to the nearest object above it. A top-level file libclamav never typed, because it is 5 bytes or less or a limit refused it, has a top-level record with `"type": null`, with its size and hash measured by the observer. A file over the file-size limit with `--alert-exceeds-max` is reported by libclamav with `Heuristics.Limits.Exceeded.MaxFileSize` and no verdict; the observer records that name on the top-level object with the verdict `potentially_unwanted`.

**Observer limit.** With all-match on, libclamav reports potentially unwanted detections (names starting `PUA.`, `Heuristics.` or `BC.Heuristics.`) after the whole scan, without the object they were raised on. The observer attributes each one to the deepest object whose last alert it was when that object finished scanning, and otherwise to the top-level object. A wrongly attributed one appears as a detection on one object in the reference and on another in Debar.

## Matching objects and naming differences

The two reports are walked together from the top-level objects, which must have the same SHA-256 or the reports are of different inputs. Under each pair of matched objects, their children are paired:

1. **Same content.** Each reference child, in the order the reference reached it, pairs with the first unpaired Debar child with the same SHA-256. Identical siblings pair one for one, so a duplicate one scanner reached and the other did not is reported once.
2. **Same type.** Each reference child still unpaired pairs with the first unpaired Debar child of the same type: the same object, extracted differently.
3. **Unpaired.** What remains is an object only one side reached, reported with everything under it.

The order in which either side reached its children never matters, only their content and then their type. Every object is named by its **path**: the SHA-256 of each object from the top-level object's child down to it, by the reference's content wherever both sides were paired. The top-level object's path is empty, and the input is named by its own SHA-256.

| Kind | When |
| --- | --- |
| `databases_differ` | The two scanners loaded different database versions |
| `verdict_differs` | The verdicts for the whole input differ |
| `object_only_in_reference`, `object_only_in_debar` | An object one side reached and the other did not, with its type and detections |
| `type_differs` | A paired object was typed differently |
| `depth_differs` | A paired object was reached at another depth |
| `size_differs` | A paired object's length differs |
| `hash_differs` | A paired object's content differs at the same length |
| `detection_only_in_reference`, `detection_only_in_debar` | With all-match: a signature one side reported on a paired object and the other never did |
| `detection_not_reported_by_reference` | Without all-match: a signature Debar reported that the reference does not report anywhere in the input with all-match |
| `detection_of_another_class` | Without all-match: a signature Debar reported whose class (potentially unwanted, a name starting `PUA.`, `Heuristics.` or `BC.Heuristics.`, or strong, any other) is not the class of any name the reference reported without all-match |

**Detections are compared as Debar's parity defines them**: the verdict, and the detections as a set. With all-match, each paired object's detections are compared as a set of names: the order they were reported in and how often one repeats are not compared. Without all-match, each scanner stops at its first strong detection, and which of several genuine names comes first is not compared: Debar's detections may be any the reference reports for the input with all-match, on any object, of a class the reference reported without it. The verdict and every object fact are compared as with all-match.

## The ratchet

`known-differences.jsonl` holds one difference per line, in exactly the JSON the harness prints under each difference:

```json
{"input":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","kind":"detection_only_in_reference","path":[],"signature":"Eicar-Signature"}
```

- A difference on the list is known and does not fail the run. A line naming an input covers one occurrence, and must match the difference exactly.
- A line naming no input is a rule: it covers every difference, on any input and any number of times, whose fields include all of the rule's fields. `{"kind":"type_differs","debar":null}` covers every object Debar did not type. A rule that covered nothing in a run is reported, without failing it.
- A line may say in a `gap` field which missing piece of the scanner under test it stands for, as a sentence. The field is the line's explanation and is never matched against a difference.
- A difference not on the list is new and fails the run.
- A line for an input that was compared, matching no difference, no longer occurs: the run reports it so the line can be removed. It does not fail the run, so a Debar change that closes a gap is not blocked on this repository.

The list only shrinks as Debar's pieces land. A line is added only when a person accepts the difference, in a commit that says why.

`known-differences.jsonl` holds what the stand-in cannot do: it types nothing, extracts nothing and detects nothing. `debar-known-differences.jsonl` holds what Debar does not yet do, which shrinks as its pieces land.

## The input builder

`builder/` (crate `clamav-input-builder`, command `builder`) turns pattern signatures into inputs that must match them, so every signature Debar is meant to detect can be checked with a file built from the signature itself. It is proved against the reference scanner before it judges Debar: an input the reference does not detect is a failure of the builder.

```text
builder survey --database-dir DIR [--details FILE]     account for every signature: built, or why not
builder build --database FILE --signature NAME --out FILE
builder sample --database-dir DIR --out-dir DIR [--extended N] [--logical N] [--seed N]
               [--target N] [--boundary N]
builder check --manifest FILE --scan-output FILE [--failures FILE]
```

Of the 3,641,493 signatures in the pinned `main` and `daily` databases, **42,530 are built**. The rest are not built, each for a named reason the survey counts:

| Not built because | Signatures |
| --- | --- |
| A hash signature, checked by lookup instead | 3,212,887 |
| Needs a PE container around it | 369,986 |
| Needs another container (OLE2, ELF, Mach-O, PDF, Flash, graphics, Java, archive metadata) | 13,078 |
| Needs a `Container:` or `Intermediates:` condition | 2,177 |
| Needs a regular-expression, byte-comparison or image fuzzy hash subsignature | 348 |
| Other reasons: normalised content, functionality level, ignore lists, conflicting offsets, unreadable | 487 |

`builder sample --target N` draws only signatures of target type `N`. `--boundary N` also writes, for the first `N` drawn extended signatures placed anywhere, three inputs that put the built bytes across the file's first 128 KiB boundary, a quarter, half and three quarters of the way in (`b00000-0.bin` and on, in the same manifest).

`builder/build-inputs.sh WORK_DIRECTORY` unpacks `main` and `daily` and builds a sample into `WORK_DIRECTORY/sample`, set by `EXTENDED_SAMPLE`, `LOGICAL_SAMPLE`, `SAMPLE_SEED`, `SAMPLE_TARGET` and `BOUNDARY_SAMPLE`.

`builder/prove-against-reference.sh WORK_DIRECTORY` unpacks `main` and `daily` from the pinned ClamAV image with `sigtool`, builds a sample of inputs in the toolchain image, scans them with that image's `clamscan --allmatch --no-summary --disable-cache`, and fails on any input not detected by the signature it was built for. `EXTENDED_SAMPLE`, `LOGICAL_SAMPLE` and `SAMPLE_SEED` set the sample; the sample is drawn by a small seeded shuffle of the builder's own, so the same seed draws the same signatures whatever crate versions change. The `Builder proof` workflow proves the seed-1 sample (2,500 inputs) on every change and every buildable signature weekly.

The proof reads `clamscan`'s output rather than the observer's reports: it needs only which signatures matched each file, from the same library and databases, and scans with the clean cache off so that identical inputs cannot hide one another.

## Coverage on real malware

The ratchets judge Debar on built inputs and fixtures; the speed race's corpus is clean. Neither says how much of the reference's detection on real malware Debar makes. `harness coverage` measures it: both scanners scan every sample with all-match and the default settings, and it prints one row per kind, the type the reference gave the sample's top-level object:

| Column | Counts the samples |
| --- | --- |
| Samples | of that kind |
| Reference detects | on which the reference reports any name |
| Debar, a same name | of those, on which Debar reports a name the reference reports for the sample |
| Share | the one before as a share of those the reference detects, rounded to the nearest tenth of a percent, followed by that denominator ("93.3% of 45"): the "how close to release" number |
| Debar, every name | of those the reference detects, on which Debar reports every name the reference reports (Debar's parity) |
| Debar only | on which Debar reports a name the reference does not report for the sample. Each must be proved before it counts as a detection: a detection only Debar makes is never a false positive |
| Debar failed | on which the Debar command exited with an error (an out-of-memory kill included), wrote no valid report, wrote a report of other content, or did not finish within five minutes; the measurement goes on |
| Reference failed | on which the reference observer failed, wrote no valid report, or reported nothing for five minutes. They have no kind of their own (their row is "not typed: the reference failed"), are left out of the share, and the measurement goes on |
| Debar detects, reference failed | of those the reference failed on, on which Debar reports a name; the names are in the sample's `debar_where_reference_failed`, and each must be proved like a Debar-only name |

Under the table, the most common reasons Debar missed reference names, counted apart for samples where it missed every name and samples where it missed only some. Each is inferred at the first object holding a name Debar does not report, from the outermost difference on the way to that object, so a top-level object typed differently wins over the objects not reached below it: Debar failed, an object inside another not reached (`a CL_TYPE_ZIP inside a CL_TYPE_MSEXE not reached`), an object typed differently, an object extracted with other content, a reference heuristic (`Heuristics.…`), or a signature not matched on an object both reached.

The Debar command's standard output goes to the harness's standard error, never into the table, so nothing a scan prints can reach `coverage.md`, the run's summary or its artifact. `--results FILE` writes one JSON line per sample with the same facts, each line written and synced as soon as its sample is measured, so a run that stops part-way keeps every sample before the stop.

If Debar reports other databases than the reference on any sample, the table says the run does not compare like with like, and `harness coverage` exits 1.

**The time limits are wall-clock time.** Five minutes per sample for Debar, timed by the harness itself, which then stops the command's whole process group (TERM, then KILL ten seconds later); and five minutes without a new report for the observer, which is then stopped by its container's name (killed, force-removed and confirmed gone, each Docker call bounded to 20 seconds and the whole stop to a minute), the sample it stalled on counted as a reference failure and the samples after it scanned again. The observer writes each report under `<report>.partial` and renames it once complete, so only a finished report counts as observed. (The pinned `observer-image` takes this on when `observer-image.yml` publishes from `main` and its new digest is committed.) An observer that crashes or stalls is retried after the sample it stopped on, the first sample included; it is given up only when a second attempt also reports on nothing, or when Docker cannot run its container at all. On a loaded machine a sample can run out of time that would not on an idle one, so run the measurement on a machine with nothing else to do, and read a time-out on a sample as "slow here", not as a hang.

```text
harness coverage --input DIRECTORY --debar-command COMMAND [--results FILE]
                 [--observer-image IMAGE] [--work-directory DIRECTORY]
```

**The samples.** `malware-coverage/sample-list.tsv` pins the set: the SHA-256 of each sample, with MalwareBazaar's file type, signature and first-seen time, and the date it was drawn on its first line. `malware-coverage/draw-samples` draws it from the latest samples of 26 file types, about 1,500 in all, within MalwareBazaar's 2,000 downloads per address a day; a new list is a change of its own, so two runs on the same list compare.
- At most ten samples of one MalwareBazaar signature (family), so one busy family cannot fill a file type; samples without a signature are not capped. It asks for five candidates for each place to fill the quotas after the cap, and says which file types still fell short.
- Any answer but `ok` from MalwareBazaar stops the draw and writes no list.
- Its 26 queries count against the day's requests, like the fetch's downloads.

**Fetching.** `malware-coverage/fetch-samples SAMPLE_LIST RUN_DIRECTORY` fetches the samples into `RUN_DIRECTORY/samples`, with the abuse.ch Auth-Key from `MALWAREBAZAAR_AUTH_KEY`, sent from a file so it never appears in a command line or a log.
- A missing sample list, or one that names no samples, stops it. So does a `MALWAREBAZAAR_API` set but empty, a real key with any API not reached over `https://`, and the stand-in tests' key (`stand-in-key`) with MalwareBazaar's own address; `draw-samples` refuses all three too.
- `RUN_DIRECTORY` must lie outside every git work tree, so no commit can take a sample. When git cannot tell (for example, it refuses a repository another user owns), the fetch is refused too.
- One request at a time, two seconds apart: no more than 1,800 requests an hour from one address, so the fetch never looks like the high-volume harvesting abuse.ch's terms forbid, while 1,500 samples still arrive in about an hour.
- A timeout, a refused connection or an HTTP 408, 429, 500, 502, 503 or 504 is tried again, six tries in all, with pauses doubling from one second or as long as a `Retry-After` of up to five minutes asks. Every try counts against the day's requests, and none is sent once the day's count reaches 2,000.
- Only MalwareBazaar's `file_not_found` makes a sample unavailable: it is listed in `RUN_DIRECTORY/unavailable`. Any other answer that is not a sample (a wrong Auth-Key, a rate limit, the daily cap) stops the fetch with that answer named.
- Archives are opened only with the pinned 7-Zip, `7zz` 26.05 (`malware-coverage/install-7zz DIRECTORY` installs it, checked against its SHA-256); the fetch refuses to start with any other. Each archive is listed first, and one holding a link, a folder, a path inside a folder or anything but regular files is refused before anything is extracted. MalwareBazaar's AES-256 and ZipCrypto archives both open.
- Every download finishes first; the file holding the Auth-Key header is then deleted, and only after that is any archive listed or extracted, so `7zz` never runs while the key is on disk or in its environment.
- Each sample is checked against its SHA-256 and made read-only.
- Samples already in `RUN_DIRECTORY/samples` that still match their SHA-256 are kept, so running it again on the same run directory resumes instead of downloading again.
- It counts every request per UTC day in `${XDG_STATE_HOME:-~/.local/state}/debar-malware-coverage/`, outside any repository, shared with `draw-samples`, and refuses a fetch that would take the day past 2,000. The count is per date, not per run, because on a person's machine it is the only thing that sees earlier runs and draws from the same address; on the workflow's fresh VM it starts at zero and so counts one run, and `ready-to-fetch` keeps runs 24 hours apart.

**Safety.** The samples are live malware.
- They are fetched at run time and deleted when the run ends, whether it passed or not, and again at the start of every run, in case an earlier one was stopped hard. `malware-coverage/remove-samples RUN_DIRECTORY` does it: it removes everything in the run directory but the results (`coverage.md`, `results.jsonl`, `table.md`, `unavailable`), the harness's temporary directory (`target/tmp`) and every container the run started, found by the label `debar-malware-coverage-run=RUN_DIRECTORY` that each one carries (the database-copy helper, the compiler, the observer and every Debar container), then checks by that label that nothing else is left and fails if anything is.
- They never enter a git repository, an artifact or a cache: only the table, the per-sample results (hashes and signature names) and the list of samples no longer available are kept.
- They are never executed. Both scanners read them in containers with `--network none`, no Docker socket, a read-only root and read-only samples, no capabilities, `no-new-privileges`, the invoking user, 8 GiB of memory without swap and at most 256 processes. The observer's container has a 4 GiB tmpfs on `/tmp` for its temporary files, which counts against its 8 GiB with the loaded databases. The cap stays at 8 GiB rather than growing to fit any sample: at its default scan limits the reference unpacks far less than that from one sample, a sample that still pushes it past the cap is killed and counted as a reference failure, visible in its own column and left out of the share, and a larger cap would only demand a larger machine. Its error log is kept beside the reports directory, outside every mount, and the harness opens it and every report without following links. `malware-coverage/scan-one-sample`, the Debar command, starts a container of its own for every sample from Debar's toolchain image, with read-only programs and image and one writable directory of the sample's own, whose report it hands to the harness. Stopped at a time-out, it kills and force-removes its container and checks it is gone, each Docker call bounded so the cleanup ends within the harness's ten-second grace; it also removes any earlier sample's container still there before it starts, and refuses to scan if it cannot. Debar's image is compiled the same way. The harness container, which holds the Docker socket to start those containers, runs only the harness's own code.

**Running it.** `malware-coverage/measure DEBAR_CHECKOUT RUN_DIRECTORY` removes anything an earlier run left in `RUN_DIRECTORY`, fetches the pinned samples, copies the Debar built in `DEBAR_CHECKOUT` (`./in-toolchain cargo build --release --locked --bin debar --bin debar-compiler`) into `RUN_DIRECTORY/debar-build` with its toolchain image and commit, and runs `malware-coverage/scan-samples`. That checks the build (the toolchain image must be `ghcr.io/debar-security/debar-toolchain@sha256:` and 64 hexadecimal digits, the commit 40), compiles the reference's databases into Debar's image once, and stops with nothing measured if the build is missing or the compile fails, so a broken Debar never publishes 0 %. It then measures and writes `RUN_DIRECTORY/coverage.md` with the run's provenance (the list's date, the Debar and harness commits, the observer image). Both paths lie under the current directory, `RUN_DIRECTORY` outside every git work tree.

**The workflow.** `Measure Debar's coverage of the reference on malware` (`malware-coverage.yml`) runs on demand only, on a self-hosted runner labelled `malware-coverage`, never on a GitHub-hosted one: GitHub allows Actions only for developing and testing a project, and abuse.ch forbids automated harvesting, so the samples are fetched from one machine the owner chooses. It runs only on `workflow_dispatch` from `main` of this repository, and its jobs refuse anything else; it has no `pull_request` trigger. Two jobs:
- **Build Debar**, on a GitHub-hosted runner with no secret. `malware-coverage/resolve-debar-commit` takes `debar-ref` only as a 40-character commit or a plain branch or tag name (no `:`, `+`, leading `-`, `..` or other refspec syntax), and asks GitHub's REST compare API whether Debar's `main` is `ahead` of it or `identical` to it; anything else (`behind`, `diverged`, unknown) is refused before any Debar code is fetched. It then checks out exactly that commit, builds it, and hands the programs, the toolchain image's name and the commit to the next job as an artifact kept 31 days, the longest an approval can wait.
- **Measure**, on the self-hosted runner, in the `malwarebazaar` environment, the only place the Auth-Key is kept. It removes what an earlier run left; then `malware-coverage/ready-to-fetch` refuses a re-run (any attempt but the first, which "Re-run failed jobs" also makes), a run whose Debar build artifact has expired or is missing (it is kept 31 days, the longest an approval can wait, and checked anyway so an expired build never spends a day's quota), and any run when another run of this workflow on `main` began its fetch step less than 24 hours earlier. It reads every run created in the last 31 days, page by page, so a run that waited days for approval is still seen, and judges each by when its fetch step started. Twenty-four hours apart keeps one address within 2,000 downloads whether abuse.ch counts per calendar day in any time zone or over a rolling day; an ephemeral runner's own count starts afresh, so this guard is what holds across runs. Then it fetches the samples (the only step that sees the key) before any Debar code is on the machine, takes Debar's build and measures, Debar only ever in the containers above. It publishes the table in the run's summary, keeps it with the results as the run's artifact, and in a last step that always runs removes every sample, container and temporary file and checks that none is left.

Before its first run, the owner sets up the following. **Nothing in this repository can enforce or check any of it**, and the safety above depends on all of it:
- **The key is in an environment, not a repository secret.** A repository secret can be read by any workflow on any pushed branch. Create the environment `malwarebazaar` (Settings, Environments) with its deployment branches limited to `main` and a required reviewer, and store the abuse.ch Auth-Key there as `MALWAREBAZAAR_AUTH_KEY`. Only the measuring job names that environment. Environments with branch rules are available to public repositories on every plan.
- **The sample list is drawn and committed.** `malware-coverage/sample-list.tsv` is not in the repository until the owner draws it once, on their own machine, with `MALWAREBAZAAR_AUTH_KEY=… malware-coverage/draw-samples malware-coverage/sample-list.tsv`, and commits it to `main`. The draw is 26 queries with the Auth-Key and counts against that address's day like a fetch; draw it at least 24 hours away from a fetch from the same address. The workflow never draws, so every run measures the same pinned set; without the list, its first job and `fetch-samples` stop, naming this step.
- **abuse.ch is told.** Write to abuse.ch through https://contact.abuse.ch/ about a periodic, on-demand fetch of about 1,500 samples, at most once in 24 hours, for testing an open-source scanner. Ask how they count the 2,000 downloads a day (per calendar day or over a rolling 24 hours, and in which time zone), and whether this use fits the not-for-profit terms. Run it only once they have answered or not objected.
- **Outside collaborators need approval.** In the repository's Settings, Actions, General, under the approval of fork pull request workflows, choose "Require approval for all external contributors" (formerly "all outside collaborators"), so no fork's code reaches a runner unapproved.
- **The runner is a fresh VM for every job.** GitHub advises against self-hosted runners on public repositories, because any code that reaches one can take it over. This one is safe only if the VM it runs on holds nothing from before and survives nothing after: create a new virtual machine for every job, whatever workflow ran on the last one, register the runner on it with `--ephemeral` (one job and then gone), and destroy the VM when the job ends. Never register a runner again on a VM that has run a job. `--ephemeral` alone is not enough: it removes the runner, not what a job left on the machine. The VM is dedicated, x64, with Docker, git, curl and jq and nothing else of value.
- **Who can reach the runner.** The strongest setting is a runner group limited to this repository and to the workflow `debar-security/debar-clamav-harness/.github/workflows/malware-coverage.yml@refs/heads/main`. **The organisation is on GitHub's Free plan, which offers no runner groups beyond the default one** (GitHub's documentation: "Organization owners using the GitHub Team plan can create additional organization-level runner groups"), so that restriction is not available today. Register the runner on this repository only, so no other repository can use it. On Free, that still lets these labels be named by any workflow on any branch pushed by someone with write access, and by any fork's run the owner approves. Naming them needs nothing special: `checks.yml`'s `runs-on: ${{ matrix.runner }}` would do it with one changed matrix entry. Such a job is handed the VM, and the runner user's Docker access makes it root there. It never sees the key, which the environment keeps to `main`, but it could leave anything behind for the next job on that VM, which is why each VM serves one job. So write access stays with the owner alone, and that means every agent, tool and token that pushes with the owner's credentials as well. Approve a fork's run only after reading its workflows. Moving to the Team plan and limiting a runner group to the workflow above closes this.

## The speed race

The wall-clock race of Debar against ClamAV lives in its own public repository, [debar-benchmarks](https://github.com/debar-security/debar-benchmarks), which publishes its results with their provenance. It uses this repository's observer image and its fixtures as the positive control, at a harness commit it records with each result. This repository compares what Debar reports, not how fast.

## Judging Debar

Debar's own repository and CI never run the reference scanner. This repository pulls Debar and judges it, with the `Compare Debar with the reference scanner` workflow (`compare-debar.yml`):

- **When.** Once per piece of work handed in to Debar, not per commit: every hour `poll-debar-issues` finds the Debar issues closed as completed since its last successful run (public API, no token) and, for each issue not yet judged, starts `compare-debar.yml` on the commit that closed it: the closing commit, else the merge commit of the merged pull request that references it, else the head of Debar's `main` when it closed. The run is named `Judge the commit that closed debar-security/debar#N`, which is how the poll knows an issue is judged. Also: once on Debar's `main` after a push here that changes what judging means (`compare.yml`, the known differences, fixtures, builder, harness, schema, observer pin), and on demand for experiments and branches (`gh workflow run compare-debar.yml -f debar-ref=<commit, branch or tag>`, `-f judge-again=true` to repeat a judgement; `gh workflow run poll-debar-issues.yml -f since=<ISO time>` to look further back).
- **What.** The first job resolves the Debar ref (`main` by default) to a commit. A pair of Debar commit and harness commit is judged once: its judgement is remembered in the Actions cache, so a push or dispatch on a pair already judged stops there; a judgement for a closed issue always runs. Otherwise every ratchet job runs, each through `compare.yml` on amd64 and arm64: the fixtures, the scan-core fixtures under default and lowered limits, raw-only runs, and inputs built from the extended and logical signatures of targets 0, 3, 4 and 7, with every match and without.
- **Where the result goes.** The run's summary names the commit and its judgement, and the run fails on a new difference. For a closed issue's commit or Debar's `main`, judged from this repository's `main`, `report-judgement` keeps one issue here labelled `debar` open while the comparison fails, comments on it at each later failing judgement, and closes it when one passes again; each comment names the Debar commit and the Debar issue it was judged for. Debar reads this repository's public `debar` issues on its own schedule and mirrors them into its own issues with its own token, so no secret is needed on either side.

**Regression issues and Debar's mirrors.** Each repository writes only its own issues, with its own `GITHUB_TOKEN`, and reads the other's public ones; neither holds a secret. The states follow rules, never the last writer:

1. An issue here labelled `debar` opens on a failing judgement of Debar's `main` and closes only on evidence: a later judgement passes, because Debar fixed the difference or because a person added it to the known differences (a push here judges `main` again).
2. Debar mirrors each open one into an issue of its own, marked `<!-- comparison-issue: URL -->`, closes the mirror when the issue here closes, and reopens a mirror closed while the issue here is still open.
3. Every 30 minutes `follow-debar-issues` reads the close events of each open issue's mirror, each once (it marks the events it handled in its comments): a close by a commit is commented here, and the poll judges that commit as it does any closed issue; a close as not planned, or with no commit, is commented and labelled `needs-decision`, for a person to decide whether the difference becomes a known one.

So a close in Debar never closes the issue here, and only the issue here sets the mirror's state.

A Debar change that closes a gap shows the ratchet lines it no longer needs in the run's output, without failing; a Debar change that makes a difference a person accepts needs its line added here before the judgement passes again.

## The reusable workflow

`compare.yml` compares one Debar commit:

```yaml
jobs:
  compare:
    permissions:
      contents: read
    uses: $/.github/workflows/compare.yml
    with:
      harness-ref: ${{ github.sha }}
      debar-repository: debar-security/debar
      debar-ref: <the commit>
      build-command: ./in-toolchain cargo build --release --locked
      debar-command: debar/target/release/debar <arguments that scan "$HARNESS_INPUT" with the databases in "$HARNESS_DATABASES" and write the report to "$HARNESS_REPORT">
```

With `built-target: "0"` it scans, instead of the fixtures, an input built from every buildable extended signature of that target type plus `boundary-sample` (default 2,000) signatures across a 128 KiB boundary, and reports how many each scanner detected under the signature each input was built for. `extended-sample` (default every one) and `logical-sample` (default none) set how many extended and logical signatures of the target the inputs are built from; the logical-signature jobs pass `extended-sample: "0"` and a `logical-sample` above the count. `matching: first` runs both scanners without all-match. `fixture-sets` names the fixture sets to scan in place of the basic one (`basic`, `scan-core`, `containers`, separated by spaces), and `scan-options` the settings both scanners run with, as `--scan-options` takes them. `known-differences` names the ratchet file to judge by (default `known-differences.jsonl`); Debar's jobs pass `debar-known-differences.jsonl`, or for targets 3 and 7 the ratchet named for that target's content.

It runs on amd64 and arm64. It checks out this repository at `harness-ref` into `harness/` and Debar (`debar-repository` at `debar-ref`, by default the calling repository at the triggering commit) into `debar/`, runs `build-command` inside `debar/`, builds the fixtures unless `inputs-directory` names others, and runs `harness/run-harness run` from the directory holding both checkouts with this repository's known differences. This repository's own CI calls the same workflow with the stand-in as Debar.

## The observer image

`observer/Dockerfile` builds the observer in the pinned `clamav/clamav-debian:1.5.4` image (`sha256:cce3e1a4…`), so the library under observation and the databases are byte for byte those of that image. The image ships no C headers, so the build takes the public headers from the ClamAV 1.5.4 source tarball, checking its SHA-256 (`1af1117a…`), and configures the two generated ones itself. The observer is compiled against them and linked to the image's own `libclamav.so.12`. Databases are never downloaded from ClamAV's servers.

The `Observer image` workflow builds the image natively on amd64 and arm64 whenever `observer/` changes on `main`, checks that each detects the EICAR test file, publishes one multi-architecture image to `ghcr.io/debar-security/debar-clamav-observer`, and prints its digest. Committing that digest to `observer-image` is what moves the harness to the new observer; the `harness` binary carries the pinned image from the commit it was built at.

## Licences

This repository's sources are under the Mozilla Public License 2.0 ([LICENSE](LICENSE)).

The observer links libclamav, which is under the GNU General Public License version 2. A distributed observer binary, and the observer image, which also carries ClamAV itself and its databases, are therefore under GPL-2.0, with the observer's corresponding source in `observer/` and ClamAV's in the source tarball named above. The databases are under their publisher's terms.

## Contributing

Commits are signed off under the [Developer Certificate of Origin](https://developercertificate.org/) (`git commit -s`). See [AGENTS.md](AGENTS.md).
