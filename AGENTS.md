# debar-clamav-harness: instructions for every coding agent

What this repository is and how its parts fit: [README.md](README.md).

## Rules

- **Debar's guidelines apply here.** Read [CODING-GUIDELINES.md](https://github.com/debar-security/debar/blob/main/CODING-GUIDELINES.md) and [CONSTITUTION.md](https://github.com/debar-security/debar/blob/main/CONSTITUTION.md) in the Debar repository before your first change. In short: names state intent in the domain's words; no comments except `// SAFETY:` lines and tool directives; every dependency pinned with `=`; licences permissive (MIT, BSD, ISC, Zlib, Unicode, Apache-2.0, MPL-2.0); the failing test first, named for the behaviour; no `unwrap`, `expect` or `panic!` outside tests.
- **ClamAV may be named freely here**, unlike in Debar. Its code may not be copied or translated; the observer calls libclamav's public C API only.
- **The reference runs only here.** Debar's repository and CI never run ClamAV or pull an image that contains it: this repository pulls Debar and judges it once per piece of work handed in, the commit that closed each Debar issue (`poll-debar-issues`, `compare-debar.yml`), never on every Debar commit; reports a regression as an issue labelled `debar` that Debar mirrors, and publishes the databases Debar's tests fetch (`publish-databases`).
- **Nothing from Debar's private study folder comes here.** Notes on how ClamAV works inside stay private; this repository holds only what a user of ClamAV's public API and output can see.
- **Rust runs in Debar's toolchain image**: `./in-toolchain <command>`, pinned in `toolchain-image`. `./in-toolchain ./check` runs every check CI runs.
- **Images are pinned by digest**, and actions by commit SHA. Workflows stay zizmor-clean, with the least token permissions and no `pull_request_target`.
- **`known-differences.jsonl` only shrinks**, except when a person accepts a new difference; the commit adding it says why.
- **A detection only Debar makes is never a false positive.** It passes only when the reference confirms it: scanning the object Debar detected it on alone, with every limit the run did not set raised, the reference reports the same signature. A listed cause never passes one. The only exception is a person's decision on one occurrence, recorded in `debar-additions.jsonl` with its evidence, and it should stay rare. On the clean files (`clean-files.yml`) any detection Debar makes that the reference does not is a failure, with no exception.
- **`debar-additions.jsonl` grows only by review.** An object only Debar reached is an addition, not a regression; a rule line for its kind is added only when a person has reviewed that kind, and its `cause` names the reference's defect or resource limit as its public behaviour shows it, never its internals.

## Commits

- Sign off every commit under the Developer Certificate of Origin: `git commit -s`.
- The message says what changed and why. Code and names say what the system is now, not how it got here.
- A commit, pull request, issue or comment never credits a tool or an AI as author or co-author: no `Co-Authored-By` trailer for one, no "Generated with" line.
