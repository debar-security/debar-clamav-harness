# debar-clamav-harness: instructions for every coding agent

What this repository is and how its parts fit: [README.md](README.md).

## Rules

- **Debar's guidelines apply here.** Read [CODING-GUIDELINES.md](https://github.com/debar-security/debar/blob/main/CODING-GUIDELINES.md) and [CONSTITUTION.md](https://github.com/debar-security/debar/blob/main/CONSTITUTION.md) in the Debar repository before your first change. In short: names state intent in the domain's words; no comments except `// SAFETY:` lines and tool directives; every dependency pinned with `=`; licences permissive (MIT, BSD, ISC, Zlib, Unicode, Apache-2.0, MPL-2.0); the failing test first, named for the behaviour; no `unwrap`, `expect` or `panic!` outside tests.
- **ClamAV may be named freely here**, unlike in Debar. Its code may not be copied or translated; the observer calls libclamav's public C API only.
- **The reference runs only here.** Debar's repository and CI never run ClamAV or pull an image that contains it: this repository pulls Debar and judges it once per piece of work handed in, the commit that closed each Debar issue (`poll-debar-issues`, `compare-debar.yml`), never on every Debar commit; reports a regression as an issue labelled `debar` that Debar mirrors, and publishes the databases Debar's tests fetch (`publish-databases`).
- **Nothing from Debar's private study folder comes here.** Notes on how ClamAV works inside stay private; this repository holds only what a user of ClamAV's public API and output can see.
- **Rust runs in Debar's toolchain image**: `./in-toolchain <command>`, pinned in `toolchain-image`. `./in-toolchain ./check` runs every check CI runs.
- **Images are pinned by digest**, and actions by commit SHA. Workflows stay zizmor-clean, with the least token permissions and no `pull_request_target`.
- **Malware samples never leave the run.** The coverage measurement fetches them from MalwareBazaar at run time, into a run directory outside every git work tree; they never go into a git repository, an artifact or a cache, are scanned only in containers with no network and no Docker socket (the observer's, and one per sample for Debar), are never executed, and are deleted when the run ends and at the start of the next, with `remove-samples` checking nothing is left. The harness container holds the Docker socket and runs only the harness's own code. The workflow measures only a Debar commit on Debar's `main` (a commit or plain ref name, checked with GitHub's compare API), builds it on a GitHub-hosted runner, and fetches the samples before that build reaches the self-hosted runner. Nothing the Debar command prints reaches the table. It runs only there or on a person's machine, on `workflow_dispatch` from `main`, at most once in 24 hours, and never on a `pull_request` trigger. The abuse.ch Auth-Key is a secret (`MALWAREBAZAAR_AUTH_KEY`) of the `malwarebazaar` environment, limited to `main`, seen only by the fetch step and never written to a file in a repository, a log or a commit.
- **`known-differences.jsonl` only shrinks**, except when a person accepts a new difference; the commit adding it says why.

## Commits

- Sign off every commit under the Developer Certificate of Origin: `git commit -s`.
- The message says what changed and why. Code and names say what the system is now, not how it got here.
- A commit, pull request, issue or comment never credits a tool or an AI as author or co-author: no `Co-Authored-By` trailer for one, no "Generated with" line.
