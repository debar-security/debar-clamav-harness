#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use acceptance::scan_speed::benchmark_slices;

const USAGE: &str = "usage: speed-race-corpus DIRECTORY";

fn main() -> ExitCode {
    let Some(corpus) = env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match write_corpus(&corpus) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("speed-race-corpus: {message}");
            ExitCode::FAILURE
        }
    }
}

fn write_corpus(corpus: &Path) -> Result<(), String> {
    let generated = corpus.join(".generated");
    let slices = benchmark_slices(&generated).map_err(|failure| failure.0)?;
    for (kind, files) in slices {
        let folder = corpus.join(&kind);
        fs::create_dir_all(&folder).map_err(|error| format!("{}: {error}", folder.display()))?;
        for file in files {
            let name = file
                .file_name()
                .ok_or_else(|| format!("{} names no file", file.display()))?;
            fs::copy(&file, folder.join(name))
                .map_err(|error| format!("{}: {error}", file.display()))?;
        }
    }
    fs::remove_dir_all(&generated).map_err(|error| format!("{}: {error}", generated.display()))
}
