#![allow(clippy::unwrap_used)]

use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn results_directory(test: &str) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("speed-race-summary-{}-{test}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    directory
}

fn write_results(directory: &Path, reference_loads: &[f64], reference_totals: &[f64]) {
    let mut loads = String::from("round\tscanner\tload_seconds\n");
    let mut rounds = String::from("round\tkind\tscanner\tcopies\tbytes_per_copy\ttotal_seconds\n");
    for (round, (load, total)) in (1..).zip(reference_loads.iter().zip(reference_totals)) {
        writeln!(loads, "{round}\treference\t{load}\n{round}\tdebar\t0.1").unwrap();
        writeln!(
            rounds,
            "{round}\ttext\treference\t1\t100\t{total}\n{round}\ttext\tdebar\t1\t100\t1.1"
        )
        .unwrap();
    }
    fs::write(directory.join("loads.tsv"), loads).unwrap();
    fs::write(directory.join("rounds.tsv"), rounds).unwrap();
    fs::write(directory.join("machine.txt"), "architecture: x86_64\n").unwrap();
    fs::write(
        directory.join("detections.txt"),
        "same detections on 3 files\n",
    )
    .unwrap();
}

fn summary(directory: &Path) -> String {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../speed-race/summarise");
    let output = Command::new("sh")
        .arg(script)
        .arg(directory)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn text_row(summary: &str) -> &str {
    summary
        .lines()
        .find(|line| line.starts_with("| text |"))
        .unwrap()
}

#[test]
fn a_scanners_load_is_the_median_of_its_load_times() {
    let directory = results_directory("median-load");
    write_results(&directory, &[4.0, 1.0, 100.0, 3.0, 2.0], &[13.0; 5]);
    let summary = summary(&directory);
    assert!(text_row(&summary).contains("| 10× |"), "{summary}");
}

#[test]
fn the_ratio_columns_name_the_lowest_and_highest_ratio() {
    let directory = results_directory("ratio-columns");
    write_results(&directory, &[3.0; 5], &[8.0, 13.0, 13.0, 13.0, 23.0]);
    let summary = summary(&directory);
    assert!(
        summary.contains("| Lowest ratio | Highest ratio |"),
        "{summary}"
    );
    assert!(
        text_row(&summary).contains("| 10× | 5.0× | 20× |"),
        "{summary}"
    );
}

#[test]
fn each_kind_is_labelled_with_what_it_measures() {
    let directory = results_directory("labels");
    write_results(&directory, &[3.0; 5], &[13.0; 5]);
    let summary = summary(&directory);
    assert!(
        text_row(&summary).starts_with("| text | plain text |"),
        "{summary}"
    );
}

#[test]
fn the_summary_carries_the_detection_check_and_the_machine_record() {
    let directory = results_directory("records");
    write_results(&directory, &[3.0; 5], &[13.0; 5]);
    let summary = summary(&directory);
    assert!(summary.contains("same detections on 3 files"), "{summary}");
    assert!(summary.contains("architecture: x86_64"), "{summary}");
}
