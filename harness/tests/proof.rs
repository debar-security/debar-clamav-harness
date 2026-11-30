#![allow(clippy::unwrap_used, clippy::panic)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::inputs::Inputs;
use harness::proof::{AddedDetection, Proof, ProofRequest, Unconfirmed, proof_requests, prove};
use harness::run::ComparedInput;
use harness_report::Sha256;
use sha2::{Digest as _, Sha256 as Sha256Hasher};

struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let directory =
            std::env::temp_dir().join(format!("harness-proof-test-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        Self(directory.canonicalize().unwrap())
    }

    fn file(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn content_of(bytes: &[u8]) -> Sha256 {
    Sha256::from_digest(Sha256Hasher::digest(bytes).into())
}

fn added(input: Sha256, path: Vec<Sha256>, signature: &str) -> Difference {
    Difference {
        input,
        kind: DifferenceKind::DetectionOnlyInDebar {
            path: ObjectPath(path),
            signature: signature.to_owned(),
        },
    }
}

fn compared(
    input: Sha256,
    differences: Vec<Difference>,
    debar_content: &[(Vec<Sha256>, Sha256)],
) -> ComparedInput {
    ComparedInput {
        name: "input".to_owned(),
        input,
        differences,
        reference_detections: BTreeSet::new(),
        debar_detections: BTreeSet::new(),
        debar_content: debar_content
            .iter()
            .map(|(path, content)| (ObjectPath(path.clone()), *content))
            .collect(),
    }
}

fn request(input: Sha256, signature: &str, object: Sha256, found_at: PathBuf) -> ProofRequest {
    ProofRequest {
        detection: AddedDetection {
            input,
            path: ObjectPath(vec![]),
            signature: signature.to_owned(),
        },
        object,
        found_at,
    }
}

fn report_line(object: &Path, detections: &[&str]) -> String {
    let bytes = fs::read(object).unwrap();
    serde_json::json!({
        "schema": 1,
        "id": 0,
        "parent": null,
        "depth": 0,
        "type": null,
        "size": bytes.len(),
        "sha256": content_of(&bytes).to_string(),
        "detections": detections,
        "verdict": if detections.is_empty() { "nothing_found" } else { "strong_indicator" },
        "scanner": {"name": "ClamAV", "version": "1.5.4", "databases": []},
    })
    .to_string()
}

struct ReferenceStandIn {
    reports: PathBuf,
    detections: BTreeMap<Sha256, Vec<&'static str>>,
    scanned: RefCell<Vec<Sha256>>,
}

impl ReferenceStandIn {
    fn scan(&self, inputs: &Inputs) -> Vec<PathBuf> {
        fs::create_dir_all(&self.reports).unwrap();
        inputs
            .relative_paths()
            .iter()
            .enumerate()
            .map(|(index, relative)| {
                let object = inputs.root().join(relative);
                let content = content_of(&fs::read(&object).unwrap());
                self.scanned.borrow_mut().push(content);
                let detections = self.detections.get(&content).cloned().unwrap_or_default();
                let report = self.reports.join(format!("{index}.jsonl"));
                fs::write(&report, report_line(&object, &detections)).unwrap();
                report
            })
            .collect()
    }
}

#[test]
fn a_detection_on_the_top_level_object_is_proved_on_the_input_itself() {
    let scratch = Scratch::new("top-level-request");
    let input_file = scratch.file("page.html", b"<html>page</html>");
    let input = content_of(b"<html>page</html>");
    let compared = compared(
        input,
        vec![added(input, vec![], "Html.Big")],
        &[(vec![], input)],
    );

    let requests = proof_requests(&compared, &input_file, &scratch.0.join("objects"));

    assert_eq!(
        requests,
        [ProofRequest {
            detection: AddedDetection {
                input,
                path: ObjectPath(vec![]),
                signature: "Html.Big".to_owned(),
            },
            object: input,
            found_at: input_file,
        }]
    );
}

#[test]
fn a_detection_below_the_top_level_is_proved_on_the_object_debar_exported_with_the_content_it_detected()
 {
    let scratch = Scratch::new("exported-request");
    let input = content_of(b"archive");
    let reference_child = content_of(b"reference's child");
    let debar_child = content_of(b"debar's child");
    let objects = scratch.0.join("objects");
    let compared = compared(
        input,
        vec![
            added(input, vec![reference_child], "Html.Big"),
            Difference {
                input,
                kind: DifferenceKind::DetectionOnlyInReference {
                    path: ObjectPath(vec![]),
                    signature: "Eicar".to_owned(),
                },
            },
        ],
        &[(vec![], input), (vec![reference_child], debar_child)],
    );

    let requests = proof_requests(&compared, &scratch.0.join("archive.zip"), &objects);

    assert_eq!(
        requests,
        [ProofRequest {
            detection: AddedDetection {
                input,
                path: ObjectPath(vec![reference_child]),
                signature: "Html.Big".to_owned(),
            },
            object: debar_child,
            found_at: objects.join(debar_child.to_string()),
        }]
    );
}

#[test]
fn the_reference_confirms_a_detection_by_making_it_when_it_scans_the_object_alone() {
    let scratch = Scratch::new("confirmed");
    let page = scratch.file("page.html", b"<html>big page</html>");
    let object = content_of(b"<html>big page</html>");
    let reference = ReferenceStandIn {
        reports: scratch.0.join("reports"),
        detections: BTreeMap::from([(object, vec!["Html.Other", "Html.Big"])]),
        scanned: RefCell::new(Vec::new()),
    };
    let requests = [
        request(object, "Html.Big", object, page.clone()),
        request(object, "Html.Missing", object, page),
    ];

    let proofs = prove(&requests, &scratch.0.join("gathered"), |inputs| {
        Ok(reference.scan(inputs))
    })
    .unwrap();

    assert_eq!(
        proofs.of(&requests[0].detection),
        Proof::Confirmed { object }
    );
    assert_eq!(
        proofs.of(&requests[1].detection),
        Proof::NotConfirmed(Unconfirmed::NotReportedByReference {
            object,
            reported: BTreeSet::from(["Html.Big".to_owned(), "Html.Other".to_owned()]),
        })
    );
    assert_eq!(*reference.scanned.borrow(), [object]);
}

#[test]
fn an_object_debar_did_not_export_cannot_be_proved() {
    let scratch = Scratch::new("not-exported");
    let object = content_of(b"never written");
    let requests = [request(
        object,
        "Html.Big",
        object,
        scratch.0.join("objects").join(object.to_string()),
    )];

    let proofs = prove(&requests, &scratch.0.join("gathered"), |_| {
        panic!("nothing is left to scan")
    })
    .unwrap();

    assert_eq!(
        proofs.of(&requests[0].detection),
        Proof::NotConfirmed(Unconfirmed::ObjectNotExported { object })
    );
}

#[test]
fn an_exported_object_whose_content_is_not_what_debar_reported_cannot_be_proved() {
    let scratch = Scratch::new("wrong-content");
    let object = content_of(b"what debar reported");
    let exported = scratch.file(&format!("objects/{object}"), b"something else");
    let requests = [request(object, "Html.Big", object, exported)];

    let proofs = prove(&requests, &scratch.0.join("gathered"), |_| {
        panic!("nothing is left to scan")
    })
    .unwrap();

    assert_eq!(
        proofs.of(&requests[0].detection),
        Proof::NotConfirmed(Unconfirmed::ExportedContentDiffers {
            object,
            exported: content_of(b"something else"),
        })
    );
}

#[test]
fn a_detection_no_proof_scan_was_made_for_is_not_confirmed() {
    let scratch = Scratch::new("no-scan");
    let proofs = prove(&[], &scratch.0.join("gathered"), |_| {
        panic!("nothing is left to scan")
    })
    .unwrap();

    assert_eq!(
        proofs.of(&AddedDetection {
            input: content_of(b"input"),
            path: ObjectPath(vec![]),
            signature: "Html.Big".to_owned(),
        }),
        Proof::NotConfirmed(Unconfirmed::NoProofScan)
    );
}
