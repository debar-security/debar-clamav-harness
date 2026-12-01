#![allow(clippy::unwrap_used, clippy::panic)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::inputs::Inputs;
use harness::observer::ObserverError;
use harness::proof::{
    AddedDetection, Confirmation, Proof, ProofReference, ProofRequest, Unconfirmed, proof_requests,
    prove,
};
use harness::run::ComparedInput;
use harness_report::{Sha256, Verdict};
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

    fn export(&self, content: &[u8]) {
        self.file(&format!("objects/{}", content_of(content)), content);
    }

    fn request(&self, input: &[u8], chain: &[&[u8]], signature: &str) -> ProofRequest {
        let input_file = self.file(&format!("inputs/{}", content_of(input)), input);
        ProofRequest {
            detection: AddedDetection {
                input: content_of(input),
                debar_path: ObjectPath(chain.iter().map(|object| content_of(object)).collect()),
                signature: signature.to_owned(),
            },
            input_file,
            exported_objects: self.0.join("objects"),
        }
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

struct Seen {
    verdict: Verdict,
    objects: Vec<(&'static [u8], Option<u64>, Vec<&'static str>)>,
}

fn sees(verdict: Verdict, objects: &[(&'static [u8], Option<u64>, &[&'static str])]) -> Seen {
    Seen {
        verdict,
        objects: objects
            .iter()
            .map(|(content, parent, names)| (*content, *parent, names.to_vec()))
            .collect(),
    }
}

#[derive(Default)]
struct ReferenceStandIn {
    scans: BTreeMap<Sha256, Seen>,
    extractions: BTreeMap<Sha256, Vec<&'static [u8]>>,
    trusted: BTreeSet<Sha256>,
    context_bound: BTreeSet<String>,
    scanned: RefCell<Vec<Sha256>>,
    probed: RefCell<Vec<Sha256>>,
}

impl ReferenceStandIn {
    fn scanning(mut self, content: &[u8], seen: Seen) -> Self {
        self.scans.insert(content_of(content), seen);
        self
    }

    fn extracting(mut self, content: &[u8], members: &[&'static [u8]]) -> Self {
        self.extractions
            .insert(content_of(content), members.to_vec());
        self
    }

    fn trusting(mut self, content: &[u8]) -> Self {
        self.trusted.insert(content_of(content));
        self
    }

    fn bound_to_context(mut self, signature: &str) -> Self {
        self.context_bound.insert(signature.to_owned());
        self
    }

    fn scanned(&self) -> BTreeSet<Sha256> {
        self.scanned.borrow().iter().copied().collect()
    }

    fn probed(&self) -> BTreeSet<Sha256> {
        self.probed.borrow().iter().copied().collect()
    }
}

fn report_text(content: Sha256, size: usize, seen: Option<&Seen>) -> String {
    let lines: Vec<String> = match seen {
        None => vec![report_line(
            0,
            None,
            content,
            size,
            &[],
            Some(Verdict::NothingFound),
        )],
        Some(seen) => seen
            .objects
            .iter()
            .zip(0..)
            .map(|((bytes, parent, names), id)| {
                report_line(
                    id,
                    *parent,
                    if id == 0 { content } else { content_of(bytes) },
                    bytes.len(),
                    names,
                    (id == 0).then_some(seen.verdict),
                )
            })
            .collect(),
    };
    lines.join("\n")
}

fn report_line(
    id: u64,
    parent: Option<u64>,
    content: Sha256,
    size: usize,
    names: &[&str],
    verdict: Option<Verdict>,
) -> String {
    let mut line = serde_json::json!({
        "schema": 1,
        "id": id,
        "parent": parent,
        "depth": u32::from(parent.is_some()),
        "type": null,
        "size": size,
        "sha256": content.to_string(),
        "detections": names,
    });
    if let Some(verdict) = verdict {
        let fields = line.as_object_mut().unwrap();
        fields.insert("verdict".to_owned(), serde_json::to_value(verdict).unwrap());
        fields.insert(
            "scanner".to_owned(),
            serde_json::json!({"name": "ClamAV", "version": "1.5.4", "databases": []}),
        );
        serde_json::json!({"name": "ClamAV", "version": "1.5.4", "databases": []});
    }
    line.to_string()
}

impl ProofReference for ReferenceStandIn {
    fn scan_with_limits_raised(
        &self,
        objects: &Inputs,
        reports: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        fs::create_dir_all(reports).unwrap();
        Ok(objects
            .relative_paths()
            .iter()
            .enumerate()
            .map(|(index, relative)| {
                let bytes = fs::read(objects.root().join(relative)).unwrap();
                let content = content_of(&bytes);
                self.scanned.borrow_mut().push(content);
                let report = reports.join(format!("{index}.jsonl"));
                fs::write(
                    &report,
                    report_text(content, bytes.len(), self.scans.get(&content)),
                )
                .unwrap();
                report
            })
            .collect())
    }

    fn probe_trust(
        &self,
        objects: &Inputs,
        probe: &Path,
        reports: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        let probe_lines = fs::read_to_string(probe).unwrap();
        fs::create_dir_all(reports).unwrap();
        Ok(objects
            .relative_paths()
            .iter()
            .enumerate()
            .map(|(index, relative)| {
                let bytes = fs::read(objects.root().join(relative)).unwrap();
                let content = content_of(&bytes);
                self.probed.borrow_mut().push(content);
                let probe_line = format!("{content}:{}:{TRUST_PROBE}", bytes.len());
                let (verdict, names): (Verdict, &[&str]) = if self.trusted.contains(&content) {
                    (Verdict::Trusted, &[])
                } else if probe_lines.lines().any(|line| line == probe_line) {
                    (Verdict::StrongIndicator, &[TRUST_PROBE_REPORTED])
                } else {
                    (Verdict::NothingFound, &[])
                };
                let report = reports.join(format!("{index}.jsonl"));
                fs::write(
                    &report,
                    report_line(0, None, content, bytes.len(), names, Some(verdict)),
                )
                .unwrap();
                report
            })
            .collect())
    }

    fn context_bound_signatures(&self) -> Result<BTreeSet<String>, ObserverError> {
        Ok(self.context_bound.clone())
    }

    fn extract_independently(
        &self,
        objects: &Inputs,
        extracted: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        Ok(objects
            .relative_paths()
            .iter()
            .enumerate()
            .map(|(index, relative)| {
                let content = content_of(&fs::read(objects.root().join(relative)).unwrap());
                let members = extracted.join(index.to_string());
                fs::create_dir_all(&members).unwrap();
                for (number, member) in self
                    .extractions
                    .get(&content)
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    fs::create_dir_all(members.join("nested")).unwrap();
                    fs::write(members.join("nested").join(number.to_string()), member).unwrap();
                }
                members
            })
            .collect())
    }
}

const TRUST_PROBE: &str = "Harness.Trust-Probe";
const TRUST_PROBE_REPORTED: &str = "Harness.Trust-Probe.UNOFFICIAL";
const ARCHIVE: &[u8] = b"an archive the reference opens";
const ZIP64: &[u8] = b"a ZIP64 archive the reference cannot open";
const ENTRY: &[u8] = b"<html>an entry</html>";
const CARVED: &[u8] = b"<html>bytes Debar carved wrongly</html>";

fn proof_of(scratch: &Scratch, request: &ProofRequest, reference: &ReferenceStandIn) -> Proof {
    prove(
        std::slice::from_ref(request),
        &scratch.0.join("work"),
        reference,
    )
    .unwrap()
    .of(&request.detection)
}

#[test]
fn a_detection_is_proved_by_the_reference_making_it_on_the_same_content_in_its_own_run_over_the_whole_input()
 {
    let scratch = Scratch::new("whole-input");
    let request = scratch.request(ARCHIVE, &[ENTRY], "Html.Big");
    let reference = ReferenceStandIn::default().scanning(
        ARCHIVE,
        sees(
            Verdict::StrongIndicator,
            &[(ARCHIVE, None, &[]), (ENTRY, Some(0), &["Html.Big"])],
        ),
    );

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::Confirmed(Confirmation::InWholeInput {
            object: content_of(ENTRY)
        })
    );
    assert_eq!(reference.scanned(), BTreeSet::from([content_of(ARCHIVE)]));
}

#[test]
fn a_detection_on_content_the_reference_reached_in_the_whole_input_without_making_it_is_not_confirmed()
 {
    let scratch = Scratch::new("reached-not-reported");
    let request = scratch.request(ARCHIVE, &[ENTRY], "Html.Big");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(
                Verdict::PotentiallyUnwanted,
                &[(ARCHIVE, None, &[]), (ENTRY, Some(0), &["PUA.Html.Other"])],
            ),
        )
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        )
        .extracting(ARCHIVE, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput {
            object: content_of(ENTRY),
            reported: BTreeSet::from(["PUA.Html.Other".to_owned()]),
        })
    );
    assert_eq!(reference.scanned(), BTreeSet::from([content_of(ARCHIVE)]));
}

#[test]
fn a_detection_on_a_top_level_object_is_proved_only_by_the_whole_input_run() {
    let scratch = Scratch::new("top-level");
    let request = scratch.request(ENTRY, &[], "Html.Big");
    let reference = ReferenceStandIn::default();

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput {
            object: content_of(ENTRY),
            reported: BTreeSet::new(),
        })
    );
}

#[test]
fn no_detection_passes_in_an_input_the_reference_trusts() {
    let scratch = Scratch::new("input-trusted");
    let request = scratch.request(ARCHIVE, &[ENTRY], "Html.Big");
    let reference = ReferenceStandIn::default().scanning(
        ARCHIVE,
        sees(
            Verdict::Trusted,
            &[(ARCHIVE, None, &[]), (ENTRY, Some(0), &["Html.Big"])],
        ),
    );

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::InputTrusted {
            input: content_of(ARCHIVE)
        })
    );
}

#[test]
fn bytes_debar_carved_that_no_independent_extractor_finds_in_the_input_cannot_be_proved_even_when_the_reference_detects_them_alone()
 {
    let scratch = Scratch::new("carve-defect");
    let request = scratch.request(ZIP64, &[CARVED], "Html.Big");
    scratch.export(CARVED);
    let reference = ReferenceStandIn::default()
        .scanning(
            CARVED,
            sees(Verdict::StrongIndicator, &[(CARVED, None, &["Html.Big"])]),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotIndependentlyExtracted {
            container: content_of(ZIP64),
            object: content_of(CARVED),
        })
    );
    assert!(!reference.scanned().contains(&content_of(CARVED)));
}

#[test]
fn an_object_the_reference_never_reaches_is_proved_by_independent_extraction_and_the_reference_detecting_it_alone()
 {
    let scratch = Scratch::new("extracted");
    let request = scratch.request(ARCHIVE, &[ZIP64, ENTRY], "Html.Big");
    scratch.export(ZIP64);
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[(ARCHIVE, None, &[]), (ZIP64, Some(0), &[])],
            ),
        )
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(ENTRY),
            scanned_in: content_of(ENTRY),
        })
    );
    assert_eq!(
        reference.scanned(),
        BTreeSet::from([content_of(ARCHIVE), content_of(ZIP64), content_of(ENTRY)])
    );
    assert_eq!(
        reference.probed(),
        BTreeSet::from([content_of(ARCHIVE), content_of(ZIP64)])
    );
}

#[test]
fn an_input_the_reference_trusts_cannot_hold_a_proved_object_even_when_nothing_in_its_own_run_alerts()
 {
    let scratch = Scratch::new("input-trusted-silently");
    let request = scratch.request(ZIP64, &[ENTRY], "Html.Big");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .trusting(ZIP64)
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::AncestorTrusted {
            ancestor: content_of(ZIP64)
        })
    );
}

#[test]
fn a_signature_bound_to_its_container_is_never_proved_on_the_object_scanned_alone() {
    let scratch = Scratch::new("context-bound-alone");
    let request = scratch.request(ZIP64, &[ENTRY], "Img.TopLevelOnly");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .bound_to_context("Img.TopLevelOnly")
        .scanning(
            ENTRY,
            sees(
                Verdict::StrongIndicator,
                &[(ENTRY, None, &["Img.TopLevelOnly"])],
            ),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NeedsItsContext {
            object: content_of(ENTRY),
            signature: "Img.TopLevelOnly".to_owned(),
        })
    );
}

#[test]
fn an_object_whose_ancestor_the_reference_trusts_alone_cannot_be_proved() {
    let scratch = Scratch::new("ancestor-trusted");
    let request = scratch.request(ZIP64, &[ARCHIVE, ENTRY], "Html.Big");
    scratch.export(ARCHIVE);
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .trusting(ARCHIVE)
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        )
        .extracting(ZIP64, &[ARCHIVE])
        .extracting(ARCHIVE, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::AncestorTrusted {
            ancestor: content_of(ARCHIVE)
        })
    );
}

#[test]
fn a_signature_that_needs_its_container_is_proved_in_the_nearest_ancestor_that_carries_that_context()
 {
    let scratch = Scratch::new("context");
    let request = scratch.request(ZIP64, &[ARCHIVE, ENTRY], "Html.InArchive");
    scratch.export(ARCHIVE);
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .bound_to_context("Html.InArchive")
        .scanning(
            ENTRY,
            sees(
                Verdict::StrongIndicator,
                &[(ENTRY, None, &["Html.InArchive"])],
            ),
        )
        .scanning(
            ARCHIVE,
            sees(
                Verdict::StrongIndicator,
                &[(ARCHIVE, None, &[]), (ENTRY, Some(0), &["Html.InArchive"])],
            ),
        )
        .extracting(ZIP64, &[ARCHIVE])
        .extracting(ARCHIVE, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(ENTRY),
            scanned_in: content_of(ARCHIVE),
        })
    );
}

#[test]
fn an_object_extracted_independently_that_the_reference_does_not_detect_in_any_context_is_not_confirmed()
 {
    let scratch = Scratch::new("never-detected");
    let request = scratch.request(ZIP64, &[ENTRY], "Html.Big");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .scanning(
            ENTRY,
            sees(
                Verdict::PotentiallyUnwanted,
                &[(ENTRY, None, &["PUA.Other"])],
            ),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotReportedAlone {
            object: content_of(ENTRY),
            reported: BTreeSet::from(["PUA.Other".to_owned()]),
        })
    );
}

#[test]
fn an_object_debar_did_not_export_cannot_be_proved_where_the_reference_never_reaches_it() {
    let scratch = Scratch::new("not-exported");
    let request = scratch.request(ZIP64, &[ENTRY], "Html.Big");
    let reference = ReferenceStandIn::default().extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ObjectNotExported {
            object: content_of(ENTRY)
        })
    );
}

#[test]
fn an_exported_object_whose_content_is_not_what_debar_reported_cannot_be_proved() {
    let scratch = Scratch::new("wrong-content");
    let request = scratch.request(ZIP64, &[ENTRY], "Html.Big");
    scratch.file(&format!("objects/{}", content_of(ENTRY)), CARVED);
    let reference = ReferenceStandIn::default().extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ExportedContentDiffers {
            object: content_of(ENTRY),
            exported: content_of(CARVED),
        })
    );
}

#[test]
fn a_detection_no_proof_scan_was_made_for_is_not_confirmed() {
    let scratch = Scratch::new("no-scan");
    let proofs = prove(&[], &scratch.0.join("work"), &ReferenceStandIn::default()).unwrap();

    assert_eq!(
        proofs.of(&AddedDetection {
            input: content_of(b"input"),
            debar_path: ObjectPath(vec![]),
            signature: "Html.Big".to_owned(),
        }),
        Proof::NotConfirmed(Unconfirmed::NoProofScan)
    );
}

#[test]
fn every_kind_of_detection_only_debar_makes_asks_for_a_proof_on_debar_s_own_object() {
    let input = content_of(b"input");
    let child = content_of(b"child");
    let kinds = [
        DifferenceKind::DetectionOnlyInDebar {
            path: ObjectPath(vec![content_of(b"reference's child")]),
            debar_path: ObjectPath(vec![child]),
            signature: "Html.Big".to_owned(),
        },
        DifferenceKind::DetectionNotReportedByReference {
            debar_path: ObjectPath(vec![child]),
            signature: "Html.Other".to_owned(),
        },
        DifferenceKind::DetectionOfAnotherClass {
            debar_path: ObjectPath(vec![child]),
            signature: "PUA.Html".to_owned(),
        },
        DifferenceKind::DetectionOnlyInReference {
            path: ObjectPath(vec![]),
            signature: "Eicar".to_owned(),
        },
    ];
    let compared = ComparedInput {
        name: "input".to_owned(),
        input,
        differences: kinds
            .into_iter()
            .map(|kind| Difference { input, kind })
            .collect(),
        reference_detections: BTreeSet::new(),
        debar_detections: BTreeSet::new(),
    };

    let requests = proof_requests(&compared, Path::new("input"), Path::new("objects"));

    let asked: Vec<(ObjectPath, String)> = requests
        .into_iter()
        .map(|request| (request.detection.debar_path, request.detection.signature))
        .collect();
    assert_eq!(
        asked,
        [
            (ObjectPath(vec![child]), "Html.Big".to_owned()),
            (ObjectPath(vec![child]), "Html.Other".to_owned()),
            (ObjectPath(vec![child]), "PUA.Html".to_owned()),
        ]
    );
}
