#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use harness::difference::{Difference, DifferenceKind, ObjectPath};
use harness::inputs::Inputs;
use harness::observer::ObserverError;
use harness::proof::{
    AddedDetection, Confirmation, ExtractedLink, Extractor, FoundObject, ObjectRequest, Proof,
    ProofError, ProofReference, ProofRequest, Proofs, ProvableIn, ReachedElsewhere, ScannedAlone,
    Told, Unconfirmed, find_objects, proof_requests, prove,
};
use harness::ratchet::{Additions, KnownDifferences, judge};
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
            provable_in: ProvableIn::WholeInputOrAlone,
        }
    }

    fn first_match_request(&self, input: &[u8], chain: &[&[u8]], signature: &str) -> ProofRequest {
        ProofRequest {
            provable_in: ProvableIn::WholeInputOnly,
            ..self.request(input, chain, signature)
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
    file_type: Option<&'static str>,
    verdict: Verdict,
    objects: Vec<(&'static [u8], Option<u64>, Vec<&'static str>)>,
    never_scanned: Vec<usize>,
}

impl Seen {
    fn never_scanning(mut self, objects: &[usize]) -> Self {
        self.never_scanned = objects.to_vec();
        self
    }

    fn typed(mut self, file_type: &'static str) -> Self {
        self.file_type = Some(file_type);
        self
    }
}

fn sees(verdict: Verdict, objects: &[(&'static [u8], Option<u64>, &[&'static str])]) -> Seen {
    Seen {
        file_type: None,
        verdict,
        objects: objects
            .iter()
            .map(|(content, parent, names)| (*content, *parent, names.to_vec()))
            .collect(),
        never_scanned: Vec::new(),
    }
}

struct ReferenceStandIn {
    scans: BTreeMap<Sha256, Seen>,
    as_data: BTreeMap<Sha256, Seen>,
    extractions: BTreeMap<Sha256, Vec<(Extractor, &'static [u8])>>,
    uninstallers: BTreeMap<Sha256, Vec<(Sha256, &'static [u8])>>,
    opened: BTreeSet<(Sha256, Extractor)>,
    refused_every_member: BTreeSet<Sha256>,
    uncredited_attachments: BTreeSet<Sha256>,
    stopped: BTreeSet<(Sha256, Extractor)>,
    unfinished_extractions: BTreeSet<Sha256>,
    unreadable_extractions: BTreeSet<Sha256>,
    trusted: BTreeSet<Sha256>,
    probes_reaching_a_limit: BTreeSet<Sha256>,
    context_bound: BTreeSet<String>,
    extended_signatures: Option<Vec<String>>,
    without_start_up_programs: Option<BTreeMap<Sha256, Seen>>,
    scanned: RefCell<Vec<Sha256>>,
    scanned_as_data: RefCell<Vec<Sha256>>,
    probed: RefCell<Vec<Sha256>>,
    extracted_from: RefCell<Vec<Sha256>>,
}

impl Default for ReferenceStandIn {
    fn default() -> Self {
        Self {
            scans: BTreeMap::new(),
            as_data: BTreeMap::new(),
            extractions: BTreeMap::new(),
            uninstallers: BTreeMap::new(),
            opened: BTreeSet::new(),
            refused_every_member: BTreeSet::new(),
            uncredited_attachments: BTreeSet::new(),
            stopped: BTreeSet::new(),
            unfinished_extractions: BTreeSet::new(),
            unreadable_extractions: BTreeSet::new(),
            trusted: BTreeSet::new(),
            probes_reaching_a_limit: BTreeSet::new(),
            context_bound: BTreeSet::from(["Unrelated.InArchive-1".to_owned()]),
            extended_signatures: Some(Vec::new()),
            without_start_up_programs: None,
            scanned: RefCell::default(),
            scanned_as_data: RefCell::default(),
            probed: RefCell::default(),
            extracted_from: RefCell::default(),
        }
    }
}

impl ReferenceStandIn {
    fn scanning(mut self, content: &[u8], seen: Seen) -> Self {
        self.scans.insert(content_of(content), seen);
        self
    }

    fn seeing_as_data(mut self, content: &[u8], seen: Seen) -> Self {
        self.as_data.insert(content_of(content), seen);
        self
    }

    fn extracting(self, content: &[u8], members: &[&'static [u8]]) -> Self {
        self.extracting_with(Extractor::Zip, content, members)
    }

    fn extracting_attachments(self, content: &[u8], members: &[&'static [u8]]) -> Self {
        self.extracting_with(Extractor::PdfAttachments, content, members)
    }

    fn extracting_with(
        mut self,
        extractor: Extractor,
        content: &[u8],
        members: &[&'static [u8]],
    ) -> Self {
        self.opened.insert((content_of(content), extractor));
        self.extractions
            .entry(content_of(content))
            .or_default()
            .extend(members.iter().map(|member| (extractor, *member)));
        self
    }

    fn writing_an_uninstaller(
        mut self,
        program: &[u8],
        installer: &[u8],
        uninstaller: &'static [u8],
    ) -> Self {
        self.uninstallers
            .entry(content_of(program))
            .or_default()
            .push((content_of(installer), uninstaller));
        self
    }

    fn opening_without_extracting(mut self, content: &[u8], extractor: Extractor) -> Self {
        self.opened.insert((content_of(content), extractor));
        self
    }

    fn listing_members_and_refusing_them_all(mut self, content: &[u8]) -> Self {
        self.refused_every_member.insert(content_of(content));
        self
    }

    fn listing_attachments_and_crediting_none(mut self, content: &[u8]) -> Self {
        self.opened
            .insert((content_of(content), Extractor::PdfAttachments));
        self.uncredited_attachments.insert(content_of(content));
        self
    }

    fn stopped_by_a_limit(mut self, content: &[u8], extractor: Extractor) -> Self {
        self.stopped.insert((content_of(content), extractor));
        self
    }

    fn leaving_the_extraction_unfinished(mut self, content: &[u8]) -> Self {
        self.unfinished_extractions.insert(content_of(content));
        self
    }

    fn extracting_into_an_unreadable_directory(mut self, content: &[u8]) -> Self {
        self.unreadable_extractions.insert(content_of(content));
        self
    }

    fn knowing_no_context_bound_signatures(mut self) -> Self {
        self.context_bound.clear();
        self
    }

    fn extracted_from(&self) -> BTreeSet<Sha256> {
        self.extracted_from.borrow().iter().copied().collect()
    }

    fn trusting(mut self, content: &[u8]) -> Self {
        self.trusted.insert(content_of(content));
        self
    }

    fn probing_into_a_limit(mut self, content: &[u8]) -> Self {
        self.probes_reaching_a_limit.insert(content_of(content));
        self
    }

    fn bound_to_context(mut self, signature: &str) -> Self {
        self.context_bound.insert(signature.to_owned());
        self
    }

    fn loading_extended_signatures(mut self, lines: &[&str]) -> Self {
        self.extended_signatures = Some(lines.iter().map(|line| (*line).to_owned()).collect());
        self
    }

    fn loading_other_databases_as_well(mut self) -> Self {
        self.extended_signatures = None;
        self
    }

    fn scanned_as_data(&self) -> BTreeSet<Sha256> {
        self.scanned_as_data.borrow().iter().copied().collect()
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
            0,
            content,
            size,
            &[],
            Some((Verdict::NothingFound, None)),
        )],
        Some(seen) => seen
            .objects
            .iter()
            .zip(0..)
            .map(|((bytes, parent, names), id)| {
                let line = report_line(
                    id,
                    *parent,
                    depth_of(seen, *parent),
                    if id == 0 { content } else { content_of(bytes) },
                    bytes.len(),
                    names,
                    (id == 0).then_some((seen.verdict, seen.file_type)),
                );
                if seen
                    .never_scanned
                    .iter()
                    .any(|index| u64::try_from(*index).unwrap() == id)
                {
                    let mut object: serde_json::Value = serde_json::from_str(&line).unwrap();
                    object["type"] = "CL_TYPE_IGNORED".into();
                    return object.to_string();
                }
                line
            })
            .collect(),
    };
    lines.join("\n")
}

fn depth_of(seen: &Seen, mut parent: Option<u64>) -> u32 {
    let mut depth = 0;
    while let Some(id) = parent {
        depth += 1;
        parent = seen.objects[usize::try_from(id).unwrap()].1;
    }
    depth
}

fn report_line(
    id: u64,
    parent: Option<u64>,
    depth: u32,
    content: Sha256,
    size: usize,
    names: &[&str],
    top_level: Option<(Verdict, Option<&str>)>,
) -> String {
    let mut line = serde_json::json!({
        "schema": 1,
        "id": id,
        "parent": parent,
        "depth": depth,
        "type": top_level.and_then(|(_, file_type)| file_type),
        "size": size,
        "sha256": content.to_string(),
        "detections": names,
    });
    if let Some((verdict, _)) = top_level {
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

fn reports_of(
    objects: &Inputs,
    reports: &Path,
    seen: &BTreeMap<Sha256, Seen>,
    scanned: &RefCell<Vec<Sha256>>,
) -> Vec<PathBuf> {
    fs::create_dir_all(reports).unwrap();
    objects
        .relative_paths()
        .iter()
        .enumerate()
        .map(|(index, relative)| {
            let bytes = fs::read(objects.root().join(relative)).unwrap();
            let content = content_of(&bytes);
            scanned.borrow_mut().push(content);
            let report = reports.join(format!("{index}.jsonl"));
            fs::write(
                &report,
                report_text(content, bytes.len(), seen.get(&content)),
            )
            .unwrap();
            report
        })
        .collect()
}

impl ProofReference for ReferenceStandIn {
    fn scan_with_limits_raised(
        &self,
        objects: &Inputs,
        reports: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        Ok(reports_of(objects, reports, &self.scans, &self.scanned))
    }

    fn scan_as_data(
        &self,
        objects: &Inputs,
        reports: &Path,
    ) -> Result<Vec<PathBuf>, ObserverError> {
        Ok(reports_of(
            objects,
            reports,
            &self.as_data,
            &self.scanned_as_data,
        ))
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
                } else if self.probes_reaching_a_limit.contains(&content) {
                    (
                        Verdict::StrongIndicator,
                        &[TRUST_PROBE_REPORTED, "Heuristics.Limits.Exceeded.MaxFiles"],
                    )
                } else if probe_lines.lines().any(|line| line == probe_line) {
                    (Verdict::StrongIndicator, &[TRUST_PROBE_REPORTED])
                } else {
                    (Verdict::NothingFound, &[])
                };
                let report = reports.join(format!("{index}.jsonl"));
                fs::write(
                    &report,
                    report_line(
                        0,
                        None,
                        0,
                        content,
                        bytes.len(),
                        names,
                        Some((verdict, None)),
                    ),
                )
                .unwrap();
                report
            })
            .collect())
    }

    fn scan_without_start_up_programs(
        &self,
        objects: &Inputs,
        _databases: &Path,
        reports: &Path,
    ) -> Result<Option<Vec<PathBuf>>, ObserverError> {
        Ok(self
            .without_start_up_programs
            .as_ref()
            .map(|scans| reports_of(objects, reports, scans, &RefCell::default())))
    }

    fn context_bound_signatures(&self) -> Result<BTreeSet<String>, ObserverError> {
        Ok(self.context_bound.clone())
    }

    fn signatures_if_all_are_extended(&self) -> Result<Option<Vec<String>>, ObserverError> {
        Ok(self.extended_signatures.clone())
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
                self.extracted_from.borrow_mut().push(content);
                let members = extracted.join(format!("{content}-{index}"));
                fs::create_dir_all(&members).unwrap();
                for (number, (extractor, member)) in self
                    .extractions
                    .get(&content)
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    let directory = members.join(extractor.name());
                    fs::create_dir_all(directory.join("nested")).unwrap();
                    fs::write(directory.join("nested").join(number.to_string()), member).unwrap();
                }
                for (number, (installer, uninstaller)) in self
                    .uninstallers
                    .get(&content)
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    let directory = members
                        .join(Extractor::NsisUninstallers.name())
                        .join(installer.to_string());
                    fs::create_dir_all(&directory).unwrap();
                    fs::write(directory.join(number.to_string()), uninstaller).unwrap();
                }
                for (opened, extractor) in &self.opened {
                    if *opened == content {
                        fs::write(members.join(format!("{}.opened", extractor.name())), b"")
                            .unwrap();
                    }
                }
                if self.refused_every_member.contains(&content) {
                    fs::write(
                        members.join("zip.failed"),
                        b"1\tunsafe-name\t../zip.opened\n",
                    )
                    .unwrap();
                }
                for (stopped, extractor) in &self.stopped {
                    if *stopped == content {
                        fs::write(members.join(format!("{}.stopped", extractor.name())), b"")
                            .unwrap();
                    }
                }
                if self.uncredited_attachments.contains(&content) {
                    fs::write(
                        members.join("pdf-attachments.failed"),
                        b"1\tpdf-does-not-start-at-its-first-byte\tentry.html\n",
                    )
                    .unwrap();
                }
                if !self.unfinished_extractions.contains(&content) {
                    fs::write(members.join("extraction.finished"), b"").unwrap();
                }
                if self.unreadable_extractions.contains(&content) {
                    std::os::unix::fs::symlink(
                        members.join("nowhere"),
                        members.join(Extractor::Zip.name()),
                    )
                    .unwrap();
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
const INVENTED: &[u8] = b"a container Debar invented";
const NESTED: &[u8] = b"an archive the reference opens elsewhere in the input";
const ATTACHING_PDF: &[u8] = b"a PDF holding an attachment the reference never extracts";

fn link(extractor: Extractor, path: &[&[u8]]) -> ExtractedLink {
    ExtractedLink {
        debar_path: ObjectPath(path.iter().map(|object| content_of(object)).collect()),
        extractors: BTreeSet::from([extractor]),
    }
}

fn zip_link(path: &[&[u8]]) -> ExtractedLink {
    link(Extractor::Zip, path)
}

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
        Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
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
            links: vec![zip_link(&[ZIP64, ENTRY])],
            reached_elsewhere_without_it: vec![],
        })
    );
    assert_eq!(
        reference.extracted_from(),
        BTreeSet::from([content_of(ARCHIVE), content_of(ZIP64)])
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
            links: vec![zip_link(&[ARCHIVE]), zip_link(&[ARCHIVE, ENTRY])],
            reached_elsewhere_without_it: vec![],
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
fn each_input_is_judged_on_its_own_export_of_an_object_another_input_shares() {
    const OTHER_ZIP64: &[u8] = b"another ZIP64 archive the reference cannot open";
    for wrong_export_first in [false, true] {
        let scratch = Scratch::new(&format!("own-export-{wrong_export_first}"));
        let right = scratch.request(ZIP64, &[ENTRY], "Html.Big");
        let mut wrong = scratch.request(OTHER_ZIP64, &[ENTRY], "Html.Big");
        wrong.exported_objects = scratch.0.join("other-objects");
        scratch.export(ENTRY);
        scratch.file(&format!("other-objects/{}", content_of(ENTRY)), CARVED);
        let reference = ReferenceStandIn::default()
            .scanning(
                ENTRY,
                sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
            )
            .extracting(ZIP64, &[ENTRY])
            .extracting(OTHER_ZIP64, &[ENTRY]);
        let requests = if wrong_export_first {
            vec![wrong.clone(), right.clone()]
        } else {
            vec![right.clone(), wrong.clone()]
        };

        let proofs = prove(&requests, &scratch.0.join("work"), &reference).unwrap();

        assert_eq!(
            proofs.of(&wrong.detection),
            Proof::NotConfirmed(Unconfirmed::ExportedContentDiffers {
                object: content_of(ENTRY),
                exported: content_of(CARVED),
            })
        );
        assert!(!matches!(
            proofs.of(&right.detection),
            Proof::NotConfirmed(Unconfirmed::ExportedContentDiffers { .. })
        ));
    }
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
        debar_said_which_limits_it_reached: true,
        limits_left_to_the_run: BTreeSet::new(),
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

#[test]
fn an_object_debar_invented_on_the_path_fails_even_when_a_deeper_object_is_reached_elsewhere_in_the_input()
 {
    let scratch = Scratch::new("invented-ancestor");
    let request = scratch.request(ARCHIVE, &[INVENTED, NESTED, ENTRY], "Html.Big");
    scratch.export(INVENTED);
    scratch.export(NESTED);
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[(ARCHIVE, None, &[]), (NESTED, Some(0), &[])],
            ),
        )
        .scanning(
            INVENTED,
            sees(
                Verdict::StrongIndicator,
                &[
                    (INVENTED, None, &[]),
                    (NESTED, Some(0), &[]),
                    (ENTRY, Some(1), &["Html.Big"]),
                ],
            ),
        )
        .extracting(ARCHIVE, &[NESTED])
        .extracting(INVENTED, &[NESTED])
        .extracting(NESTED, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
            container: content_of(ARCHIVE),
            object: content_of(INVENTED),
        })
    );
    assert!(!reference.scanned().contains(&content_of(INVENTED)));
    assert!(!reference.probed().contains(&content_of(INVENTED)));
    assert!(!reference.extracted_from().contains(&content_of(INVENTED)));
}

#[test]
fn the_whole_input_run_proves_a_detection_only_on_the_object_at_debar_s_position_not_on_a_copy_elsewhere()
 {
    let scratch = Scratch::new("copy-elsewhere");
    let request = scratch.request(ARCHIVE, &[ENTRY], "Html.Big");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default().scanning(
        ARCHIVE,
        sees(
            Verdict::StrongIndicator,
            &[
                (ARCHIVE, None, &[]),
                (ENTRY, Some(0), &[]),
                (NESTED, Some(0), &[]),
                (ENTRY, Some(2), &["Html.Big"]),
            ],
        ),
    );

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
fn an_object_the_whole_input_run_reaches_only_at_another_position_is_not_reached_on_debar_s_path() {
    let scratch = Scratch::new("reached-elsewhere");
    let request = scratch.request(ARCHIVE, &[ENTRY], "Html.Big");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(
                Verdict::StrongIndicator,
                &[
                    (ARCHIVE, None, &[]),
                    (NESTED, Some(0), &[]),
                    (ENTRY, Some(1), &["Html.Big"]),
                ],
            ),
        )
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        );

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotIndependentlyExtracted {
            container: content_of(ARCHIVE),
            object: content_of(ENTRY),
            verified_links: vec![],
        })
    );
    assert_eq!(reference.scanned(), BTreeSet::from([content_of(ARCHIVE)]));
}

#[test]
fn a_lone_proof_fails_when_the_reference_lists_no_signature_bound_to_its_container() {
    let scratch = Scratch::new("context-bound-unknown");
    let request = scratch.request(ZIP64, &[ENTRY], "Html.Big");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .knowing_no_context_bound_signatures()
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ContextBoundSignaturesUnknown)
    );
}

#[test]
fn a_listed_context_bound_name_binds_only_that_exact_name_not_every_name_it_begins() {
    let scratch = Scratch::new("context-bound-exact");
    let request = scratch.request(ZIP64, &[ENTRY], "Img.TopLevelOnly-2");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .bound_to_context("Img.TopLevelOnly")
        .scanning(
            ENTRY,
            sees(
                Verdict::StrongIndicator,
                &[(ENTRY, None, &["Img.TopLevelOnly-2"])],
            ),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert!(
        matches!(proof, Proof::Confirmed(_)),
        "{proof:?} should be confirmed on the object scanned alone"
    );
    assert!(reference.scanned().contains(&content_of(ENTRY)));
}

#[test]
fn a_lone_proof_names_the_extractor_that_found_each_link() {
    let scratch = Scratch::new("extractor-named");
    let request = scratch.request(ATTACHING_PDF, &[ENTRY], "Html.Big");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        )
        .extracting_attachments(ATTACHING_PDF, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(ENTRY),
            scanned_in: content_of(ENTRY),
            links: vec![link(Extractor::PdfAttachments, &[ENTRY])],
            reached_elsewhere_without_it: vec![],
        })
    );
}

const SIGNED_PE: &[u8] = b"MZ a signed program the reference trusts";
const HIDDEN: &[u8] = b"a member no independent extractor finds";
const LIMIT_REACHED: &str = "Heuristics.Limits.Exceeded.MaxRecursion";

#[test]
fn a_member_no_extractor_finds_under_an_ancestor_the_reference_trusts_fails_on_that_trust() {
    let scratch = Scratch::new("trusted-ancestor-unextractable");
    let request = scratch.request(ARCHIVE, &[SIGNED_PE, HIDDEN], "Html.Big");
    scratch.export(SIGNED_PE);
    scratch.export(HIDDEN);
    let reference = ReferenceStandIn::default().trusting(SIGNED_PE).scanning(
        ARCHIVE,
        sees(
            Verdict::NothingFound,
            &[(ARCHIVE, None, &[]), (SIGNED_PE, Some(0), &[])],
        ),
    );

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::AncestorTrusted {
            ancestor: content_of(SIGNED_PE)
        })
    );
    let differences = vec![
        Difference {
            input: content_of(ARCHIVE),
            kind: DifferenceKind::ObjectOnlyInDebar {
                path: ObjectPath(vec![content_of(SIGNED_PE), content_of(HIDDEN)]),
                debar_path: request.detection.debar_path.clone(),
                file_type: Some("CL_TYPE_HTML".to_owned()),
                container_type: Some("CL_TYPE_ZIP".to_owned()),
                detections: vec!["Html.Big".to_owned()],
            },
        },
        Difference {
            input: content_of(ARCHIVE),
            kind: DifferenceKind::DetectionOnlyInDebar {
                path: ObjectPath(vec![content_of(SIGNED_PE), content_of(HIDDEN)]),
                debar_path: request.detection.debar_path.clone(),
                signature: "Html.Big".to_owned(),
            },
        },
    ];
    let decision = serde_json::to_string(&differences[1]).unwrap();
    let lines = format!(
        "{}\n{},\"decision\":\"Kept by a person on 2026-12-01\",\"evidence\":\"No independent extractor reads this member\"}}",
        r#"{"kind":"object_only_in_debar","container_type":"CL_TYPE_ZIP","cause":"The reference does not extract ZIP64 entries","verified_cause":"zip64-entry"}"#,
        decision.strip_suffix('}').unwrap()
    );
    let proofs: Proofs = [(request.detection.clone(), proof)].into_iter().collect();

    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::read(lines.as_bytes()).unwrap(),
        &proofs,
        &BTreeSet::from([content_of(ARCHIVE)]),
        differences,
    );

    assert!(judgement.fails());
    assert!(
        judgement
            .additions
            .passing
            .iter()
            .all(|passing| AddedDetection::of(&passing.difference).is_none())
    );
}

#[test]
fn an_object_debar_did_not_export_is_proved_through_independent_extraction() {
    let scratch = Scratch::new("not-exported");
    let request = scratch.request(ZIP64, &[ENTRY], "Html.Big");
    let reference = ReferenceStandIn::default()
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
            links: vec![zip_link(&[ENTRY])],
            reached_elsewhere_without_it: vec![],
        })
    );
}

#[test]
fn a_whole_input_run_that_reached_a_limit_proves_nothing() {
    let scratch = Scratch::new("whole-input-limit");
    let request = scratch.request(ARCHIVE, &[ENTRY], "Html.Big");
    let reference = ReferenceStandIn::default().scanning(
        ARCHIVE,
        sees(
            Verdict::StrongIndicator,
            &[
                (ARCHIVE, None, &[LIMIT_REACHED]),
                (ENTRY, Some(0), &["Html.Big"]),
            ],
        ),
    );

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ProofScanReachedALimit {
            scanned: content_of(ARCHIVE),
            limits: BTreeSet::from([LIMIT_REACHED.to_owned()]),
        })
    );
}

#[test]
fn a_lone_scan_that_reached_a_limit_proves_nothing() {
    let scratch = Scratch::new("lone-limit");
    let request = scratch.request(ZIP64, &[ENTRY], "Html.Big");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .scanning(
            ENTRY,
            sees(
                Verdict::StrongIndicator,
                &[(
                    ENTRY,
                    None,
                    &["Html.Big", "Heuristics.Limits.Exceeded.MaxScanTime"],
                )],
            ),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ProofScanReachedALimit {
            scanned: content_of(ENTRY),
            limits: BTreeSet::from(["Heuristics.Limits.Exceeded.MaxScanTime".to_owned()]),
        })
    );
}

#[test]
fn a_detection_the_object_scanned_alone_lacks_fails_even_when_an_ancestor_scanned_alone_makes_it() {
    let scratch = Scratch::new("alone-lacks");
    let request = scratch.request(ZIP64, &[ARCHIVE, ENTRY], "Html.Big");
    scratch.export(ARCHIVE);
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .scanning(ENTRY, sees(Verdict::NothingFound, &[(ENTRY, None, &[])]))
        .scanning(
            ARCHIVE,
            sees(
                Verdict::StrongIndicator,
                &[(ARCHIVE, None, &[]), (ENTRY, Some(0), &["Html.Big"])],
            ),
        )
        .extracting(ZIP64, &[ARCHIVE])
        .extracting(ARCHIVE, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotReportedAlone {
            object: content_of(ENTRY),
            reported: BTreeSet::new(),
        })
    );
}

#[test]
fn content_the_whole_input_run_reaches_elsewhere_without_the_detection_fails_a_lone_proof() {
    let scratch = Scratch::new("elsewhere-without");
    let request = scratch.request(ARCHIVE, &[ZIP64, ENTRY], "Html.Big");
    scratch.export(ZIP64);
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[
                    (ARCHIVE, None, &[]),
                    (ZIP64, Some(0), &[]),
                    (NESTED, Some(0), &[]),
                    (ENTRY, Some(2), &[]),
                ],
            ),
        )
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        )
        .extracting(ARCHIVE, &[ZIP64])
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ReachedElsewhereWithoutIt {
            object: content_of(ENTRY),
            elsewhere: vec![ReachedElsewhere {
                reference_path: ObjectPath(vec![content_of(NESTED), content_of(ENTRY)]),
                reported: BTreeSet::new(),
            }],
        })
    );
}

#[test]
fn content_reached_elsewhere_without_a_context_bound_detection_leaves_no_decision_eligible_reason()
{
    let scratch = Scratch::new("elsewhere-bound");
    let request = scratch.request(ARCHIVE, &[ZIP64, ENTRY], "Html.InArchive");
    scratch.export(ZIP64);
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .bound_to_context("Html.InArchive")
        .scanning(
            ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[
                    (ARCHIVE, None, &[]),
                    (ZIP64, Some(0), &[]),
                    (NESTED, Some(0), &[]),
                    (ENTRY, Some(2), &[]),
                ],
            ),
        )
        .extracting(ARCHIVE, &[ZIP64]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ReachedElsewhereWithoutIt {
            object: content_of(ENTRY),
            elsewhere: vec![ReachedElsewhere {
                reference_path: ObjectPath(vec![content_of(NESTED), content_of(ENTRY)]),
                reported: BTreeSet::new(),
            }],
        })
    );
}

#[test]
fn a_trust_probe_that_reached_a_limit_shows_no_trust() {
    let scratch = Scratch::new("probe-limit");
    let request = scratch.request(ZIP64, &[ENTRY], "Html.Big");
    let reference = ReferenceStandIn::default()
        .probing_into_a_limit(ZIP64)
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ProofScanReachedALimit {
            scanned: content_of(ZIP64),
            limits: BTreeSet::from(["Heuristics.Limits.Exceeded.MaxFiles".to_owned()]),
        })
    );
}

#[test]
fn a_context_bound_detection_proved_in_its_container_reports_the_same_content_reached_elsewhere_without_it()
 {
    let scratch = Scratch::new("elsewhere-bound-proved");
    let request = scratch.request(ARCHIVE, &[ZIP64, ENTRY], "Html.InArchive");
    let reference = ReferenceStandIn::default()
        .bound_to_context("Html.InArchive")
        .scanning(
            ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[
                    (ARCHIVE, None, &[]),
                    (ZIP64, Some(0), &[]),
                    (NESTED, Some(0), &[]),
                    (ENTRY, Some(2), &[]),
                ],
            ),
        )
        .scanning(
            ZIP64,
            sees(
                Verdict::StrongIndicator,
                &[(ZIP64, None, &[]), (ENTRY, Some(0), &["Html.InArchive"])],
            ),
        )
        .extracting(ARCHIVE, &[ZIP64])
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    let elsewhere = vec![ReachedElsewhere {
        reference_path: ObjectPath(vec![content_of(NESTED), content_of(ENTRY)]),
        reported: BTreeSet::new(),
    }];
    assert_eq!(
        proof,
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(ENTRY),
            scanned_in: content_of(ZIP64),
            links: vec![zip_link(&[ZIP64, ENTRY])],
            reached_elsewhere_without_it: elsewhere,
        })
    );
    let Proof::Confirmed(confirmation) = proof else {
        panic!("confirmed above");
    };
    assert!(confirmation.to_string().contains("elsewhere"));
}

const VERIFIED_ENTRY: &[u8] = b"a verified ZIP64 entry, itself an archive";
const MEMBER: &[u8] = b"<html>a member of the verified entry</html>";
const OTHER_MEMBER: &[u8] = b"<html>another member of the verified entry</html>";

fn verified_entry_differences(signature: &str) -> Vec<Difference> {
    vec![
        Difference {
            input: content_of(ARCHIVE),
            kind: DifferenceKind::ObjectOnlyInDebar {
                path: ObjectPath(vec![content_of(VERIFIED_ENTRY)]),
                debar_path: ObjectPath(vec![content_of(VERIFIED_ENTRY)]),
                file_type: Some("CL_TYPE_ZIP".to_owned()),
                container_type: Some("CL_TYPE_ZIP".to_owned()),
                detections: vec![],
            },
        },
        Difference {
            input: content_of(ARCHIVE),
            kind: DifferenceKind::DetectionOnlyInDebar {
                path: ObjectPath(vec![content_of(VERIFIED_ENTRY), content_of(MEMBER)]),
                debar_path: ObjectPath(vec![content_of(VERIFIED_ENTRY), content_of(MEMBER)]),
                signature: signature.to_owned(),
            },
        },
    ]
}

fn judged_with_an_admission_and_a_decision(
    request: &ProofRequest,
    proof: Proof,
) -> harness::ratchet::Judgement {
    let differences = verified_entry_differences(&request.detection.signature);
    let decision = serde_json::to_string(&differences[1]).unwrap();
    let lines = format!(
        "{}\n{},\"decision\":\"Kept by a person on 2026-12-01\",\"evidence\":\"No independent extractor reads this member\"}}",
        r#"{"kind":"object_only_in_debar","container_type":"CL_TYPE_ZIP","cause":"The reference does not extract ZIP64 entries","verified_cause":"zip64-entry"}"#,
        decision.strip_suffix('}').unwrap()
    );
    let proofs: Proofs = [(request.detection.clone(), proof)].into_iter().collect();
    judge(
        &KnownDifferences::default(),
        &Additions::read(lines.as_bytes()).unwrap(),
        &proofs,
        &BTreeSet::from([content_of(ARCHIVE)]),
        differences,
    )
}

fn no_detection_passes(judgement: &harness::ratchet::Judgement) -> bool {
    judgement.fails()
        && judgement
            .additions
            .passing
            .iter()
            .all(|passing| AddedDetection::of(&passing.difference).is_none())
}

#[test]
fn a_decision_never_passes_a_detection_that_an_ancestor_scanned_alone_reaches_without_making() {
    let scratch = Scratch::new("ancestor-alone-contradicts");
    let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
        )
        .scanning(
            VERIFIED_ENTRY,
            sees(
                Verdict::NothingFound,
                &[(VERIFIED_ENTRY, None, &[]), (MEMBER, Some(0), &[])],
            ),
        )
        .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotReportedInContext {
            object: content_of(MEMBER),
            scanned_in: content_of(VERIFIED_ENTRY),
            reported: BTreeSet::new(),
        })
    );
    assert!(no_detection_passes(
        &judged_with_an_admission_and_a_decision(&request, proof)
    ));
}

#[test]
fn a_decision_never_passes_a_member_missing_from_a_container_an_extractor_opened() {
    let scratch = Scratch::new("opened-without-member");
    let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
        )
        .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY])
        .extracting(VERIFIED_ENTRY, &[OTHER_MEMBER]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
            container: content_of(VERIFIED_ENTRY),
            object: content_of(MEMBER),
        })
    );
    assert!(no_detection_passes(
        &judged_with_an_admission_and_a_decision(&request, proof)
    ));
}

#[test]
fn a_container_an_extractor_opened_without_extracting_anything_is_evidence_against_the_detection() {
    let scratch = Scratch::new("opened-empty");
    let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
        )
        .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY])
        .opening_without_extracting(VERIFIED_ENTRY, Extractor::Zip);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
            container: content_of(VERIFIED_ENTRY),
            object: content_of(MEMBER),
        })
    );
}

#[test]
fn a_container_whose_extractor_refused_every_member_was_opened_and_is_evidence_against_the_detection()
 {
    let scratch = Scratch::new("refused-every-member");
    let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
        )
        .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY])
        .listing_members_and_refusing_them_all(VERIFIED_ENTRY);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
            container: content_of(VERIFIED_ENTRY),
            object: content_of(MEMBER),
        })
    );
    assert!(no_detection_passes(
        &judged_with_an_admission_and_a_decision(&request, proof)
    ));
}

#[test]
fn a_decision_never_passes_a_detection_under_a_pdf_qpdf_opened_without_crediting_its_attachment() {
    let scratch = Scratch::new("pdf-opened-attachment-uncredited");
    let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
        )
        .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY])
        .listing_attachments_and_crediting_none(VERIFIED_ENTRY);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
            container: content_of(VERIFIED_ENTRY),
            object: content_of(MEMBER),
        })
    );
    assert!(no_detection_passes(
        &judged_with_an_admission_and_a_decision(&request, proof)
    ));
}

#[test]
fn a_decision_never_passes_a_member_of_a_container_an_extractor_was_stopped_on_by_a_limit() {
    for extractor in [Extractor::Zip, Extractor::PdfAttachments] {
        let scratch = Scratch::new(&format!("stopped-{}", extractor.name()));
        let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
        let reference = ReferenceStandIn::default()
            .scanning(
                ARCHIVE,
                sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
            )
            .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY])
            .stopped_by_a_limit(VERIFIED_ENTRY, extractor);

        let proof = proof_of(&scratch, &request, &reference);

        assert_eq!(
            proof,
            Proof::NotConfirmed(Unconfirmed::ExtractionStopped {
                container: content_of(VERIFIED_ENTRY),
                object: content_of(MEMBER),
            })
        );
        assert!(no_detection_passes(
            &judged_with_an_admission_and_a_decision(&request, proof)
        ));
    }
}

#[test]
fn an_extractor_stopped_after_it_opened_the_container_is_reported_as_stopped() {
    let scratch = Scratch::new("stopped-after-opening");
    let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
        )
        .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY])
        .extracting(VERIFIED_ENTRY, &[OTHER_MEMBER])
        .stopped_by_a_limit(VERIFIED_ENTRY, Extractor::Zip);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ExtractionStopped {
            container: content_of(VERIFIED_ENTRY),
            object: content_of(MEMBER),
        })
    );
    assert!(no_detection_passes(
        &judged_with_an_admission_and_a_decision(&request, proof)
    ));
}

#[test]
fn an_extraction_that_did_not_finish_fails_the_proof_loudly_rather_than_count_as_unopened() {
    let scratch = Scratch::new("extraction-unfinished");
    let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
        )
        .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY])
        .leaving_the_extraction_unfinished(VERIFIED_ENTRY);

    let proved = prove(
        std::slice::from_ref(&request),
        &scratch.0.join("work"),
        &reference,
    );

    assert!(matches!(
        proved,
        Err(ProofError::ExtractionUnfinished { .. })
    ));
}

#[test]
fn a_decision_passes_only_a_member_of_a_container_no_extractor_could_open_and_no_scan_reaches() {
    let scratch = Scratch::new("nothing-opens");
    let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
        )
        .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotIndependentlyExtracted {
            container: content_of(VERIFIED_ENTRY),
            object: content_of(MEMBER),
            verified_links: vec![ExtractedLink {
                debar_path: ObjectPath(vec![content_of(VERIFIED_ENTRY)]),
                extractors: BTreeSet::from([Extractor::Zip64Entries]),
            }],
        })
    );
    assert!(reference.scanned().contains(&content_of(VERIFIED_ENTRY)));
    assert!(!judged_with_an_admission_and_a_decision(&request, proof).fails());
}

#[test]
fn an_unreviewed_context_bound_program_refuses_every_lone_proof_and_every_decision() {
    let scratch = Scratch::new("unreviewed-program");
    let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
    let reference = ReferenceStandIn::default()
        .bound_to_context("{}")
        .scanning(
            ARCHIVE,
            sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
        )
        .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ContextBoundSignaturesUnreviewed)
    );
    assert!(no_detection_passes(
        &judged_with_an_admission_and_a_decision(&request, proof)
    ));
}

#[test]
fn an_unreviewed_context_bound_program_refuses_a_lone_proof_the_object_alone_would_make() {
    let scratch = Scratch::new("unreviewed-program-alone");
    let request = scratch.request(ZIP64, &[ENTRY], "Html.Big");
    scratch.export(ENTRY);
    let reference = ReferenceStandIn::default()
        .bound_to_context("{}")
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::ContextBoundSignaturesUnreviewed)
    );
}

#[test]
fn a_first_match_detection_the_whole_input_run_does_not_reach_is_never_proved_alone() {
    let scratch = Scratch::new("first-match-alone");
    let request = scratch.first_match_request(ZIP64, &[ENTRY], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            ENTRY,
            sees(Verdict::StrongIndicator, &[(ENTRY, None, &["Html.Big"])]),
        )
        .extracting(ZIP64, &[ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotReportedForTheFile {
            object: content_of(ENTRY),
        })
    );
    assert!(reference.extracted_from().is_empty());
}

#[test]
fn a_first_match_detection_is_proved_by_the_whole_input_run_with_every_match() {
    let scratch = Scratch::new("first-match-whole");
    let request = scratch.first_match_request(ARCHIVE, &[ENTRY], "Html.Big");
    let reference = ReferenceStandIn::default().scanning(
        ARCHIVE,
        sees(
            Verdict::StrongIndicator,
            &[
                (ARCHIVE, None, &["Html.First"]),
                (ENTRY, Some(0), &["Html.Big"]),
            ],
        ),
    );

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::Confirmed(Confirmation::InWholeInput {
            object: content_of(ENTRY)
        })
    );
}

#[test]
fn only_a_detection_the_reference_reported_another_name_beside_is_provable_only_in_the_whole_input()
{
    let input = content_of(b"input");
    let child = content_of(b"child");
    let kinds = [
        DifferenceKind::DetectionOnlyInDebar {
            path: ObjectPath(vec![child]),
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
        debar_said_which_limits_it_reached: true,
        limits_left_to_the_run: BTreeSet::new(),
    };

    let provable_in: Vec<ProvableIn> =
        proof_requests(&compared, Path::new("input"), Path::new("objects"))
            .into_iter()
            .map(|request| request.provable_in)
            .collect();

    assert_eq!(
        provable_in,
        [
            ProvableIn::WholeInputOrAlone,
            ProvableIn::WholeInputOnly,
            ProvableIn::WholeInputOnly,
        ]
    );
}

#[test]
fn an_extraction_the_harness_cannot_read_stops_the_proof_with_an_error() {
    let scratch = Scratch::new("unreadable-extraction");
    let request = scratch.request(ZIP64, &[ENTRY], "Html.Big");
    let reference = ReferenceStandIn::default().extracting_into_an_unreadable_directory(ZIP64);

    let proved = prove(
        std::slice::from_ref(&request),
        &scratch.0.join("work"),
        &reference,
    );

    assert!(proved.is_err());
}

const SELF_EXTRACTOR: &[u8] = b"MZ a self-extractor whose RAR 5 archive the reference never finds";
const RAR5_ARCHIVE: &[u8] = b"Rar!\x1a\x07\x01\x00 the archive inside the self-extractor";
const STORED_FILE: &[u8] = b"a file stored in the archive inside the self-extractor";

#[test]
fn a_file_in_a_rar_archive_inside_another_file_is_proved_link_by_link_by_the_rar_extractors() {
    let scratch = Scratch::new("rar-extra-content");
    let request = scratch.request(SELF_EXTRACTOR, &[RAR5_ARCHIVE, STORED_FILE], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            SELF_EXTRACTOR,
            sees(Verdict::NothingFound, &[(SELF_EXTRACTOR, None, &[])]),
        )
        .scanning(
            RAR5_ARCHIVE,
            sees(
                Verdict::StrongIndicator,
                &[
                    (RAR5_ARCHIVE, None, &[]),
                    (STORED_FILE, Some(0), &["Html.Big"]),
                ],
            ),
        )
        .scanning(
            STORED_FILE,
            sees(
                Verdict::StrongIndicator,
                &[(STORED_FILE, None, &["Html.Big"])],
            ),
        )
        .extracting_with(Extractor::RarExtraContent, SELF_EXTRACTOR, &[RAR5_ARCHIVE])
        .extracting_with(Extractor::Rar, RAR5_ARCHIVE, &[STORED_FILE]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(STORED_FILE),
            scanned_in: content_of(STORED_FILE),
            links: vec![
                link(Extractor::RarExtraContent, &[RAR5_ARCHIVE]),
                link(Extractor::Rar, &[RAR5_ARCHIVE, STORED_FILE]),
            ],
            reached_elsewhere_without_it: vec![],
        })
    );
    let differences = vec![
        Difference {
            input: content_of(SELF_EXTRACTOR),
            kind: DifferenceKind::ObjectOnlyInDebar {
                path: ObjectPath(vec![content_of(RAR5_ARCHIVE)]),
                debar_path: ObjectPath(vec![content_of(RAR5_ARCHIVE)]),
                file_type: Some("CL_TYPE_RAR".to_owned()),
                container_type: Some("CL_TYPE_MSEXE".to_owned()),
                detections: vec![],
            },
        },
        Difference {
            input: content_of(SELF_EXTRACTOR),
            kind: DifferenceKind::ObjectOnlyInDebar {
                path: ObjectPath(vec![content_of(RAR5_ARCHIVE), content_of(STORED_FILE)]),
                debar_path: ObjectPath(vec![content_of(RAR5_ARCHIVE), content_of(STORED_FILE)]),
                file_type: Some("CL_TYPE_HTML".to_owned()),
                container_type: Some("CL_TYPE_RAR".to_owned()),
                detections: vec!["Html.Big".to_owned()],
            },
        },
        Difference {
            input: content_of(SELF_EXTRACTOR),
            kind: DifferenceKind::DetectionOnlyInDebar {
                path: ObjectPath(vec![content_of(RAR5_ARCHIVE), content_of(STORED_FILE)]),
                debar_path: ObjectPath(vec![content_of(RAR5_ARCHIVE), content_of(STORED_FILE)]),
                signature: "Html.Big".to_owned(),
            },
        },
    ];
    let proofs: Proofs = [(request.detection.clone(), proof)].into_iter().collect();
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::read(include_str!("../../debar-additions.jsonl").as_bytes()).unwrap(),
        &proofs,
        &BTreeSet::from([content_of(SELF_EXTRACTOR)]),
        differences,
    );
    assert!(!judgement.fails(), "{:?}", judgement.additions.failing);
}

#[test]
fn a_file_the_rar_extractor_did_not_yield_from_an_archive_it_opened_is_evidence_against_the_detection()
 {
    let scratch = Scratch::new("rar-member-not-yielded");
    let request = scratch.request(SELF_EXTRACTOR, &[RAR5_ARCHIVE, STORED_FILE], "Html.Big");
    scratch.export(STORED_FILE);
    let reference = ReferenceStandIn::default()
        .scanning(
            SELF_EXTRACTOR,
            sees(Verdict::NothingFound, &[(SELF_EXTRACTOR, None, &[])]),
        )
        .scanning(
            RAR5_ARCHIVE,
            sees(Verdict::NothingFound, &[(RAR5_ARCHIVE, None, &[])]),
        )
        .extracting_with(Extractor::RarExtraContent, SELF_EXTRACTOR, &[RAR5_ARCHIVE])
        .opening_without_extracting(RAR5_ARCHIVE, Extractor::Rar);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
            container: content_of(RAR5_ARCHIVE),
            object: content_of(STORED_FILE),
        })
    );
}

const ZIP_HOLDING_THE_ARCHIVE: &[u8] = b"PK a ZIP that stores the RAR 5 archive among its members";
const ZIP_FOLDER: &[u8] = b"PK a ZIP inside it, whose member the reference types as RAR";

#[test]
fn a_rar_archive_the_reference_reaches_elsewhere_in_the_input_is_never_content_it_never_reads() {
    let scratch = Scratch::new("rar-reached-elsewhere");
    let request = scratch.request(
        ZIP_HOLDING_THE_ARCHIVE,
        &[RAR5_ARCHIVE, STORED_FILE],
        "Html.InArchive",
    );
    let reference = ReferenceStandIn::default()
        .bound_to_context("Html.InArchive")
        .scanning(
            ZIP_HOLDING_THE_ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[
                    (ZIP_HOLDING_THE_ARCHIVE, None, &[]),
                    (ZIP_FOLDER, Some(0), &[]),
                    (RAR5_ARCHIVE, Some(1), &[]),
                ],
            ),
        )
        .scanning(
            RAR5_ARCHIVE,
            sees(
                Verdict::StrongIndicator,
                &[
                    (RAR5_ARCHIVE, None, &[]),
                    (STORED_FILE, Some(0), &["Html.InArchive"]),
                ],
            ),
        )
        .extracting_with(
            Extractor::RarExtraContent,
            ZIP_HOLDING_THE_ARCHIVE,
            &[RAR5_ARCHIVE],
        )
        .extracting_with(Extractor::Rar, RAR5_ARCHIVE, &[STORED_FILE]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere {
            object: content_of(RAR5_ARCHIVE),
            elsewhere: vec![ReachedElsewhere {
                reference_path: ObjectPath(vec![content_of(ZIP_FOLDER), content_of(RAR5_ARCHIVE)]),
                reported: BTreeSet::new(),
            }],
        })
    );
}

#[test]
fn content_found_as_never_read_by_the_reference_but_reached_elsewhere_is_refused_even_for_a_context_bound_detection()
 {
    let scratch = Scratch::new("rar-object-reached-elsewhere");
    let request = scratch.request(SELF_EXTRACTOR, &[RAR5_ARCHIVE], "Rar.InExecutable");
    let reference = ReferenceStandIn::default()
        .bound_to_context("Rar.InExecutable")
        .scanning(
            SELF_EXTRACTOR,
            sees(
                Verdict::NothingFound,
                &[
                    (SELF_EXTRACTOR, None, &[]),
                    (ZIP_FOLDER, Some(0), &[]),
                    (RAR5_ARCHIVE, Some(1), &[]),
                ],
            ),
        )
        .scanning(
            RAR5_ARCHIVE,
            sees(Verdict::NothingFound, &[(RAR5_ARCHIVE, None, &[])]),
        )
        .extracting_with(Extractor::RarExtraContent, SELF_EXTRACTOR, &[RAR5_ARCHIVE]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere {
            object: content_of(RAR5_ARCHIVE),
            elsewhere: vec![ReachedElsewhere {
                reference_path: ObjectPath(vec![content_of(ZIP_FOLDER), content_of(RAR5_ARCHIVE)]),
                reported: BTreeSet::new(),
            }],
        })
    );
}

const ARCHIVE_WITH_A_TAIL: &[u8] =
    b"Rar!\x1a\x07\x01\x00 the archive inside the self-extractor, then a few more bytes";
const MARKER_JUNK_AND_ARCHIVE: &[u8] =
    b"Rar! junk Rar!\x1a\x07\x01\x00 the archive inside the self-extractor";

fn a_zip_storing(stored_member: &'static [u8]) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .bound_to_context("Html.InArchive")
        .scanning(
            ZIP_HOLDING_THE_ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[
                    (ZIP_HOLDING_THE_ARCHIVE, None, &[]),
                    (stored_member, Some(0), &[]),
                    (STORED_FILE, Some(1), &[]),
                ],
            ),
        )
        .scanning(
            RAR5_ARCHIVE,
            sees(
                Verdict::StrongIndicator,
                &[
                    (RAR5_ARCHIVE, None, &[]),
                    (STORED_FILE, Some(0), &["Html.InArchive"]),
                ],
            ),
        )
        .extracting_with(
            Extractor::RarExtraContent,
            ZIP_HOLDING_THE_ARCHIVE,
            &[RAR5_ARCHIVE],
        )
        .extracting_with(Extractor::Rar, RAR5_ARCHIVE, &[STORED_FILE])
}

fn refused_below_extra_content(name: &str, stored_member: &'static [u8]) {
    let scratch = Scratch::new(name);
    let request = scratch.request(
        ZIP_HOLDING_THE_ARCHIVE,
        &[RAR5_ARCHIVE, STORED_FILE],
        "Html.InArchive",
    );

    let proof = proof_of(&scratch, &request, &a_zip_storing(stored_member));

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere {
            object: content_of(STORED_FILE),
            elsewhere: vec![ReachedElsewhere {
                reference_path: ObjectPath(vec![
                    content_of(stored_member),
                    content_of(STORED_FILE)
                ]),
                reported: BTreeSet::new(),
            }],
        })
    );
}

#[test]
fn a_member_below_carved_extra_content_that_the_reference_reaches_in_a_stored_archive_with_a_tail_is_refused()
 {
    refused_below_extra_content("archive-with-a-tail", ARCHIVE_WITH_A_TAIL);
}

#[test]
fn a_member_below_carved_extra_content_that_the_reference_reaches_after_a_marker_search_is_refused()
{
    refused_below_extra_content("marker-junk-and-archive", MARKER_JUNK_AND_ARCHIVE);
}

const UNOPENED_MEMBER: &[u8] = b"a member of a format no independent extractor opens";

#[test]
fn an_object_below_extra_content_that_no_extractor_opens_but_the_reference_reaches_elsewhere_is_refused()
 {
    let scratch = Scratch::new("unopened-below-extra-content");
    let request = scratch.request(
        ZIP_HOLDING_THE_ARCHIVE,
        &[RAR5_ARCHIVE, UNOPENED_MEMBER, MEMBER],
        "Html.Big",
    );
    let reference = ReferenceStandIn::default()
        .scanning(
            ZIP_HOLDING_THE_ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[
                    (ZIP_HOLDING_THE_ARCHIVE, None, &[]),
                    (ARCHIVE_WITH_A_TAIL, Some(0), &[]),
                    (UNOPENED_MEMBER, Some(1), &[]),
                ],
            ),
        )
        .extracting_with(
            Extractor::RarExtraContent,
            ZIP_HOLDING_THE_ARCHIVE,
            &[RAR5_ARCHIVE],
        )
        .extracting_with(Extractor::Rar, RAR5_ARCHIVE, &[UNOPENED_MEMBER]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere {
            object: content_of(UNOPENED_MEMBER),
            elsewhere: vec![ReachedElsewhere {
                reference_path: ObjectPath(vec![
                    content_of(ARCHIVE_WITH_A_TAIL),
                    content_of(UNOPENED_MEMBER)
                ]),
                reported: BTreeSet::new(),
            }],
        })
    );
}

#[test]
fn a_decision_never_passes_a_member_of_admitted_content_the_reference_reaches_elsewhere() {
    let scratch = Scratch::new("decision-reached-elsewhere");
    let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[
                    (ARCHIVE, None, &[]),
                    (NESTED, Some(0), &[]),
                    (VERIFIED_ENTRY, Some(1), &[]),
                ],
            ),
        )
        .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere {
            object: content_of(VERIFIED_ENTRY),
            elsewhere: vec![ReachedElsewhere {
                reference_path: ObjectPath(vec![content_of(NESTED), content_of(VERIFIED_ENTRY)]),
                reported: BTreeSet::new(),
            }],
        })
    );
    assert!(no_detection_passes(
        &judged_with_an_admission_and_a_decision(&request, proof)
    ));
}

const ZIP_ENDED_BY_A_RAR_ARCHIVE: &[u8] = b"PK a ZIP object ended by a RAR 1.5 to 4.x archive";
const RAR4_ARCHIVE_ENDING_THE_ZIP: &[u8] =
    b"Rar!\x1a\x07\x00 the archive whose end block ends the ZIP";

fn the_differences_of_a_rar_archive_ending_a_zip_object() -> Vec<Difference> {
    let object_only_in_debar =
        |path: Vec<Sha256>, file_type: &str, container_type: &str| Difference {
            input: content_of(ZIP_ENDED_BY_A_RAR_ARCHIVE),
            kind: DifferenceKind::ObjectOnlyInDebar {
                path: ObjectPath(path.clone()),
                debar_path: ObjectPath(path),
                file_type: Some(file_type.to_owned()),
                container_type: Some(container_type.to_owned()),
                detections: vec![],
            },
        };
    let archive = content_of(RAR4_ARCHIVE_ENDING_THE_ZIP);
    let file = content_of(STORED_FILE);
    vec![
        object_only_in_debar(vec![archive], "CL_TYPE_RAR", "CL_TYPE_ZIP"),
        object_only_in_debar(vec![archive, file], "CL_TYPE_HTML", "CL_TYPE_RAR"),
        Difference {
            input: content_of(ZIP_ENDED_BY_A_RAR_ARCHIVE),
            kind: DifferenceKind::DetectionOnlyInDebar {
                path: ObjectPath(vec![archive, file]),
                debar_path: ObjectPath(vec![archive, file]),
                signature: "Html.Big".to_owned(),
            },
        },
    ]
}

#[test]
fn a_file_in_a_rar_archive_ending_an_object_the_reference_does_not_search_is_proved_link_by_link_by_the_rar_extractors()
 {
    let scratch = Scratch::new("rar-ending-a-zip");
    let request = scratch.request(
        ZIP_ENDED_BY_A_RAR_ARCHIVE,
        &[RAR4_ARCHIVE_ENDING_THE_ZIP, STORED_FILE],
        "Html.Big",
    );
    let reference = ReferenceStandIn::default()
        .scanning(
            ZIP_ENDED_BY_A_RAR_ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[(ZIP_ENDED_BY_A_RAR_ARCHIVE, None, &[])],
            ),
        )
        .scanning(
            RAR4_ARCHIVE_ENDING_THE_ZIP,
            sees(
                Verdict::StrongIndicator,
                &[
                    (RAR4_ARCHIVE_ENDING_THE_ZIP, None, &[]),
                    (STORED_FILE, Some(0), &["Html.Big"]),
                ],
            ),
        )
        .scanning(
            STORED_FILE,
            sees(
                Verdict::StrongIndicator,
                &[(STORED_FILE, None, &["Html.Big"])],
            ),
        )
        .extracting_with(
            Extractor::RarEndingAnUnsearchedObject,
            ZIP_ENDED_BY_A_RAR_ARCHIVE,
            &[RAR4_ARCHIVE_ENDING_THE_ZIP],
        )
        .extracting_with(Extractor::Rar, RAR4_ARCHIVE_ENDING_THE_ZIP, &[STORED_FILE]);

    let proof = proof_of(&scratch, &request, &reference);

    assert_eq!(
        proof,
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(STORED_FILE),
            scanned_in: content_of(STORED_FILE),
            links: vec![
                link(
                    Extractor::RarEndingAnUnsearchedObject,
                    &[RAR4_ARCHIVE_ENDING_THE_ZIP]
                ),
                link(Extractor::Rar, &[RAR4_ARCHIVE_ENDING_THE_ZIP, STORED_FILE]),
            ],
            reached_elsewhere_without_it: vec![],
        })
    );
    let differences = the_differences_of_a_rar_archive_ending_a_zip_object();
    let proofs: Proofs = [(request.detection.clone(), proof)].into_iter().collect();
    let judgement = judge(
        &KnownDifferences::default(),
        &Additions::read(include_str!("../../debar-additions.jsonl").as_bytes()).unwrap(),
        &proofs,
        &BTreeSet::from([content_of(ZIP_ENDED_BY_A_RAR_ARCHIVE)]),
        differences,
    );
    assert!(!judgement.fails(), "{:?}", judgement.additions.failing);
}

const MAIL_MESSAGE: &[u8] = b"From: a@b.c a message with a part the reference leaves out";
const MAIL_PART: &[u8] = b"<html>a part the reference leaves out</html>";

fn a_reference_that_detects_the_mail_part_alone(whole: Seen) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(MAIL_MESSAGE, whole)
        .scanning(
            MAIL_PART,
            sees(
                Verdict::StrongIndicator,
                &[(MAIL_PART, None, &["Html.Big"])],
            ),
        )
        .extracting_with(Extractor::MailParts, MAIL_MESSAGE, &[MAIL_PART])
}

#[test]
fn a_mail_part_the_reference_leaves_out_is_proved_by_the_mail_extractor_and_a_scan_alone() {
    let scratch = Scratch::new("mail-part");
    let request = scratch.request(MAIL_MESSAGE, &[MAIL_PART], "Html.Big");
    let reference = a_reference_that_detects_the_mail_part_alone(sees(
        Verdict::NothingFound,
        &[(MAIL_MESSAGE, None, &[])],
    ));

    assert_eq!(
        proof_of(&scratch, &request, &reference),
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(MAIL_PART),
            scanned_in: content_of(MAIL_PART),
            links: vec![link(Extractor::MailParts, &[MAIL_PART])],
            reached_elsewhere_without_it: vec![],
        })
    );
}

#[test]
fn a_mail_part_the_reference_reaches_elsewhere_in_the_input_is_never_one_it_leaves_out() {
    let scratch = Scratch::new("mail-part-reached-elsewhere");
    let request = scratch.request(MAIL_MESSAGE, &[MAIL_PART], "Html.Big");
    let reference = a_reference_that_detects_the_mail_part_alone(sees(
        Verdict::StrongIndicator,
        &[
            (MAIL_MESSAGE, None, &[]),
            (NESTED, Some(0), &[]),
            (MAIL_PART, Some(1), &["Html.Big"]),
        ],
    ));

    assert!(matches!(
        proof_of(&scratch, &request, &reference),
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { .. })
    ));
}

#[test]
fn bytes_the_mail_extractor_did_not_find_in_the_message_are_never_proved() {
    let scratch = Scratch::new("mail-part-carved-wrongly");
    let request = scratch.request(MAIL_MESSAGE, &[CARVED], "Html.Big");
    let reference = a_reference_that_detects_the_mail_part_alone(sees(
        Verdict::NothingFound,
        &[(MAIL_MESSAGE, None, &[])],
    ))
    .scanning(
        CARVED,
        sees(Verdict::StrongIndicator, &[(CARVED, None, &["Html.Big"])]),
    );

    assert_eq!(
        proof_of(&scratch, &request, &reference),
        Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
            container: content_of(MAIL_MESSAGE),
            object: content_of(CARVED),
        })
    );
}

const TNEF_FILE: &[u8] = b"\x78\x9f\x3e\x22 a message with a body";
const TNEF_BODY: &[u8] = b"the body of the message";
const HELP_FILE: &[u8] = b"ITSF a help file with a stretch no listed page covers";
const HELP_FILE_STRETCH: &[u8] = b"a stretch no listed page covers";
const SZDD_FILE: &[u8] = b"SZDD a file that keeps a letter of its name";
const SZDD_CONTENT: &[u8] = b"what the file that keeps a letter holds";
const ONENOTE_SECTION: &[u8] = b"\xe4\x52\x5c\x7b a section with a picture";
const ONENOTE_PICTURE: &[u8] = b"the picture of the section";
const TWO_BZIP2_STREAMS: &[u8] = b"BZh9 a stream the reference reads, and one it leaves out";
const EVERY_STREAM: &[u8] = b"what both streams decode to, one after another";
const BINHEX_FILE: &[u8] = b"(This file must be converted with BinHex 4.0) two streams";
const BINHEX_PART: &[u8] = b"the data fork of the second stream";
const SYMBIAN_FILE: &[u8] = b"\x7a\x1a\x20\x10 a package of Symbian 9";
const SYMBIAN_PART: &[u8] = b"a file of the package of Symbian 9";
const ACTIVE_MIME_FILE: &[u8] = b"ActiveMime the macros of a page";
const ACTIVE_MIME_DOCUMENT: &[u8] = b"the document that holds the macros";
const FLASH_FILE: &[u8] = b"FWS a movie that carries a file";
const FLASH_FILE_CARRIED: &[u8] = b"the file the movie carries";
const INSTALL_SHIELD_FILE: &[u8] = b"ISSetupStream\0 the files of a setup";
const INSTALL_SHIELD_PART: &[u8] = b"a file of the setup stream";
const CONTENT_ONLY_DEBAR_READS: [(Extractor, &[u8], &[u8]); 10] = [
    (Extractor::TnefContent, TNEF_FILE, TNEF_BODY),
    (Extractor::HelpFileParts, HELP_FILE, HELP_FILE_STRETCH),
    (Extractor::SzddContent, SZDD_FILE, SZDD_CONTENT),
    (Extractor::OneNoteContent, ONENOTE_SECTION, ONENOTE_PICTURE),
    (
        Extractor::CompressedStreams,
        TWO_BZIP2_STREAMS,
        EVERY_STREAM,
    ),
    (Extractor::BinHexContent, BINHEX_FILE, BINHEX_PART),
    (
        Extractor::InstallShieldContent,
        INSTALL_SHIELD_FILE,
        INSTALL_SHIELD_PART,
    ),
    (Extractor::SymbianContent, SYMBIAN_FILE, SYMBIAN_PART),
    (
        Extractor::ActiveMimeContent,
        ACTIVE_MIME_FILE,
        ACTIVE_MIME_DOCUMENT,
    ),
    (Extractor::FlashContent, FLASH_FILE, FLASH_FILE_CARRIED),
];

#[test]
fn what_only_debar_reads_of_a_file_is_proved_by_its_extractor_and_a_scan_alone() {
    for (extractor, file, content) in CONTENT_ONLY_DEBAR_READS {
        let scratch = Scratch::new(&format!("{}-proved", extractor.name()));
        let request = scratch.request(file, &[content], "Html.Big");
        let reference = ReferenceStandIn::default()
            .scanning(file, sees(Verdict::NothingFound, &[(file, None, &[])]))
            .scanning(
                content,
                sees(Verdict::StrongIndicator, &[(content, None, &["Html.Big"])]),
            )
            .extracting_with(extractor, file, &[content]);

        assert_eq!(
            proof_of(&scratch, &request, &reference),
            Proof::Confirmed(Confirmation::ExtractedAndScanned {
                object: content_of(content),
                scanned_in: content_of(content),
                links: vec![link(extractor, &[content])],
                reached_elsewhere_without_it: vec![],
            }),
            "{extractor:?}"
        );
    }
}

#[test]
fn a_detection_debar_invents_in_what_only_it_reads_is_never_proved() {
    for (extractor, file, content) in CONTENT_ONLY_DEBAR_READS {
        let reference = || {
            ReferenceStandIn::default()
                .scanning(file, sees(Verdict::NothingFound, &[(file, None, &[])]))
                .scanning(
                    content,
                    sees(Verdict::NothingFound, &[(content, None, &[])]),
                )
                .scanning(
                    CARVED,
                    sees(Verdict::StrongIndicator, &[(CARVED, None, &["Html.Big"])]),
                )
                .extracting_with(extractor, file, &[content])
        };

        let scratch = Scratch::new(&format!("{}-another-name", extractor.name()));
        let request = scratch.request(file, &[content], "Html.Big");
        assert_eq!(
            proof_of(&scratch, &request, &reference()),
            Proof::NotConfirmed(Unconfirmed::NotReportedAlone {
                object: content_of(content),
                reported: BTreeSet::new(),
            })
        );

        let scratch = Scratch::new(&format!("{}-other-bytes", extractor.name()));
        let request = scratch.request(file, &[CARVED], "Html.Big");
        assert_eq!(
            proof_of(&scratch, &request, &reference()),
            Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
                container: content_of(file),
                object: content_of(CARVED),
            })
        );
    }
}

#[test]
fn what_the_reference_reaches_elsewhere_is_never_what_it_leaves_out_of_a_file() {
    for (extractor, file, content) in CONTENT_ONLY_DEBAR_READS {
        let scratch = Scratch::new(&format!("{}-reached-elsewhere", extractor.name()));
        let request = scratch.request(file, &[content], "Html.Big");
        let reference = ReferenceStandIn::default()
            .scanning(
                file,
                sees(
                    Verdict::StrongIndicator,
                    &[
                        (file, None, &[]),
                        (b"another page", Some(0), &[]),
                        (content, Some(1), &["Html.Big"]),
                    ],
                ),
            )
            .scanning(
                content,
                sees(Verdict::StrongIndicator, &[(content, None, &["Html.Big"])]),
            )
            .extracting_with(extractor, file, &[content]);

        assert!(
            matches!(
                proof_of(&scratch, &request, &reference),
                Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { object, .. })
                    if object == content_of(content)
            ),
            "{extractor:?}"
        );
    }
}

const READ_AGAIN: &[u8] = b"a file Debar reads a second time, further than the reference";
const FOUND_READING_AGAIN: &[u8] = b"what only the second reading finds";

fn the_file_read_again_and_what_it_holds(whole: Seen) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(READ_AGAIN, whole)
        .scanning(
            FOUND_READING_AGAIN,
            sees(
                Verdict::StrongIndicator,
                &[(FOUND_READING_AGAIN, None, &["Html.Big"])],
            ),
        )
        .extracting_with(Extractor::SzddContent, READ_AGAIN, &[FOUND_READING_AGAIN])
}

#[test]
fn what_debar_finds_reading_a_file_again_is_proved_in_the_file_itself() {
    let scratch = Scratch::new("read-again");
    let request = scratch.request(
        READ_AGAIN,
        &[READ_AGAIN, READ_AGAIN, FOUND_READING_AGAIN],
        "Html.Big",
    );
    let reference = the_file_read_again_and_what_it_holds(sees(
        Verdict::NothingFound,
        &[(READ_AGAIN, None, &[])],
    ));

    assert_eq!(
        proof_of(&scratch, &request, &reference),
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(FOUND_READING_AGAIN),
            scanned_in: content_of(FOUND_READING_AGAIN),
            links: vec![link(
                Extractor::SzddContent,
                &[READ_AGAIN, READ_AGAIN, FOUND_READING_AGAIN]
            )],
            reached_elsewhere_without_it: vec![],
        })
    );
}

#[test]
fn what_the_reference_reaches_in_a_file_debar_reads_again_is_judged_where_the_reference_reaches_it()
{
    for (chain, object, on_the_file, on_its_content) in [
        (vec![READ_AGAIN], READ_AGAIN, ["Html.Big"], ["Html.Small"]),
        (
            vec![READ_AGAIN, FOUND_READING_AGAIN],
            FOUND_READING_AGAIN,
            ["Html.Small"],
            ["Html.Big"],
        ),
    ] {
        let scratch = Scratch::new("read-again-and-reached");
        let reference = the_file_read_again_and_what_it_holds(sees(
            Verdict::StrongIndicator,
            &[
                (READ_AGAIN, None, &on_the_file),
                (FOUND_READING_AGAIN, Some(0), &on_its_content),
            ],
        ));

        assert_eq!(
            proof_of(
                &scratch,
                &scratch.request(READ_AGAIN, &chain, "Html.Big"),
                &reference
            ),
            Proof::Confirmed(Confirmation::InWholeInput {
                object: content_of(object)
            })
        );
        assert!(matches!(
            proof_of(
                &scratch,
                &scratch.request(READ_AGAIN, &chain, "Html.Invented"),
                &reference
            ),
            Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput { .. })
        ));
    }
}

#[test]
fn a_file_read_again_somewhere_else_in_itself_is_never_the_file_it_lies_in() {
    let scratch = Scratch::new("read-again-below-another");
    let request = scratch.request(
        READ_AGAIN,
        &[FOUND_READING_AGAIN, READ_AGAIN, FOUND_READING_AGAIN],
        "Html.Big",
    );
    let reference = the_file_read_again_and_what_it_holds(sees(
        Verdict::NothingFound,
        &[(READ_AGAIN, None, &[])],
    ));

    assert!(matches!(
        proof_of(&scratch, &request, &reference),
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { .. })
    ));
}

const READ_AGAIN_BY_BOTH: &[u8] = b"a file the reference reads again as another type, below itself";
const HELD_BY_IT: &[u8] = b"what the file holds";

#[test]
fn a_detection_the_reference_does_not_make_reading_the_file_again_is_refused() {
    let scratch = Scratch::new("nested-refused");
    let reference = ReferenceStandIn::default().scanning(
        READ_AGAIN_BY_BOTH,
        sees(
            Verdict::StrongIndicator,
            &[
                (READ_AGAIN_BY_BOTH, None, &["Html.Big"]),
                (READ_AGAIN_BY_BOTH, Some(0), &["Html.Small"]),
            ],
        ),
    );
    let proof = proof_of(
        &scratch,
        &scratch.request(READ_AGAIN_BY_BOTH, &[READ_AGAIN_BY_BOTH], "Html.Big"),
        &reference,
    );
    assert!(matches!(proof, Proof::NotConfirmed(_)), "{proof:?}");
}

#[test]
fn a_detection_the_reference_does_not_make_in_the_file_read_again_is_refused() {
    let scratch = Scratch::new("nested-held");
    let reference = ReferenceStandIn::default().scanning(
        READ_AGAIN_BY_BOTH,
        sees(
            Verdict::StrongIndicator,
            &[
                (READ_AGAIN_BY_BOTH, None, &[]),
                (READ_AGAIN_BY_BOTH, Some(0), &[]),
                (HELD_BY_IT, Some(1), &["Html.Small"]),
                (HELD_BY_IT, Some(0), &["Html.Big"]),
            ],
        ),
    );
    let proof = proof_of(
        &scratch,
        &scratch.request(
            READ_AGAIN_BY_BOTH,
            &[READ_AGAIN_BY_BOTH, HELD_BY_IT],
            "Html.Big",
        ),
        &reference,
    );
    assert!(matches!(proof, Proof::NotConfirmed(_)), "{proof:?}");
}

#[test]
fn a_detection_the_reference_makes_only_reading_the_file_again_is_proved() {
    let scratch = Scratch::new("nested-proved");
    let reference = ReferenceStandIn::default().scanning(
        READ_AGAIN_BY_BOTH,
        sees(
            Verdict::StrongIndicator,
            &[
                (READ_AGAIN_BY_BOTH, None, &[]),
                (READ_AGAIN_BY_BOTH, Some(0), &["Html.Big"]),
            ],
        ),
    );
    let proof = proof_of(
        &scratch,
        &scratch.request(READ_AGAIN_BY_BOTH, &[READ_AGAIN_BY_BOTH], "Html.Big"),
        &reference,
    );
    assert!(matches!(proof, Proof::Confirmed(_)), "{proof:?}");
}

#[test]
fn a_detection_the_reference_makes_only_in_the_file_read_again_is_proved() {
    let scratch = Scratch::new("nested-held-proved");
    let reference = ReferenceStandIn::default().scanning(
        READ_AGAIN_BY_BOTH,
        sees(
            Verdict::StrongIndicator,
            &[
                (READ_AGAIN_BY_BOTH, None, &[]),
                (READ_AGAIN_BY_BOTH, Some(0), &[]),
                (HELD_BY_IT, Some(1), &["Html.Big"]),
            ],
        ),
    );
    let proof = proof_of(
        &scratch,
        &scratch.request(
            READ_AGAIN_BY_BOTH,
            &[READ_AGAIN_BY_BOTH, HELD_BY_IT],
            "Html.Big",
        ),
        &reference,
    );
    assert!(matches!(proof, Proof::Confirmed(_)), "{proof:?}");
}

#[test]
fn a_detection_a_scan_alone_does_not_make_reading_the_object_again_is_refused() {
    let scratch = Scratch::new("nested-alone");
    let path = [READ_AGAIN_BY_BOTH, READ_AGAIN_BY_BOTH];
    for (on_the_object, reading_it_again, is_proved) in [
        ("Html.Big", "Html.Small", false),
        ("Html.Small", "Html.Big", true),
    ] {
        let reference = ReferenceStandIn::default()
            .scanning(
                READ_AGAIN,
                sees(Verdict::NothingFound, &[(READ_AGAIN, None, &[])]),
            )
            .scanning(
                READ_AGAIN_BY_BOTH,
                sees(
                    Verdict::StrongIndicator,
                    &[
                        (READ_AGAIN_BY_BOTH, None, &[on_the_object]),
                        (READ_AGAIN_BY_BOTH, Some(0), &[reading_it_again]),
                    ],
                ),
            )
            .extracting_with(Extractor::SzddContent, READ_AGAIN, &[READ_AGAIN_BY_BOTH]);
        let proof = proof_of(
            &scratch,
            &scratch.request(READ_AGAIN, &path, "Html.Big"),
            &reference,
        );
        assert_eq!(matches!(proof, Proof::Confirmed(_)), is_proved, "{proof:?}");
    }
}

fn parts_found_in(name: &str, message: &[u8], parts: &[&'static [u8]]) -> Vec<ObjectPath> {
    parts_found_by(Extractor::MailParts, "CL_TYPE_MAIL", name, message, parts)
}

fn parts_found_by(
    extractor: Extractor,
    container_type: &str,
    name: &str,
    message: &[u8],
    parts: &[&'static [u8]],
) -> Vec<ObjectPath> {
    let scratch = Scratch::new(name);
    let exported = scratch.request(message, parts, "Html.Big");
    let requests: Vec<ObjectRequest> = parts
        .iter()
        .map(|part| ObjectRequest {
            input: content_of(message),
            debar_path: ObjectPath(vec![content_of(part)]),
            container_type: Some(container_type.to_owned()),
            input_file: exported.input_file.clone(),
            exported_objects: exported.exported_objects.clone(),
        })
        .collect();
    let reference = ReferenceStandIn::default().extracting_with(extractor, message, parts);
    find_objects(&requests, &scratch.0.join("found"), &reference)
        .unwrap()
        .into_iter()
        .map(|object| object.debar_path)
        .collect()
}

#[test]
fn a_text_as_it_is_written_is_never_a_part_of_a_message_at_any_depth() {
    const TEXT: &[u8] = b"words of a text\n";
    let attached = "Accept: a\nContent-Type: message/rfc822\n\n";
    for depth in 0..4 {
        let message = [
            attached.repeat(depth).as_bytes(),
            b"Accept: a\nContent-Type: the type\n\n",
            TEXT,
        ]
        .concat();
        assert_eq!(
            parts_found_in("text-as-written", &message, &[TEXT, MAIL_PART]),
            [ObjectPath(vec![content_of(MAIL_PART)])],
            "{depth}"
        );
    }
}

#[test]
fn the_second_mail_reader_shows_text_as_it_is_written_only_in_what_is_typed_as_mail() {
    const TEXT: &[u8] = b"words of a text\n";
    let message = [b"From: a@b.test\n\n".as_slice(), TEXT].concat();
    let (text, part) = (
        ObjectPath(vec![content_of(TEXT)]),
        ObjectPath(vec![content_of(MAIL_PART)]),
    );
    for (container_type, found) in [
        ("CL_TYPE_MAIL", BTreeSet::from([&text, &part])),
        ("CL_TYPE_TEXT_ASCII", BTreeSet::from([&part])),
    ] {
        assert_eq!(
            parts_found_by(
                Extractor::MailContent,
                container_type,
                "text-of-what-is-not-mail",
                &message,
                &[TEXT, MAIL_PART],
            )
            .iter()
            .collect::<BTreeSet<_>>(),
            found,
            "{container_type}"
        );
    }
}

#[test]
fn a_boundary_that_is_empty_or_only_dashes_shows_no_part_at_any_depth() {
    for boundary in ["\"\"", "-", "\"--\""] {
        for ahead in ["", "Accept: a\nContent-Type: message/rfc822\n\n"] {
            let message = format!(
                "{ahead}Accept: a\nContent-Type: multipart/x; boundary={boundary}\n\n--\n\nwords\n----\n\n"
            );
            assert_eq!(
                parts_found_in("boundary-of-dashes", message.as_bytes(), &[MAIL_PART]),
                [],
                "{message}"
            );
        }
    }
}

#[test]
fn an_object_is_found_only_by_the_extractor_that_took_those_bytes_out_of_its_own_container() {
    let scratch = Scratch::new("objects-found");
    let exported = scratch.request(MAIL_MESSAGE, &[MAIL_PART, CARVED], "Html.Big");
    scratch.export(MAIL_PART);
    let request = |path: &[&[u8]]| ObjectRequest {
        input: content_of(MAIL_MESSAGE),
        debar_path: ObjectPath(path.iter().map(|content| content_of(content)).collect()),
        container_type: None,
        input_file: exported.input_file.clone(),
        exported_objects: exported.exported_objects.clone(),
    };
    let reference = ReferenceStandIn::default()
        .extracting_with(Extractor::MailParts, MAIL_MESSAGE, &[MAIL_PART])
        .extracting_with(Extractor::Zip, MAIL_PART, &[CARVED]);

    let found = find_objects(
        &[
            request(&[MAIL_PART]),
            request(&[CARVED]),
            request(&[MAIL_PART, CARVED]),
            request(&[NESTED, MAIL_PART]),
        ],
        &scratch.0.join("found"),
        &reference,
    )
    .unwrap();

    let expected = |path: &[&[u8]], extractor| FoundObject {
        input: content_of(MAIL_MESSAGE),
        debar_path: request(path).debar_path,
        extractor,
    };
    assert_eq!(
        found,
        BTreeSet::from([
            expected(&[MAIL_PART], Extractor::MailParts),
            expected(&[MAIL_PART, CARVED], Extractor::Zip),
        ])
    );
}

#[test]
fn an_encoded_block_is_looked_up_with_the_text_that_holds_it() {
    let scratch = Scratch::new("block-found");
    let exported = scratch.request(MAIL_MESSAGE, &[MAIL_PART, CARVED], "Html.Big");
    scratch.export(MAIL_PART);
    let block_in_the_text = ObjectRequest {
        input: content_of(MAIL_MESSAGE),
        debar_path: ObjectPath(vec![content_of(MAIL_PART), content_of(CARVED)]),
        container_type: None,
        input_file: exported.input_file.clone(),
        exported_objects: exported.exported_objects.clone(),
    };
    let reference = ReferenceStandIn::default()
        .extracting_with(Extractor::MailParts, MAIL_MESSAGE, &[MAIL_PART])
        .extracting_with(Extractor::EncodedBlocks, MAIL_PART, &[CARVED]);

    let found = find_objects(&[block_in_the_text], &scratch.0.join("found"), &reference).unwrap();

    let expected = |path: &[&[u8]], extractor| FoundObject {
        input: content_of(MAIL_MESSAGE),
        debar_path: ObjectPath(path.iter().map(|content| content_of(content)).collect()),
        extractor,
    };
    assert_eq!(
        found,
        BTreeSet::from([
            expected(&[MAIL_PART], Extractor::MailParts),
            expected(&[MAIL_PART, CARVED], Extractor::EncodedBlocks),
        ])
    );
}
const OLE2_DOCUMENT: &[u8] = b"\xd0\xcf\x11\xe0 a document with a stream the reference leaves out";
const OLE2_STREAM: &[u8] = b"a stream the reference leaves out";

fn a_reference_that_detects_the_ole2_stream_alone(whole: Seen) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(OLE2_DOCUMENT, whole)
        .scanning(
            OLE2_STREAM,
            sees(
                Verdict::StrongIndicator,
                &[(OLE2_STREAM, None, &["Html.Big"])],
            ),
        )
        .extracting_with(Extractor::Ole2Parts, OLE2_DOCUMENT, &[OLE2_STREAM])
}

#[test]
fn an_ole2_stream_the_reference_leaves_out_is_proved_by_the_ole2_extractor_and_a_scan_alone() {
    let scratch = Scratch::new("ole2-stream");
    let request = scratch.request(OLE2_DOCUMENT, &[OLE2_STREAM], "Html.Big");
    let reference = a_reference_that_detects_the_ole2_stream_alone(sees(
        Verdict::NothingFound,
        &[(OLE2_DOCUMENT, None, &[])],
    ));

    assert_eq!(
        proof_of(&scratch, &request, &reference),
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(OLE2_STREAM),
            scanned_in: content_of(OLE2_STREAM),
            links: vec![link(Extractor::Ole2Parts, &[OLE2_STREAM])],
            reached_elsewhere_without_it: vec![],
        })
    );
}

#[test]
fn an_ole2_stream_the_reference_reaches_elsewhere_in_the_input_is_never_one_it_leaves_out() {
    let scratch = Scratch::new("ole2-stream-reached-elsewhere");
    let request = scratch.request(OLE2_DOCUMENT, &[OLE2_STREAM], "Html.Big");
    let reference = a_reference_that_detects_the_ole2_stream_alone(sees(
        Verdict::StrongIndicator,
        &[
            (OLE2_DOCUMENT, None, &[]),
            (NESTED, Some(0), &[]),
            (OLE2_STREAM, Some(1), &["Html.Big"]),
        ],
    ));

    assert!(matches!(
        proof_of(&scratch, &request, &reference),
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { .. })
    ));
}

const DAMAGED_ZIP: &[u8] = b"PK\x03\x04 an archive with a member whose data is damaged";
const BEFORE_THE_DAMAGE: &[u8] = b"what the member decodes to before its damage";

fn a_reference_that_detects_what_a_damaged_member_held_alone(whole: Seen) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(DAMAGED_ZIP, whole)
        .scanning(
            BEFORE_THE_DAMAGE,
            sees(
                Verdict::StrongIndicator,
                &[(BEFORE_THE_DAMAGE, None, &["Html.Big"])],
            ),
        )
        .extracting_with(
            Extractor::ZipContentBeforeDamage,
            DAMAGED_ZIP,
            &[BEFORE_THE_DAMAGE],
        )
}

#[test]
fn what_a_zip_member_held_before_its_damage_is_proved_by_its_extractor_and_a_scan_alone() {
    let scratch = Scratch::new("damaged-member");
    let request = scratch.request(DAMAGED_ZIP, &[BEFORE_THE_DAMAGE], "Html.Big");
    let reference = a_reference_that_detects_what_a_damaged_member_held_alone(sees(
        Verdict::NothingFound,
        &[(DAMAGED_ZIP, None, &[])],
    ));

    assert_eq!(
        proof_of(&scratch, &request, &reference),
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(BEFORE_THE_DAMAGE),
            scanned_in: content_of(BEFORE_THE_DAMAGE),
            links: vec![link(
                Extractor::ZipContentBeforeDamage,
                &[BEFORE_THE_DAMAGE]
            )],
            reached_elsewhere_without_it: vec![],
        })
    );
}

#[test]
fn what_a_damaged_zip_member_held_is_never_left_out_when_the_reference_reaches_it_elsewhere() {
    let scratch = Scratch::new("damaged-member-reached-elsewhere");
    let request = scratch.request(DAMAGED_ZIP, &[BEFORE_THE_DAMAGE], "Html.Big");
    let reference = a_reference_that_detects_what_a_damaged_member_held_alone(sees(
        Verdict::StrongIndicator,
        &[
            (DAMAGED_ZIP, None, &[]),
            (NESTED, Some(0), &[]),
            (BEFORE_THE_DAMAGE, Some(1), &["Html.Big"]),
        ],
    ));

    assert!(matches!(
        proof_of(&scratch, &request, &reference),
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { .. })
    ));
}

const DISK_IMAGE: &[u8] = b"a disk image with a file the reference leaves out";
const FILE_OF_THE_IMAGE: &[u8] = b"a file only the disk image extractor finds";

fn a_reference_that_detects_the_file_of_the_image_alone(whole: Seen) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(DISK_IMAGE, whole)
        .scanning(
            FILE_OF_THE_IMAGE,
            sees(
                Verdict::StrongIndicator,
                &[(FILE_OF_THE_IMAGE, None, &["Html.Big"])],
            ),
        )
        .extracting_with(Extractor::DiskImageFiles, DISK_IMAGE, &[FILE_OF_THE_IMAGE])
}

#[test]
fn a_file_of_a_disk_image_the_reference_leaves_out_is_proved_by_its_extractor_and_a_scan_alone() {
    let scratch = Scratch::new("disk-image-file");
    let request = scratch.request(DISK_IMAGE, &[FILE_OF_THE_IMAGE], "Html.Big");
    let reference = a_reference_that_detects_the_file_of_the_image_alone(sees(
        Verdict::NothingFound,
        &[(DISK_IMAGE, None, &[])],
    ));

    assert_eq!(
        proof_of(&scratch, &request, &reference),
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(FILE_OF_THE_IMAGE),
            scanned_in: content_of(FILE_OF_THE_IMAGE),
            links: vec![link(Extractor::DiskImageFiles, &[FILE_OF_THE_IMAGE])],
            reached_elsewhere_without_it: vec![],
        })
    );
}

#[test]
fn a_file_of_a_disk_image_the_reference_reaches_elsewhere_is_never_one_it_leaves_out() {
    let scratch = Scratch::new("disk-image-file-reached-elsewhere");
    let request = scratch.request(DISK_IMAGE, &[FILE_OF_THE_IMAGE], "Html.Big");
    let reference = a_reference_that_detects_the_file_of_the_image_alone(sees(
        Verdict::StrongIndicator,
        &[
            (DISK_IMAGE, None, &[]),
            (NESTED, Some(0), &[]),
            (FILE_OF_THE_IMAGE, Some(1), &["Html.Big"]),
        ],
    ));

    assert!(matches!(
        proof_of(&scratch, &request, &reference),
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { .. })
    ));
}

const OLD_ARCHIVE: &[u8] = b"an old archive with a part the reference leaves out";
const PART_OF_THE_ARCHIVE: &[u8] = b"a part only the extractor of its format finds";
const OLD_ARCHIVE_EXTRACTORS: [Extractor; 4] = [
    Extractor::ArjParts,
    Extractor::LhaParts,
    Extractor::EggParts,
    Extractor::AlzParts,
];

fn a_reference_that_detects_the_part_of_the_archive_alone(
    whole: Seen,
    extractor: Extractor,
) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(OLD_ARCHIVE, whole)
        .scanning(
            PART_OF_THE_ARCHIVE,
            sees(
                Verdict::StrongIndicator,
                &[(PART_OF_THE_ARCHIVE, None, &["Html.Big"])],
            ),
        )
        .extracting_with(extractor, OLD_ARCHIVE, &[PART_OF_THE_ARCHIVE])
}

#[test]
fn a_part_of_an_old_archive_the_reference_leaves_out_is_proved_by_its_extractor_and_a_scan_alone() {
    for extractor in OLD_ARCHIVE_EXTRACTORS {
        let scratch = Scratch::new(&format!("old-archive-{}", extractor.name()));
        let request = scratch.request(OLD_ARCHIVE, &[PART_OF_THE_ARCHIVE], "Html.Big");
        let reference = a_reference_that_detects_the_part_of_the_archive_alone(
            sees(Verdict::NothingFound, &[(OLD_ARCHIVE, None, &[])]),
            extractor,
        );

        assert_eq!(
            proof_of(&scratch, &request, &reference),
            Proof::Confirmed(Confirmation::ExtractedAndScanned {
                object: content_of(PART_OF_THE_ARCHIVE),
                scanned_in: content_of(PART_OF_THE_ARCHIVE),
                links: vec![link(extractor, &[PART_OF_THE_ARCHIVE])],
                reached_elsewhere_without_it: vec![],
            })
        );
    }
}

#[test]
fn a_part_of_an_old_archive_the_reference_reads_somewhere_is_never_one_it_leaves_out() {
    for extractor in OLD_ARCHIVE_EXTRACTORS {
        let scratch = Scratch::new(&format!("old-archive-read-{}", extractor.name()));
        let request = scratch.request(OLD_ARCHIVE, &[PART_OF_THE_ARCHIVE], "Html.Big");
        let reference = a_reference_that_detects_the_part_of_the_archive_alone(
            sees(
                Verdict::StrongIndicator,
                &[
                    (OLD_ARCHIVE, None, &[]),
                    (NESTED, Some(0), &[]),
                    (PART_OF_THE_ARCHIVE, Some(1), &["Html.Big"]),
                ],
            ),
            extractor,
        );

        assert!(matches!(
            proof_of(&scratch, &request, &reference),
            Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { .. })
        ));
    }
}

const XML_DOCUMENT: &[u8] = b"an XML document with a drawing the reference leaves out";
const DRAWING_OF_THE_DOCUMENT: &[u8] = b"a part only the XML and XAR extractor finds";

#[test]
fn a_part_of_a_document_the_reference_leaves_out_is_proved_by_its_extractor_and_a_scan_alone() {
    let scratch = Scratch::new("xml-and-xar-part");
    let request = scratch.request(XML_DOCUMENT, &[DRAWING_OF_THE_DOCUMENT], "Html.Big");
    let reference = ReferenceStandIn::default()
        .scanning(
            XML_DOCUMENT,
            sees(Verdict::NothingFound, &[(XML_DOCUMENT, None, &[])]),
        )
        .scanning(
            DRAWING_OF_THE_DOCUMENT,
            sees(
                Verdict::StrongIndicator,
                &[(DRAWING_OF_THE_DOCUMENT, None, &["Html.Big"])],
            ),
        )
        .extracting_with(
            Extractor::XmlAndXarParts,
            XML_DOCUMENT,
            &[DRAWING_OF_THE_DOCUMENT],
        );

    assert_eq!(
        proof_of(&scratch, &request, &reference),
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(DRAWING_OF_THE_DOCUMENT),
            scanned_in: content_of(DRAWING_OF_THE_DOCUMENT),
            links: vec![link(Extractor::XmlAndXarParts, &[DRAWING_OF_THE_DOCUMENT])],
            reached_elsewhere_without_it: vec![],
        })
    );
}

const PROGRAM: &[u8] = b"a program with two installers behind it";
const INSTALLER: &[u8] = b"an installer that writes an uninstaller, to the end of the program";
const OTHER_INSTALLER: &[u8] = b"another installer, to the end of the program";
const UNINSTALLER: &[u8] =
    b"the program ahead of the installer, changed, and the uninstaller's data";

fn a_reference_that_detects_an_uninstaller_alone() -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(
            PROGRAM,
            sees(
                Verdict::NothingFound,
                &[
                    (PROGRAM, None, &[]),
                    (INSTALLER, Some(0), &[]),
                    (OTHER_INSTALLER, Some(0), &[]),
                ],
            ),
        )
        .scanning(
            INSTALLER,
            sees(Verdict::NothingFound, &[(INSTALLER, None, &[])]),
        )
        .scanning(
            OTHER_INSTALLER,
            sees(Verdict::NothingFound, &[(OTHER_INSTALLER, None, &[])]),
        )
        .scanning(
            UNINSTALLER,
            sees(
                Verdict::StrongIndicator,
                &[(UNINSTALLER, None, &["Html.Big"])],
            ),
        )
        .writing_an_uninstaller(PROGRAM, INSTALLER, UNINSTALLER)
}

#[test]
fn an_uninstaller_is_proved_from_the_program_its_installer_lies_in() {
    let scratch = Scratch::new("nsis-uninstaller");
    scratch.export(INSTALLER);
    let request = scratch.request(PROGRAM, &[INSTALLER, UNINSTALLER], "Html.Big");

    assert_eq!(
        proof_of(
            &scratch,
            &request,
            &a_reference_that_detects_an_uninstaller_alone()
        ),
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(UNINSTALLER),
            scanned_in: content_of(UNINSTALLER),
            links: vec![link(Extractor::NsisUninstallers, &[INSTALLER, UNINSTALLER])],
            reached_elsewhere_without_it: vec![],
        })
    );
}

const DATA_OF_THE_UNINSTALLER: &[u8] = b"the installer of its own an uninstaller ends with";
const FILE_IN_THE_UNINSTALLER: &[u8] = b"a file of the uninstaller";

fn a_reference_that_reads_the_data_of_an_uninstaller_by_itself(
    file_found_by: Extractor,
    detected_there: &[&'static str],
) -> ReferenceStandIn {
    a_reference_that_detects_an_uninstaller_alone()
        .scanning(
            PROGRAM,
            sees(
                Verdict::StrongIndicator,
                &[
                    (PROGRAM, None, &[]),
                    (INSTALLER, Some(0), &[]),
                    (DATA_OF_THE_UNINSTALLER, Some(1), &[]),
                    (FILE_IN_THE_UNINSTALLER, Some(2), detected_there),
                ],
            ),
        )
        .scanning(
            UNINSTALLER,
            sees(Verdict::NothingFound, &[(UNINSTALLER, None, &[])]),
        )
        .scanning(
            DATA_OF_THE_UNINSTALLER,
            sees(
                Verdict::StrongIndicator,
                &[
                    (DATA_OF_THE_UNINSTALLER, None, &[]),
                    (FILE_IN_THE_UNINSTALLER, Some(0), &["Html.Big"]),
                ],
            ),
        )
        .scanning(
            FILE_IN_THE_UNINSTALLER,
            sees(
                Verdict::StrongIndicator,
                &[(FILE_IN_THE_UNINSTALLER, None, &["Html.Big"])],
            ),
        )
        .extracting_with(
            Extractor::NsisInstallers,
            UNINSTALLER,
            &[DATA_OF_THE_UNINSTALLER],
        )
        .extracting_with(
            file_found_by,
            DATA_OF_THE_UNINSTALLER,
            &[FILE_IN_THE_UNINSTALLER],
        )
}

#[test]
fn a_file_of_an_uninstaller_is_proved_though_the_reference_reads_the_uninstallers_data_by_itself() {
    let scratch = Scratch::new("nsis-file-in-an-uninstaller");
    scratch.export(INSTALLER);
    let request = scratch.request(
        PROGRAM,
        &[
            INSTALLER,
            UNINSTALLER,
            DATA_OF_THE_UNINSTALLER,
            FILE_IN_THE_UNINSTALLER,
        ],
        "Html.Big",
    );

    assert!(matches!(
        proof_of(
            &scratch,
            &request,
            &a_reference_that_reads_the_data_of_an_uninstaller_by_itself(
                Extractor::NsisFiles,
                &["Html.Big"]
            )
        ),
        Proof::Confirmed(Confirmation::ExtractedAndScanned { .. })
    ));
    assert!(matches!(
        proof_of(
            &scratch,
            &request,
            &a_reference_that_reads_the_data_of_an_uninstaller_by_itself(Extractor::NsisFiles, &[])
        ),
        Proof::NotConfirmed(Unconfirmed::ReachedElsewhereWithoutIt { .. })
    ));
}

#[test]
fn an_uninstaller_the_reference_reaches_elsewhere_is_not_proved_by_what_holds_below_one() {
    let scratch = Scratch::new("nsis-uninstaller-elsewhere");
    scratch.export(INSTALLER);
    let request = scratch.request(PROGRAM, &[INSTALLER, UNINSTALLER], "Html.Big");
    let reached_elsewhere = a_reference_that_detects_an_uninstaller_alone().scanning(
        PROGRAM,
        sees(
            Verdict::StrongIndicator,
            &[
                (PROGRAM, None, &[]),
                (INSTALLER, Some(0), &[]),
                (UNINSTALLER, Some(0), &["Html.Big"]),
            ],
        ),
    );

    assert!(matches!(
        proof_of(
            &scratch,
            &request,
            &a_reference_that_detects_an_uninstaller_alone()
        ),
        Proof::Confirmed(_)
    ));
    assert!(matches!(
        proof_of(&scratch, &request, &reached_elsewhere),
        Proof::NotConfirmed(_)
    ));
}

#[test]
fn a_file_below_one_that_is_no_uninstaller_is_not_proved_where_the_reference_reaches_it_elsewhere()
{
    let scratch = Scratch::new("nsis-file-below-a-plain-file");
    scratch.export(INSTALLER);
    let request = scratch.request(
        PROGRAM,
        &[
            INSTALLER,
            UNINSTALLER,
            DATA_OF_THE_UNINSTALLER,
            FILE_IN_THE_UNINSTALLER,
        ],
        "Html.Big",
    );
    let below_a_plain_file = ReferenceStandIn {
        uninstallers: BTreeMap::new(),
        ..a_reference_that_reads_the_data_of_an_uninstaller_by_itself(
            Extractor::NsisFiles,
            &["Html.Big"],
        )
    }
    .extracting_with(Extractor::NsisFiles, INSTALLER, &[UNINSTALLER]);

    assert!(matches!(
        proof_of(&scratch, &request, &below_a_plain_file),
        Proof::NotConfirmed(_)
    ));
}

const LEFT_OUT_EVEN_IN_AN_UNINSTALLER: [Extractor; 6] = [
    Extractor::MailContent,
    Extractor::EncodedBlocks,
    Extractor::ObjectsBehindAnEnd,
    Extractor::ZipDataProgramsExtract,
    Extractor::ActiveMimeContent,
    Extractor::FlashContent,
];

#[test]
fn what_the_reference_leaves_out_wherever_it_lies_is_never_reached_with_an_uninstallers_data() {
    for extractor in LEFT_OUT_EVEN_IN_AN_UNINSTALLER {
        let scratch = Scratch::new(&format!("nsis-uninstaller-{}", extractor.name()));
        scratch.export(INSTALLER);
        let request = scratch.request(
            PROGRAM,
            &[
                INSTALLER,
                UNINSTALLER,
                DATA_OF_THE_UNINSTALLER,
                FILE_IN_THE_UNINSTALLER,
            ],
            "Html.Big",
        );
        let found_by_it_alone =
            a_reference_that_reads_the_data_of_an_uninstaller_by_itself(extractor, &["Html.Big"]);
        let found_by_both = a_reference_that_reads_the_data_of_an_uninstaller_by_itself(
            Extractor::NsisFiles,
            &["Html.Big"],
        )
        .extracting_with(
            extractor,
            DATA_OF_THE_UNINSTALLER,
            &[FILE_IN_THE_UNINSTALLER],
        );

        for reference in [found_by_it_alone, found_by_both] {
            assert!(
                matches!(
                    proof_of(&scratch, &request, &reference),
                    Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { object, .. })
                        if object == content_of(FILE_IN_THE_UNINSTALLER)
                ),
                "{extractor:?}"
            );
        }
    }
}

const HELD_BY_THE_FILE_IN_THE_UNINSTALLER: &[u8] = b"what the file of the uninstaller holds";

#[test]
fn nothing_below_what_the_reference_leaves_out_is_reached_with_an_uninstallers_data() {
    for (file_found_by, is_proved) in std::iter::once((Extractor::NsisFiles, true))
        .chain(LEFT_OUT_EVEN_IN_AN_UNINSTALLER.map(|extractor| (extractor, false)))
    {
        let scratch = Scratch::new(&format!("nsis-uninstaller-below-{}", file_found_by.name()));
        scratch.export(INSTALLER);
        let request = scratch.request(
            PROGRAM,
            &[
                INSTALLER,
                UNINSTALLER,
                DATA_OF_THE_UNINSTALLER,
                FILE_IN_THE_UNINSTALLER,
                HELD_BY_THE_FILE_IN_THE_UNINSTALLER,
            ],
            "Html.Big",
        );
        let nothing_in = |content| sees(Verdict::NothingFound, &[(content, None, &[])]);
        let reference =
            a_reference_that_reads_the_data_of_an_uninstaller_by_itself(file_found_by, &[])
                .scanning(
                    PROGRAM,
                    sees(
                        Verdict::StrongIndicator,
                        &[
                            (PROGRAM, None, &[]),
                            (INSTALLER, Some(0), &[]),
                            (DATA_OF_THE_UNINSTALLER, Some(1), &[]),
                            (HELD_BY_THE_FILE_IN_THE_UNINSTALLER, Some(2), &["Html.Big"]),
                        ],
                    ),
                )
                .scanning(DATA_OF_THE_UNINSTALLER, nothing_in(DATA_OF_THE_UNINSTALLER))
                .scanning(FILE_IN_THE_UNINSTALLER, nothing_in(FILE_IN_THE_UNINSTALLER))
                .scanning(
                    HELD_BY_THE_FILE_IN_THE_UNINSTALLER,
                    sees(
                        Verdict::StrongIndicator,
                        &[(HELD_BY_THE_FILE_IN_THE_UNINSTALLER, None, &["Html.Big"])],
                    ),
                )
                .extracting(
                    FILE_IN_THE_UNINSTALLER,
                    &[HELD_BY_THE_FILE_IN_THE_UNINSTALLER],
                );

        let proof = proof_of(&scratch, &request, &reference);
        let stopped_there = matches!(
            &proof,
            Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { object, .. })
                if *object == content_of(HELD_BY_THE_FILE_IN_THE_UNINSTALLER)
        );
        assert_eq!(
            matches!(proof, Proof::Confirmed(_)),
            is_proved,
            "{file_found_by:?}"
        );
        assert_eq!(stopped_there, !is_proved, "{file_found_by:?}");
    }
}

const UNPACKED_IN_THE_UNINSTALLER: &[u8] = b"what the packed data in the uninstaller unpacks to";

#[test]
fn nothing_below_the_content_of_packed_data_is_reached_with_an_uninstallers_data() {
    let scratch = Scratch::new("nsis-uninstaller-below-packed-data");
    scratch.export(INSTALLER);
    let request = scratch.request(
        PROGRAM,
        &[
            INSTALLER,
            UNINSTALLER,
            DATA_OF_THE_UNINSTALLER,
            FILE_IN_THE_UNINSTALLER,
            UNPACKED_IN_THE_UNINSTALLER,
            HELD_BY_THE_FILE_IN_THE_UNINSTALLER,
        ],
        "Html.Big",
    );
    let nothing_in = |content| sees(Verdict::NothingFound, &[(content, None, &[])]);
    let reference = a_reference_that_reads_the_data_of_an_uninstaller_by_itself(
        Extractor::ZipDataProgramsExtract,
        &[],
    )
    .scanning(
        PROGRAM,
        sees(
            Verdict::StrongIndicator,
            &[
                (PROGRAM, None, &[]),
                (INSTALLER, Some(0), &[]),
                (HELD_BY_THE_FILE_IN_THE_UNINSTALLER, Some(1), &["Html.Big"]),
            ],
        ),
    )
    .scanning(DATA_OF_THE_UNINSTALLER, nothing_in(DATA_OF_THE_UNINSTALLER))
    .scanning(FILE_IN_THE_UNINSTALLER, nothing_in(FILE_IN_THE_UNINSTALLER))
    .scanning(
        UNPACKED_IN_THE_UNINSTALLER,
        nothing_in(UNPACKED_IN_THE_UNINSTALLER),
    )
    .scanning(
        HELD_BY_THE_FILE_IN_THE_UNINSTALLER,
        sees(
            Verdict::StrongIndicator,
            &[(HELD_BY_THE_FILE_IN_THE_UNINSTALLER, None, &["Html.Big"])],
        ),
    )
    .extracting_with(
        Extractor::ZipPackedData,
        FILE_IN_THE_UNINSTALLER,
        &[UNPACKED_IN_THE_UNINSTALLER],
    )
    .extracting(
        UNPACKED_IN_THE_UNINSTALLER,
        &[HELD_BY_THE_FILE_IN_THE_UNINSTALLER],
    );

    let proof = proof_of(&scratch, &request, &reference);
    assert!(
        matches!(
            &proof,
            Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { object, .. })
                if *object == content_of(HELD_BY_THE_FILE_IN_THE_UNINSTALLER)
        ),
        "{proof:?}"
    );
}

const FILE_AROUND_THE_PROGRAM: &[u8] =
    b"a file that holds the program where the reference never reads";

#[test]
fn an_uninstaller_below_what_the_reference_leaves_out_brings_no_allowance_back() {
    for (program_found_by, is_proved) in std::iter::once((Extractor::DiskImageFiles, true))
        .chain(LEFT_OUT_EVEN_IN_AN_UNINSTALLER.map(|extractor| (extractor, false)))
    {
        let scratch = Scratch::new(&format!("nsis-uninstaller-in-{}", program_found_by.name()));
        let request = scratch.request(
            FILE_AROUND_THE_PROGRAM,
            &[
                PROGRAM,
                INSTALLER,
                UNINSTALLER,
                DATA_OF_THE_UNINSTALLER,
                FILE_IN_THE_UNINSTALLER,
            ],
            "Html.Big",
        );
        let reference = a_reference_that_reads_the_data_of_an_uninstaller_by_itself(
            Extractor::NsisFiles,
            &["Html.Big"],
        )
        .scanning(
            FILE_AROUND_THE_PROGRAM,
            sees(
                Verdict::StrongIndicator,
                &[
                    (FILE_AROUND_THE_PROGRAM, None, &[]),
                    (FILE_IN_THE_UNINSTALLER, Some(0), &["Html.Big"]),
                ],
            ),
        )
        .extracting_with(program_found_by, FILE_AROUND_THE_PROGRAM, &[PROGRAM])
        .extracting_with(Extractor::NsisInstallers, PROGRAM, &[INSTALLER]);

        assert_is_proved_or_reached_elsewhere(
            &proof_of(&scratch, &request, &reference),
            FILE_IN_THE_UNINSTALLER,
            is_proved,
        );
    }
}

#[test]
fn an_uninstaller_the_reference_leaves_out_for_another_reason_too_brings_no_allowance() {
    for extractor in LEFT_OUT_EVEN_IN_AN_UNINSTALLER {
        let scratch = Scratch::new(&format!("nsis-uninstaller-also-{}", extractor.name()));
        scratch.export(INSTALLER);
        let request = scratch.request(
            PROGRAM,
            &[
                INSTALLER,
                UNINSTALLER,
                DATA_OF_THE_UNINSTALLER,
                FILE_IN_THE_UNINSTALLER,
            ],
            "Html.Big",
        );
        let reference = a_reference_that_reads_the_data_of_an_uninstaller_by_itself(
            Extractor::NsisFiles,
            &["Html.Big"],
        )
        .extracting_with(extractor, INSTALLER, &[UNINSTALLER]);

        assert_is_proved_or_reached_elsewhere(
            &proof_of(&scratch, &request, &reference),
            DATA_OF_THE_UNINSTALLER,
            false,
        );
    }
}

fn assert_is_proved_or_reached_elsewhere(proof: &Proof, content: &[u8], is_proved: bool) {
    if is_proved {
        assert!(matches!(proof, Proof::Confirmed(_)), "{proof:?}");
    } else {
        assert!(
            matches!(
                proof,
                Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { object, .. })
                    if *object == content_of(content)
            ),
            "{proof:?}"
        );
    }
}

#[test]
fn an_uninstaller_is_never_found_as_an_object_of_the_program_that_only_helps_to_write_it() {
    let scratch = Scratch::new("nsis-uninstaller-found");
    let exported = scratch.request(PROGRAM, &[UNINSTALLER], "Html.Big");
    let request = ObjectRequest {
        input: content_of(PROGRAM),
        debar_path: ObjectPath(vec![content_of(UNINSTALLER)]),
        container_type: None,
        input_file: exported.input_file.clone(),
        exported_objects: exported.exported_objects.clone(),
    };

    assert_eq!(
        find_objects(
            &[request],
            &scratch.0.join("found"),
            &a_reference_that_detects_an_uninstaller_alone()
        )
        .unwrap(),
        BTreeSet::new()
    );
}

#[test]
fn an_uninstaller_is_not_proved_below_an_installer_that_does_not_write_it() {
    let scratch = Scratch::new("nsis-uninstaller-of-another");
    scratch.export(OTHER_INSTALLER);
    let below_another: [&[&[u8]]; 2] = [&[OTHER_INSTALLER, UNINSTALLER], &[UNINSTALLER]];
    for chain in below_another {
        let request = scratch.request(PROGRAM, chain, "Html.Big");

        assert!(matches!(
            proof_of(
                &scratch,
                &request,
                &a_reference_that_detects_an_uninstaller_alone()
            ),
            Proof::NotConfirmed(Unconfirmed::NotIndependentlyExtracted { .. })
        ));
    }
}

const FILE_THAT_GOES_ON: &[u8] = b"an archive, its end, zeros and an object behind them";
const OBJECT_BEHIND_THE_END: &[u8] = b"an object behind the end";

fn a_reference_that_detects_the_object_behind_the_end_alone(whole: Seen) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(FILE_THAT_GOES_ON, whole)
        .scanning(
            OBJECT_BEHIND_THE_END,
            sees(
                Verdict::StrongIndicator,
                &[(OBJECT_BEHIND_THE_END, None, &["Html.Big"])],
            ),
        )
        .extracting_with(
            Extractor::ObjectsBehindAnEnd,
            FILE_THAT_GOES_ON,
            &[OBJECT_BEHIND_THE_END],
        )
}

#[test]
fn an_object_behind_an_end_is_proved_by_its_extractor_and_a_scan_alone() {
    let scratch = Scratch::new("behind-an-end");
    let request = scratch.request(FILE_THAT_GOES_ON, &[OBJECT_BEHIND_THE_END], "Html.Big");
    let reference = a_reference_that_detects_the_object_behind_the_end_alone(sees(
        Verdict::NothingFound,
        &[(FILE_THAT_GOES_ON, None, &[])],
    ));

    assert_eq!(
        proof_of(&scratch, &request, &reference),
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(OBJECT_BEHIND_THE_END),
            scanned_in: content_of(OBJECT_BEHIND_THE_END),
            links: vec![link(
                Extractor::ObjectsBehindAnEnd,
                &[OBJECT_BEHIND_THE_END]
            )],
            reached_elsewhere_without_it: vec![],
        })
    );
}

#[test]
fn an_object_behind_an_end_the_reference_reads_elsewhere_is_never_one_it_leaves_out() {
    let scratch = Scratch::new("behind-an-end-read-elsewhere");
    let request = scratch.request(FILE_THAT_GOES_ON, &[OBJECT_BEHIND_THE_END], "Html.Big");
    let reference = a_reference_that_detects_the_object_behind_the_end_alone(sees(
        Verdict::StrongIndicator,
        &[
            (FILE_THAT_GOES_ON, None, &[]),
            (NESTED, Some(0), &[]),
            (OBJECT_BEHIND_THE_END, Some(1), &["Html.Big"]),
        ],
    ));

    assert!(matches!(
        proof_of(&scratch, &request, &reference),
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { .. })
    ));
}

#[test]
fn every_extractor_is_read_where_the_image_writes_what_it_finds() {
    let written: BTreeSet<&str> = include_str!("../../observer/independent-extract")
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '-')
        .collect();

    for extractor in Extractor::ALL {
        assert!(written.contains(extractor.name()), "{extractor:?}");
    }
}

const FILE_ENDING_IN_AN_ARCHIVE: &[u8] = b"JM\x01\x00 an archive whose directory alone gives sizes";
const LISTED_MEMBER: &[u8] = b"PK\x03\x04 a header without sizes and its data";
const WHAT_THE_MEMBER_HOLDS: &[u8] = b"what the listed member holds";

fn a_reference_that_detects_what_a_listed_member_holds_alone(whole: Seen) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(FILE_ENDING_IN_AN_ARCHIVE, whole)
        .scanning(
            LISTED_MEMBER,
            sees(Verdict::NothingFound, &[(LISTED_MEMBER, None, &[])]),
        )
        .scanning(
            WHAT_THE_MEMBER_HOLDS,
            sees(
                Verdict::StrongIndicator,
                &[(WHAT_THE_MEMBER_HOLDS, None, &["Html.Big"])],
            ),
        )
        .extracting_with(
            Extractor::ZipMembersListedBehindBytes,
            FILE_ENDING_IN_AN_ARCHIVE,
            &[LISTED_MEMBER],
        )
        .extracting_with(
            Extractor::ZipMemberRecord,
            LISTED_MEMBER,
            &[WHAT_THE_MEMBER_HOLDS],
        )
}

#[test]
fn what_a_member_listed_behind_bytes_holds_is_proved_link_by_link_and_by_a_scan_alone() {
    let scratch = Scratch::new("listed-behind-bytes");
    let request = scratch.request(
        FILE_ENDING_IN_AN_ARCHIVE,
        &[LISTED_MEMBER, WHAT_THE_MEMBER_HOLDS],
        "Html.Big",
    );
    let reference = a_reference_that_detects_what_a_listed_member_holds_alone(sees(
        Verdict::NothingFound,
        &[(FILE_ENDING_IN_AN_ARCHIVE, None, &[])],
    ));

    assert_eq!(
        proof_of(&scratch, &request, &reference),
        Proof::Confirmed(Confirmation::ExtractedAndScanned {
            object: content_of(WHAT_THE_MEMBER_HOLDS),
            scanned_in: content_of(WHAT_THE_MEMBER_HOLDS),
            links: vec![
                link(Extractor::ZipMembersListedBehindBytes, &[LISTED_MEMBER]),
                link(
                    Extractor::ZipMemberRecord,
                    &[LISTED_MEMBER, WHAT_THE_MEMBER_HOLDS]
                ),
            ],
            reached_elsewhere_without_it: vec![],
        })
    );
}

#[test]
fn what_a_listed_member_holds_is_never_left_out_when_the_reference_reaches_it_elsewhere() {
    let scratch = Scratch::new("listed-behind-bytes-reached-elsewhere");
    let request = scratch.request(
        FILE_ENDING_IN_AN_ARCHIVE,
        &[LISTED_MEMBER, WHAT_THE_MEMBER_HOLDS],
        "Html.Big",
    );
    let reference = a_reference_that_detects_what_a_listed_member_holds_alone(sees(
        Verdict::StrongIndicator,
        &[
            (FILE_ENDING_IN_AN_ARCHIVE, None, &[]),
            (NESTED, Some(0), &[]),
            (WHAT_THE_MEMBER_HOLDS, Some(1), &["Html.Big"]),
        ],
    ));

    assert!(matches!(
        proof_of(&scratch, &request, &reference),
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { .. })
    ));
}

const ARCHIVE_READ_IN_ANOTHER_WAY: &[u8] = b"PK\x03\x04 an archive one program reads its own way";
const PACKED_BYTES: &[u8] = b"the packed bytes of a member that program extracts";
const WHAT_THEY_UNPACK_TO: &[u8] = b"content that program extracts";
const STORED_BYTES: &[u8] = b"the bytes of a stored member that program extracts";

fn a_reference_that_detects_what_a_program_extracts_alone(whole: Seen) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(ARCHIVE_READ_IN_ANOTHER_WAY, whole)
        .scanning(
            PACKED_BYTES,
            sees(Verdict::NothingFound, &[(PACKED_BYTES, None, &[])]),
        )
        .scanning(
            WHAT_THEY_UNPACK_TO,
            sees(
                Verdict::StrongIndicator,
                &[(WHAT_THEY_UNPACK_TO, None, &["Html.Big"])],
            ),
        )
        .scanning(
            STORED_BYTES,
            sees(
                Verdict::StrongIndicator,
                &[(STORED_BYTES, None, &["Html.Big"])],
            ),
        )
        .extracting_with(
            Extractor::ZipDataProgramsExtract,
            ARCHIVE_READ_IN_ANOTHER_WAY,
            &[PACKED_BYTES, STORED_BYTES],
        )
        .extracting_with(
            Extractor::ZipPackedData,
            PACKED_BYTES,
            &[WHAT_THEY_UNPACK_TO],
        )
        .extracting_with(Extractor::ZipPackedData, STORED_BYTES, &[STORED_BYTES])
}

fn an_archive_whose_member_the_reference_leaves_out() -> Seen {
    sees(
        Verdict::NothingFound,
        &[(ARCHIVE_READ_IN_ANOTHER_WAY, None, &[])],
    )
}

#[test]
fn what_a_program_extracts_from_an_archive_is_proved_by_its_packed_bytes_and_what_they_hold() {
    let unpacked = link(
        Extractor::ZipPackedData,
        &[PACKED_BYTES, WHAT_THEY_UNPACK_TO],
    );
    for (packed, content, below_the_packed_data) in [
        (PACKED_BYTES, WHAT_THEY_UNPACK_TO, Some(unpacked)),
        (STORED_BYTES, STORED_BYTES, None),
    ] {
        let scratch = Scratch::new(&format!("a-program-extracts-{}", packed.len()));
        let request = scratch.request(ARCHIVE_READ_IN_ANOTHER_WAY, &[packed, content], "Html.Big");
        let reference = a_reference_that_detects_what_a_program_extracts_alone(
            an_archive_whose_member_the_reference_leaves_out(),
        );

        assert_eq!(
            proof_of(&scratch, &request, &reference),
            Proof::Confirmed(Confirmation::ExtractedAndScanned {
                object: content_of(content),
                scanned_in: content_of(content),
                links: std::iter::once(link(Extractor::ZipDataProgramsExtract, &[packed]))
                    .chain(below_the_packed_data)
                    .collect(),
                reached_elsewhere_without_it: vec![],
            })
        );
    }
}

#[test]
fn what_a_program_extracts_is_never_left_out_when_the_reference_reaches_it_elsewhere() {
    for reached in [PACKED_BYTES, WHAT_THEY_UNPACK_TO] {
        let scratch = Scratch::new(&format!("a-program-extracts-elsewhere-{}", reached.len()));
        let request = scratch.request(
            ARCHIVE_READ_IN_ANOTHER_WAY,
            &[PACKED_BYTES, WHAT_THEY_UNPACK_TO],
            "Html.Big",
        );
        let reference = a_reference_that_detects_what_a_program_extracts_alone(sees(
            Verdict::StrongIndicator,
            &[
                (ARCHIVE_READ_IN_ANOTHER_WAY, None, &[]),
                (NESTED, Some(0), &[]),
                (reached, Some(1), &["Html.Big"]),
            ],
        ));

        assert!(matches!(
            proof_of(&scratch, &request, &reference),
            Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { .. })
        ));
    }
}

fn a_detection_on_packed_data_itself(whole: Seen, name: &str, packed: &'static [u8]) -> Proof {
    let scratch = Scratch::new(name);
    let request = scratch.request(ARCHIVE_READ_IN_ANOTHER_WAY, &[packed], "Html.Big");
    let reference = a_reference_that_detects_what_a_program_extracts_alone(whole).scanning(
        packed,
        sees(Verdict::StrongIndicator, &[(packed, None, &["Html.Big"])]),
    );
    proof_of(&scratch, &request, &reference)
}

#[test]
fn a_detection_on_packed_data_is_proved_only_while_the_reference_never_reaches_what_the_data_holds()
{
    for packed in [PACKED_BYTES, STORED_BYTES] {
        assert_eq!(
            a_detection_on_packed_data_itself(
                an_archive_whose_member_the_reference_leaves_out(),
                &format!("detected-as-packed-{}", packed.len()),
                packed,
            ),
            Proof::Confirmed(Confirmation::ExtractedAndScanned {
                object: content_of(packed),
                scanned_in: content_of(packed),
                links: vec![link(Extractor::ZipDataProgramsExtract, &[packed])],
                reached_elsewhere_without_it: vec![],
            })
        );
    }

    let detected_there: [&[&str]; 2] = [&[], &["Html.Big"]];
    for detections in detected_there {
        let proof = a_detection_on_packed_data_itself(
            sees(
                Verdict::StrongIndicator,
                &[
                    (ARCHIVE_READ_IN_ANOTHER_WAY, None, &[]),
                    (WHAT_THEY_UNPACK_TO, Some(0), detections),
                ],
            ),
            &format!("detected-as-packed-unpacked-elsewhere-{}", detections.len()),
            PACKED_BYTES,
        );

        assert!(matches!(
            proof,
            Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { object, .. })
                if object == content_of(WHAT_THEY_UNPACK_TO)
        ));
    }
}

#[test]
fn packed_data_below_other_packed_data_fails_when_the_reference_reaches_what_it_holds() {
    let scratch = Scratch::new("second-packed-data-unpacked-elsewhere");
    let request = scratch.request(
        ARCHIVE_READ_IN_ANOTHER_WAY,
        &[STORED_BYTES, ARCHIVE, PACKED_BYTES],
        "Html.Big",
    );
    let reference = |whole| {
        ReferenceStandIn::default()
            .scanning(ARCHIVE_READ_IN_ANOTHER_WAY, whole)
            .scanning(
                PACKED_BYTES,
                sees(
                    Verdict::StrongIndicator,
                    &[(PACKED_BYTES, None, &["Html.Big"])],
                ),
            )
            .extracting_with(
                Extractor::ZipDataProgramsExtract,
                ARCHIVE_READ_IN_ANOTHER_WAY,
                &[STORED_BYTES],
            )
            .extracting_with(Extractor::ZipPackedData, STORED_BYTES, &[ARCHIVE])
            .extracting_with(Extractor::ZipDataProgramsExtract, ARCHIVE, &[PACKED_BYTES])
            .extracting_with(
                Extractor::ZipPackedData,
                PACKED_BYTES,
                &[WHAT_THEY_UNPACK_TO],
            )
    };

    assert!(matches!(
        proof_of(
            &scratch,
            &request,
            &reference(an_archive_whose_member_the_reference_leaves_out())
        ),
        Proof::Confirmed(_)
    ));
    assert!(matches!(
        proof_of(
            &scratch,
            &request,
            &reference(sees(
                Verdict::NothingFound,
                &[
                    (ARCHIVE_READ_IN_ANOTHER_WAY, None, &[]),
                    (WHAT_THEY_UNPACK_TO, Some(0), &[]),
                ],
            ))
        ),
        Proof::NotConfirmed(Unconfirmed::LinkReachedElsewhere { object, .. })
            if object == content_of(WHAT_THEY_UNPACK_TO)
    ));
}

#[test]
fn a_detection_on_packed_data_fails_while_what_the_data_holds_is_unknown() {
    let scratch = Scratch::new("detected-as-packed-content-unknown");
    let request = scratch.request(ARCHIVE_READ_IN_ANOTHER_WAY, &[MEMBER], "Html.Big");
    let nothing_said_of_its_content = || {
        ReferenceStandIn::default()
            .scanning(
                ARCHIVE_READ_IN_ANOTHER_WAY,
                an_archive_whose_member_the_reference_leaves_out(),
            )
            .scanning(
                MEMBER,
                sees(Verdict::StrongIndicator, &[(MEMBER, None, &["Html.Big"])]),
            )
            .extracting_with(
                Extractor::ZipDataProgramsExtract,
                ARCHIVE_READ_IN_ANOTHER_WAY,
                &[MEMBER],
            )
    };

    for reference in [
        nothing_said_of_its_content(),
        nothing_said_of_its_content().stopped_by_a_limit(MEMBER, Extractor::ZipPackedData),
    ] {
        let proof = proof_of(&scratch, &request, &reference);
        assert_eq!(
            proof,
            Proof::NotConfirmed(Unconfirmed::ContentOfPackedDataUnknown {
                packed_data: content_of(MEMBER),
            })
        );
        assert!(judged_with_an_admission_and_a_decision(&request, proof).fails());
    }
}

#[test]
fn bytes_that_unpack_count_for_nothing_below_a_link_that_does_not_show_a_program_extracts_them() {
    let found_by_another = Extractor::ALL
        .into_iter()
        .filter(|extractor| *extractor != Extractor::ZipDataProgramsExtract);
    for another in found_by_another {
        let scratch = Scratch::new(&format!("unpacked-below-{}", another.name()));
        let request = scratch.request(
            ARCHIVE,
            &[VERIFIED_ENTRY, PACKED_BYTES, WHAT_THEY_UNPACK_TO],
            "Html.Big",
        );
        let reference = a_reference_that_detects_what_a_program_extracts_alone(
            an_archive_whose_member_the_reference_leaves_out(),
        )
        .scanning(
            ARCHIVE,
            sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
        )
        .extracting_with(
            Extractor::ZipDataProgramsExtract,
            ARCHIVE,
            &[VERIFIED_ENTRY],
        )
        .extracting_with(
            Extractor::ZipMembersListedBehindBytes,
            ARCHIVE,
            &[VERIFIED_ENTRY],
        )
        .extracting_with(Extractor::ZipPackedData, VERIFIED_ENTRY, &[VERIFIED_ENTRY]);
        let reference = if another == Extractor::NsisUninstallers {
            reference.writing_an_uninstaller(ARCHIVE, VERIFIED_ENTRY, PACKED_BYTES)
        } else {
            reference.extracting_with(another, VERIFIED_ENTRY, &[PACKED_BYTES])
        };

        assert_eq!(
            proof_of(&scratch, &request, &reference),
            Proof::NotConfirmed(Unconfirmed::NotIndependentlyExtracted {
                container: content_of(PACKED_BYTES),
                object: content_of(WHAT_THEY_UNPACK_TO),
                verified_links: vec![
                    ExtractedLink {
                        debar_path: ObjectPath(vec![content_of(VERIFIED_ENTRY)]),
                        extractors: BTreeSet::from([
                            Extractor::ZipDataProgramsExtract,
                            Extractor::ZipMembersListedBehindBytes,
                        ]),
                    },
                    link(another, &[VERIFIED_ENTRY, PACKED_BYTES]),
                ],
            }),
            "{another:?}"
        );
    }
}

#[test]
fn unpacking_any_bytes_there_are_is_no_evidence_against_a_member_no_extractor_could_look_for() {
    let decided = |reference: ReferenceStandIn, name: &str| {
        let scratch = Scratch::new(name);
        let request = scratch.request(ARCHIVE, &[VERIFIED_ENTRY, MEMBER], "Html.Big");
        let proof = proof_of(&scratch, &request, &reference);
        !judged_with_an_admission_and_a_decision(&request, proof).fails()
    };
    let nothing_opens = || {
        ReferenceStandIn::default()
            .scanning(
                ARCHIVE,
                sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])]),
            )
            .extracting_with(Extractor::Zip64Entries, ARCHIVE, &[VERIFIED_ENTRY])
    };

    assert!(decided(
        nothing_opens().extracting_with(
            Extractor::ZipPackedData,
            VERIFIED_ENTRY,
            &[VERIFIED_ENTRY]
        ),
        "unpacked-any-bytes",
    ));
    assert!(decided(
        nothing_opens().stopped_by_a_limit(VERIFIED_ENTRY, Extractor::ZipPackedData),
        "stopped-on-any-bytes",
    ));
}

#[test]
fn packed_bytes_that_hold_something_else_or_were_not_unpacked_whole_fail_the_proof() {
    let scratch = Scratch::new("packed-bytes-hold-another");
    let request = scratch.request(
        ARCHIVE_READ_IN_ANOTHER_WAY,
        &[PACKED_BYTES, MEMBER],
        "Html.Big",
    );
    let reference = || {
        a_reference_that_detects_what_a_program_extracts_alone(
            an_archive_whose_member_the_reference_leaves_out(),
        )
    };
    let (container, object) = (content_of(PACKED_BYTES), content_of(MEMBER));

    assert_eq!(
        proof_of(&scratch, &request, &reference()),
        Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers { container, object })
    );
    let scratch = Scratch::new("packed-bytes-not-unpacked-whole");
    assert_eq!(
        proof_of(
            &scratch,
            &request,
            &reference().stopped_by_a_limit(PACKED_BYTES, Extractor::ZipPackedData)
        ),
        Proof::NotConfirmed(Unconfirmed::ExtractionStopped { container, object })
    );
}

const FILE_WITH_A_PART: &[u8] = b"a file with a part the reference leaves out";
const WHOLE_ARCHIVE: &[u8] = b"PK\x03\x04 two members, their directory and its end";
const REST_OF_THE_ARCHIVE: &[u8] = b"all that follows the first header, taken for one member";

#[test]
fn the_rest_of_an_archive_in_a_part_only_debar_reads_is_never_the_one_member_of_a_record() {
    let found_by_another = Extractor::ALL.into_iter().filter(|extractor| {
        !matches!(
            extractor,
            Extractor::ZipMembersListedBehindBytes
                | Extractor::ZipMemberRecord
                | Extractor::NsisUninstallers
                | Extractor::ZipPackedData
        )
    });
    for part_extractor in found_by_another {
        let scratch = Scratch::new(&format!("rest-of-archive-{}", part_extractor.name()));
        let request = scratch.request(
            FILE_WITH_A_PART,
            &[WHOLE_ARCHIVE, REST_OF_THE_ARCHIVE],
            "Html.Big",
        );
        let reference = ReferenceStandIn::default()
            .scanning(
                FILE_WITH_A_PART,
                sees(Verdict::NothingFound, &[(FILE_WITH_A_PART, None, &[])]),
            )
            .scanning(
                WHOLE_ARCHIVE,
                sees(Verdict::NothingFound, &[(WHOLE_ARCHIVE, None, &[])]),
            )
            .scanning(
                REST_OF_THE_ARCHIVE,
                sees(
                    Verdict::StrongIndicator,
                    &[(REST_OF_THE_ARCHIVE, None, &["Html.Big"])],
                ),
            )
            .extracting_with(part_extractor, FILE_WITH_A_PART, &[WHOLE_ARCHIVE])
            .extracting_with(
                Extractor::ZipMemberRecord,
                WHOLE_ARCHIVE,
                &[REST_OF_THE_ARCHIVE],
            );

        assert_eq!(
            proof_of(&scratch, &request, &reference),
            Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
                container: content_of(WHOLE_ARCHIVE),
                object: content_of(REST_OF_THE_ARCHIVE),
            }),
            "{part_extractor:?}"
        );
    }
}

#[test]
fn the_rest_of_an_archive_a_listed_member_holds_is_never_the_one_member_of_a_record() {
    let scratch = Scratch::new("rest-of-archive-in-a-listed-member");
    let request = scratch.request(
        FILE_ENDING_IN_AN_ARCHIVE,
        &[LISTED_MEMBER, WHOLE_ARCHIVE, REST_OF_THE_ARCHIVE],
        "Html.Big",
    );
    let reference = ReferenceStandIn::default()
        .scanning(
            FILE_ENDING_IN_AN_ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[(FILE_ENDING_IN_AN_ARCHIVE, None, &[])],
            ),
        )
        .scanning(
            LISTED_MEMBER,
            sees(Verdict::NothingFound, &[(LISTED_MEMBER, None, &[])]),
        )
        .scanning(
            WHOLE_ARCHIVE,
            sees(Verdict::NothingFound, &[(WHOLE_ARCHIVE, None, &[])]),
        )
        .scanning(
            REST_OF_THE_ARCHIVE,
            sees(
                Verdict::StrongIndicator,
                &[(REST_OF_THE_ARCHIVE, None, &["Html.Big"])],
            ),
        )
        .extracting_with(
            Extractor::ZipMembersListedBehindBytes,
            FILE_ENDING_IN_AN_ARCHIVE,
            &[LISTED_MEMBER],
        )
        .extracting_with(Extractor::ZipMemberRecord, LISTED_MEMBER, &[WHOLE_ARCHIVE])
        .extracting_with(
            Extractor::ZipMemberRecord,
            WHOLE_ARCHIVE,
            &[REST_OF_THE_ARCHIVE],
        );

    assert_eq!(
        proof_of(&scratch, &request, &reference),
        Proof::NotConfirmed(Unconfirmed::NotAmongExtractedMembers {
            container: content_of(WHOLE_ARCHIVE),
            object: content_of(REST_OF_THE_ARCHIVE),
        })
    );
}

#[test]
fn what_a_listed_member_holds_is_proved_in_a_part_only_debar_reads_too() {
    for part_extractor in [Extractor::Ole2Parts, Extractor::TnefContent] {
        let scratch = Scratch::new(&format!("listed-in-a-part-{}", part_extractor.name()));
        let request = scratch.request(
            FILE_WITH_A_PART,
            &[
                FILE_ENDING_IN_AN_ARCHIVE,
                LISTED_MEMBER,
                WHAT_THE_MEMBER_HOLDS,
            ],
            "Html.Big",
        );
        let reference = a_reference_that_detects_what_a_listed_member_holds_alone(sees(
            Verdict::NothingFound,
            &[(FILE_ENDING_IN_AN_ARCHIVE, None, &[])],
        ))
        .scanning(
            FILE_WITH_A_PART,
            sees(Verdict::NothingFound, &[(FILE_WITH_A_PART, None, &[])]),
        )
        .extracting_with(
            part_extractor,
            FILE_WITH_A_PART,
            &[FILE_ENDING_IN_AN_ARCHIVE],
        );

        assert_eq!(
            proof_of(&scratch, &request, &reference),
            Proof::Confirmed(Confirmation::ExtractedAndScanned {
                object: content_of(WHAT_THE_MEMBER_HOLDS),
                scanned_in: content_of(WHAT_THE_MEMBER_HOLDS),
                links: vec![
                    link(part_extractor, &[FILE_ENDING_IN_AN_ARCHIVE]),
                    link(
                        Extractor::ZipMembersListedBehindBytes,
                        &[FILE_ENDING_IN_AN_ARCHIVE, LISTED_MEMBER]
                    ),
                    link(
                        Extractor::ZipMemberRecord,
                        &[
                            FILE_ENDING_IN_AN_ARCHIVE,
                            LISTED_MEMBER,
                            WHAT_THE_MEMBER_HOLDS
                        ]
                    ),
                ],
                reached_elsewhere_without_it: vec![],
            })
        );
    }
}

#[test]
fn an_object_debar_invented_in_a_file_the_reference_reads_again_is_refused() {
    let scratch = Scratch::new("nested-invented");
    for path in [
        &[READ_AGAIN_BY_BOTH, READ_AGAIN_BY_BOTH, HELD_BY_IT][..],
        &[READ_AGAIN_BY_BOTH, HELD_BY_IT][..],
    ] {
        let reference = ReferenceStandIn::default()
            .scanning(
                READ_AGAIN_BY_BOTH,
                sees(
                    Verdict::NothingFound,
                    &[
                        (READ_AGAIN_BY_BOTH, None, &[]),
                        (READ_AGAIN_BY_BOTH, Some(0), &[]),
                    ],
                ),
            )
            .scanning(
                HELD_BY_IT,
                sees(
                    Verdict::StrongIndicator,
                    &[(HELD_BY_IT, None, &["Html.Big"])],
                ),
            );
        scratch.export(HELD_BY_IT);
        let proof = proof_of(
            &scratch,
            &scratch.request(READ_AGAIN_BY_BOTH, path, "Html.Big"),
            &reference,
        );
        assert!(matches!(proof, Proof::NotConfirmed(_)), "{proof:?}");
    }
}

const REPEATED: &str = "Body.FirstPartRepeated.UNOFFICIAL";
const REPEATED_BODY: &str = "Body.FirstPartRepeated:0:*:41424344{36-40}5a5a";
const FORGOTTEN: &[u8] = b"ABCDABCD........ABCDABCDABCDABCDABCDABCDABCDABCDZZ";
const WITHOUT_THE_LAST: &[u8] = b"ABCDABCD........ABCDABCDABCDABCDABCDABCDABCD....ZZ";
const WITHOUT_THE_FIRST_LATER_ONE: &[u8] = b"ABCDABCD............ABCDABCDABCDABCDABCDABCDABCDZZ";
const DETECTED_WITHOUT_THE_LAST: &[(&[u8], Option<u64>, &[&str])] =
    &[(WITHOUT_THE_LAST, None, &[REPEATED])];
const DETECTED_WITHOUT_THE_FIRST_LATER_ONE: &[(&[u8], Option<u64>, &[&str])] =
    &[(WITHOUT_THE_FIRST_LATER_ONE, None, &[REPEATED])];

fn a_reference_that_forgets_the_first_part(without_the_last: Seen) -> ReferenceStandIn {
    ReferenceStandIn::default()
        .loading_extended_signatures(&[REPEATED_BODY])
        .scanning(
            FORGOTTEN,
            sees(Verdict::NothingFound, &[(FORGOTTEN, None, &[])]),
        )
        .scanning(WITHOUT_THE_LAST, without_the_last)
        .scanning(
            WITHOUT_THE_FIRST_LATER_ONE,
            sees(
                Verdict::StrongIndicator,
                DETECTED_WITHOUT_THE_FIRST_LATER_ONE,
            ),
        )
}

fn missed_on_the_input(input: &[u8]) -> Proof {
    Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput {
        object: content_of(input),
        reported: BTreeSet::new(),
    })
}

#[test]
fn a_first_part_the_reference_forgets_is_proved_in_the_bytes_and_by_the_reference_in_every_copy_with_seven_left()
 {
    let scratch = Scratch::new("forgotten-first-part");
    let reference = a_reference_that_forgets_the_first_part(sees(
        Verdict::StrongIndicator,
        DETECTED_WITHOUT_THE_LAST,
    ));

    assert_eq!(
        proof_of(
            &scratch,
            &scratch.request(FORGOTTEN, &[], REPEATED),
            &reference
        ),
        Proof::Confirmed(Confirmation::InEveryCopyWithSevenLaterFirstPartsLeft {
            object: content_of(FORGOTTEN),
            copies: vec![
                content_of(WITHOUT_THE_LAST),
                content_of(WITHOUT_THE_FIRST_LATER_ONE),
            ],
            first_part_ends_at: 8,
            second_part_starts_at: 48,
            later_occurrences: 8,
        })
    );
}

#[test]
fn a_forgotten_first_part_is_not_proved_when_the_reference_misses_it_trusts_it_or_reaches_a_limit_in_one_copy()
 {
    for (name, once_blanked) in [
        (
            "missed",
            sees(Verdict::NothingFound, &[(WITHOUT_THE_LAST, None, &[])]),
        ),
        (
            "another",
            sees(
                Verdict::StrongIndicator,
                &[(WITHOUT_THE_LAST, None, &["Body.Another.UNOFFICIAL"])],
            ),
        ),
        ("trusted", sees(Verdict::Trusted, DETECTED_WITHOUT_THE_LAST)),
        (
            "limit",
            sees(
                Verdict::StrongIndicator,
                &[(
                    WITHOUT_THE_LAST,
                    None,
                    &[REPEATED, "Heuristics.Limits.Exceeded.MaxFiles"],
                )],
            ),
        ),
        (
            "another type",
            Seen {
                file_type: Some("CL_TYPE_HTML"),
                ..sees(Verdict::StrongIndicator, DETECTED_WITHOUT_THE_LAST)
            },
        ),
        (
            "inside",
            sees(
                Verdict::StrongIndicator,
                &[(WITHOUT_THE_LAST, None, &[]), (ENTRY, Some(0), &[REPEATED])],
            ),
        ),
    ] {
        let scratch = Scratch::new(&format!("forgotten-first-part-{name}"));

        assert_eq!(
            proof_of(
                &scratch,
                &scratch.request(FORGOTTEN, &[], REPEATED),
                &a_reference_that_forgets_the_first_part(once_blanked)
            ),
            missed_on_the_input(FORGOTTEN),
            "{name}"
        );
    }
}

#[test]
fn a_detection_debar_invents_is_never_a_forgotten_first_part() {
    let inputs_that_do_not_hold_it: [(&str, &[u8]); 6] = [
        (
            "the first part the reference always keeps",
            b"....ABCD........ABCDABCDABCDABCDABCDABCDABCDABCDZZ",
        ),
        (
            "no first part",
            b"ABCD....................................ZZ",
        ),
        (
            "no second part",
            b"ABCDABCD........ABCDABCDABCDABCDABCDABCDABCDABCD..",
        ),
        (
            "no first part at the distance",
            b"ABCD............ABCDABCDABCDABCDABCDABCDABCDABCD..ZZ",
        ),
        (
            "the first part past the longest distance",
            b"ABCDABCD.........ABCDABCDABCDABCDABCDABCDABCDABCDZZ",
        ),
        (
            "too few later first parts for the reference to forget it",
            b"ABCDABCD............ABCDABCDABCDABCDABCDABCDABCDZZ",
        ),
    ];
    for (name, input) in inputs_that_do_not_hold_it {
        let scratch = Scratch::new(&format!("invented-{}", name.replace(' ', "-")));
        let reference = ReferenceStandIn::default().loading_extended_signatures(&[REPEATED_BODY]);

        assert_eq!(
            proof_of(&scratch, &scratch.request(input, &[], REPEATED), &reference),
            missed_on_the_input(input),
            "{name}"
        );
        assert_eq!(
            reference.scanned(),
            BTreeSet::from([content_of(input)]),
            "{name}"
        );
    }
}

#[test]
fn a_forgotten_first_part_is_read_only_from_one_signature_of_two_literal_parts_anywhere_in_any_file()
 {
    let signatures_that_do_not_show_it: [&[&str]; 11] = [
        &[],
        &[REPEATED_BODY, REPEATED_BODY],
        &["Body.Another:0:*:41424344{36-40}5a5a"],
        &["Body.FirstPartRepeated:1:*:41424344{36-40}5a5a"],
        &["Body.FirstPartRepeated:0:0:41424344{36-40}5a5a"],
        &["Body.FirstPartRepeated:0:*:41424344{36-40}5a5a:200"],
        &["Body.FirstPartRepeated:0:*:4142434?{36-40}5a5a"],
        &["Body.FirstPartRepeated:0:*:41424344{-40}5a5a"],
        &["Body.FirstPartRepeated:0:*:41424344{40-36}5a5a"],
        &["Body.FirstPartRepeated:0:*:41424344{36-40}5a5a{1-2}2e"],
        &["Body.FirstPartRepeated:0:*:41424344*5a5a"],
    ];
    for (case, lines) in signatures_that_do_not_show_it.iter().enumerate() {
        let scratch = Scratch::new(&format!("another-signature-{case}"));
        let reference = a_reference_that_forgets_the_first_part(sees(
            Verdict::StrongIndicator,
            DETECTED_WITHOUT_THE_LAST,
        ))
        .loading_extended_signatures(lines);

        assert_eq!(
            proof_of(
                &scratch,
                &scratch.request(FORGOTTEN, &[], REPEATED),
                &reference
            ),
            missed_on_the_input(FORGOTTEN),
            "{lines:?}"
        );
    }
}

#[test]
fn a_name_no_unsigned_database_gives_is_never_proved_by_a_forgotten_first_part() {
    let scratch = Scratch::new("forgotten-first-part-of-a-signed-database");
    let name = "Body.FirstPartRepeated";
    let reference = a_reference_that_forgets_the_first_part(sees(
        Verdict::StrongIndicator,
        &[(WITHOUT_THE_LAST, None, &[name])],
    ));

    assert_eq!(
        proof_of(&scratch, &scratch.request(FORGOTTEN, &[], name), &reference),
        missed_on_the_input(FORGOTTEN)
    );
}

#[test]
fn a_forgotten_first_part_is_never_the_proof_of_another_name_or_of_a_detection_inside_the_input() {
    let scratch = Scratch::new("forgotten-first-part-elsewhere");
    let once_blanked = || {
        a_reference_that_forgets_the_first_part(sees(
            Verdict::StrongIndicator,
            DETECTED_WITHOUT_THE_LAST,
        ))
    };
    let holding_it = once_blanked().scanning(
        ARCHIVE,
        sees(
            Verdict::NothingFound,
            &[(ARCHIVE, None, &[]), (FORGOTTEN, Some(0), &[])],
        ),
    );

    assert_eq!(
        proof_of(
            &scratch,
            &scratch.first_match_request(FORGOTTEN, &[], REPEATED),
            &once_blanked()
        ),
        missed_on_the_input(FORGOTTEN)
    );
    assert_eq!(
        proof_of(
            &scratch,
            &scratch.request(ARCHIVE, &[FORGOTTEN], REPEATED),
            &holding_it
        ),
        missed_on_the_input(FORGOTTEN)
    );
}

#[test]
fn a_forgotten_first_part_is_not_proved_where_a_database_of_another_kind_could_explain_the_miss() {
    let scratch = Scratch::new("forgotten-first-part-other-databases");
    let reference = a_reference_that_forgets_the_first_part(sees(
        Verdict::StrongIndicator,
        DETECTED_WITHOUT_THE_LAST,
    ))
    .loading_other_databases_as_well();

    assert_eq!(
        proof_of(
            &scratch,
            &scratch.request(FORGOTTEN, &[], REPEATED),
            &reference
        ),
        missed_on_the_input(FORGOTTEN)
    );
}

#[test]
fn a_forgotten_first_part_is_not_proved_where_the_reference_trusts_the_input_or_reaches_a_limit_on_it()
 {
    let cases = [
        ("trusted", sees(Verdict::Trusted, &[(FORGOTTEN, None, &[])])),
        (
            "limit",
            sees(
                Verdict::StrongIndicator,
                &[(FORGOTTEN, None, &["Heuristics.Limits.Exceeded.MaxFiles"])],
            ),
        ),
    ];
    for (name, on_the_input) in cases {
        let scratch = Scratch::new(&format!("forgotten-first-part-input-{name}"));
        let reference = a_reference_that_forgets_the_first_part(sees(
            Verdict::StrongIndicator,
            DETECTED_WITHOUT_THE_LAST,
        ))
        .scanning(FORGOTTEN, on_the_input);

        assert!(
            matches!(
                proof_of(
                    &scratch,
                    &scratch.request(FORGOTTEN, &[], REPEATED),
                    &reference
                ),
                Proof::NotConfirmed(_)
            ),
            "{name}"
        );
    }
}

#[test]
fn an_input_that_holds_the_parts_never_proves_the_detection_on_an_object_inside_it() {
    let scratch = Scratch::new("forgotten-first-part-inside");
    let reference = a_reference_that_forgets_the_first_part(sees(
        Verdict::StrongIndicator,
        DETECTED_WITHOUT_THE_LAST,
    ))
    .scanning(
        FORGOTTEN,
        sees(
            Verdict::NothingFound,
            &[(FORGOTTEN, None, &[]), (ENTRY, Some(0), &[])],
        ),
    );

    assert_eq!(
        proof_of(
            &scratch,
            &scratch.request(FORGOTTEN, &[ENTRY], REPEATED),
            &reference
        ),
        missed_on_the_input(ENTRY)
    );
}

const RECORDING: &[u8] = b"ID3 a recording the reference reaches and never scans";
const GENERIC: &str = "Win.Generic";

fn as_data(verdict: Verdict, names: &[&'static str]) -> Seen {
    sees(verdict, &[(RECORDING, None, names)]).typed("CL_TYPE_BINARY_DATA")
}

fn a_recording_never_scanned() -> ReferenceStandIn {
    ReferenceStandIn::default()
        .scanning(
            RECORDING,
            sees(Verdict::NothingFound, &[(RECORDING, None, &[])]).never_scanning(&[0]),
        )
        .scanning(
            ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[(ARCHIVE, None, &[]), (RECORDING, Some(0), &[])],
            )
            .never_scanning(&[1]),
        )
        .seeing_as_data(RECORDING, as_data(Verdict::StrongIndicator, &[GENERIC]))
}

fn proof_on_the_recording(name: &str, reference: &ReferenceStandIn) -> Proof {
    let scratch = Scratch::new(&format!("never-scanned-{name}"));
    proof_of(
        &scratch,
        &scratch.request(RECORDING, &[], GENERIC),
        reference,
    )
}

fn proof_on_the_recording_in_an_archive(name: &str, reference: &ReferenceStandIn) -> Proof {
    let scratch = Scratch::new(&format!("never-scanned-in-an-archive-{name}"));
    scratch.export(RECORDING);
    proof_of(
        &scratch,
        &scratch.request(ARCHIVE, &[RECORDING], GENERIC),
        reference,
    )
}

fn proved_as_data() -> Proof {
    Proof::Confirmed(Confirmation::ScannedAsData {
        object: content_of(RECORDING),
    })
}

fn not_kept_back_by_its_type(told: Told, file_type: Option<&str>, reported: &[&str]) -> Proof {
    Proof::NotConfirmed(Unconfirmed::NotKeptBackByItsType {
        object: content_of(RECORDING),
        alone: ScannedAlone {
            told,
            file_type: file_type.map(str::to_owned),
            reported: reported.iter().map(|name| (*name).to_owned()).collect(),
        },
    })
}

#[test]
fn a_detection_in_a_file_typed_as_never_scanned_is_proved_by_telling_the_reference_that_it_is_data()
{
    let reference = a_recording_never_scanned();
    assert_eq!(
        proof_on_the_recording("proved", &reference),
        proved_as_data()
    );
    assert_eq!(
        reference.scanned_as_data(),
        BTreeSet::from([content_of(RECORDING)])
    );

    let reference = a_recording_never_scanned();
    assert_eq!(
        proof_on_the_recording_in_an_archive("proved", &reference),
        proved_as_data()
    );
    assert_eq!(
        reference.scanned(),
        BTreeSet::from([content_of(ARCHIVE), content_of(RECORDING)])
    );
    assert_eq!(reference.probed(), BTreeSet::from([content_of(ARCHIVE)]));
}

#[test]
fn a_file_the_reference_scans_as_another_type_is_never_told_to_be_data() {
    for file_type in [None, Some("CL_TYPE_HTML"), Some("CL_TYPE_BINARY_DATA")] {
        let mut on_it = sees(Verdict::NothingFound, &[(RECORDING, None, &[])]);
        on_it.file_type = file_type;
        let reference = a_recording_never_scanned().scanning(RECORDING, on_it);
        assert_eq!(
            proof_on_the_recording("another-type", &reference),
            Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput {
                object: content_of(RECORDING),
                reported: BTreeSet::new(),
            })
        );
        assert_eq!(reference.scanned_as_data(), BTreeSet::new());
    }
}

#[test]
fn a_file_typed_as_never_scanned_that_the_reference_reports_something_on_is_never_told_to_be_data()
{
    let reference = a_recording_never_scanned().scanning(
        RECORDING,
        sees(
            Verdict::StrongIndicator,
            &[(RECORDING, None, &["Win.Other"])],
        )
        .never_scanning(&[0]),
    );
    assert_eq!(
        proof_on_the_recording("reported-on", &reference),
        Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput {
            object: content_of(RECORDING),
            reported: BTreeSet::from(["Win.Other".to_owned()]),
        })
    );
    assert_eq!(reference.scanned_as_data(), BTreeSet::new());
}

#[test]
fn a_trusted_input_and_a_limit_reached_on_it_are_never_blamed_on_its_type() {
    let limit = "Heuristics.Limits.Exceeded.MaxFiles";
    for (on_it, expected) in [
        (
            sees(Verdict::Trusted, &[(RECORDING, None, &[])]),
            Unconfirmed::InputTrusted {
                input: content_of(RECORDING),
            },
        ),
        (
            sees(Verdict::PotentiallyUnwanted, &[(RECORDING, None, &[limit])]),
            Unconfirmed::ProofScanReachedALimit {
                scanned: content_of(RECORDING),
                limits: BTreeSet::from([limit.to_owned()]),
            },
        ),
    ] {
        let reference = a_recording_never_scanned().scanning(RECORDING, on_it.never_scanning(&[0]));
        assert_eq!(
            proof_on_the_recording("in-the-input", &reference),
            Proof::NotConfirmed(expected)
        );
        assert_eq!(reference.scanned_as_data(), BTreeSet::new());
    }
}

#[test]
fn a_detection_the_reference_does_not_make_on_the_file_as_data_is_not_proved() {
    let object = content_of(RECORDING);
    let limit = "Heuristics.Limits.Exceeded.MaxRecursion";
    for (name, seen, expected) in [
        (
            "ignored-name",
            as_data(Verdict::NothingFound, &[]),
            not_kept_back_by_its_type(Told::ItIsData, Some("CL_TYPE_BINARY_DATA"), &[]),
        ),
        (
            "another-name",
            as_data(Verdict::StrongIndicator, &["Win.Other"]),
            not_kept_back_by_its_type(Told::ItIsData, Some("CL_TYPE_BINARY_DATA"), &["Win.Other"]),
        ),
        (
            "inside-it",
            sees(
                Verdict::StrongIndicator,
                &[(RECORDING, None, &[]), (ENTRY, Some(0), &[GENERIC])],
            )
            .typed("CL_TYPE_BINARY_DATA"),
            not_kept_back_by_its_type(Told::ItIsData, Some("CL_TYPE_BINARY_DATA"), &[]),
        ),
        (
            "scanned-as-another-type",
            as_data(Verdict::StrongIndicator, &[GENERIC]).typed("CL_TYPE_HTML"),
            not_kept_back_by_its_type(Told::ItIsData, Some("CL_TYPE_HTML"), &[GENERIC]),
        ),
        (
            "trusted",
            as_data(Verdict::Trusted, &[GENERIC]),
            Proof::NotConfirmed(Unconfirmed::ObjectTrusted { object }),
        ),
        (
            "limit",
            as_data(Verdict::StrongIndicator, &[GENERIC, limit]),
            Proof::NotConfirmed(Unconfirmed::ProofScanReachedALimit {
                scanned: object,
                limits: BTreeSet::from([limit.to_owned()]),
            }),
        ),
    ] {
        let reference = a_recording_never_scanned().seeing_as_data(RECORDING, seen);
        assert_eq!(proof_on_the_recording(name, &reference), expected, "{name}");
        assert_eq!(
            proof_on_the_recording_in_an_archive(name, &reference),
            expected,
            "{name}"
        );
    }
}

#[test]
fn a_detection_is_not_blamed_on_the_type_of_an_object_the_reference_alone_scans_trusts_or_limits() {
    let object = content_of(RECORDING);
    let limit = "Heuristics.Limits.Exceeded.MaxFiles";
    let alone = |verdict, names| sees(verdict, &[(RECORDING, None, names)]);
    for (name, seen, expected) in [
        (
            "of-another-type",
            alone(Verdict::NothingFound, &[]).typed("CL_TYPE_MP3"),
            not_kept_back_by_its_type(Told::Nothing, Some("CL_TYPE_MP3"), &[]),
        ),
        (
            "detected",
            alone(Verdict::StrongIndicator, &[GENERIC]).never_scanning(&[0]),
            not_kept_back_by_its_type(Told::Nothing, Some("CL_TYPE_IGNORED"), &[GENERIC]),
        ),
        (
            "trusted",
            alone(Verdict::Trusted, &[]).never_scanning(&[0]),
            Proof::NotConfirmed(Unconfirmed::ObjectTrusted { object }),
        ),
        (
            "limit",
            alone(Verdict::PotentiallyUnwanted, &[limit]).never_scanning(&[0]),
            Proof::NotConfirmed(Unconfirmed::ProofScanReachedALimit {
                scanned: object,
                limits: BTreeSet::from([limit.to_owned()]),
            }),
        ),
    ] {
        let reference = a_recording_never_scanned().scanning(RECORDING, seen);
        assert_eq!(
            proof_on_the_recording_in_an_archive(&format!("alone-{name}"), &reference),
            expected,
            "{name}"
        );
    }
}

#[test]
fn a_detection_in_a_file_never_scanned_is_not_proved_below_a_trusted_ancestor_or_one_not_probed() {
    let ancestor = content_of(ARCHIVE);
    for (name, reference, expected) in [
        (
            "trusted",
            a_recording_never_scanned().trusting(ARCHIVE),
            Unconfirmed::AncestorTrusted { ancestor },
        ),
        (
            "limit",
            a_recording_never_scanned().probing_into_a_limit(ARCHIVE),
            Unconfirmed::ProofScanReachedALimit {
                scanned: ancestor,
                limits: BTreeSet::from(["Heuristics.Limits.Exceeded.MaxFiles".to_owned()]),
            },
        ),
    ] {
        assert_eq!(
            proof_on_the_recording_in_an_archive(&format!("above-{name}"), &reference),
            Proof::NotConfirmed(expected)
        );
    }
}

#[test]
fn a_signature_that_may_need_its_container_is_proved_as_data_only_on_the_input_itself() {
    let object = content_of(RECORDING);
    for (name, reference, expected) in [
        (
            "bound",
            a_recording_never_scanned().bound_to_context(GENERIC),
            Unconfirmed::NeedsItsContext {
                object,
                signature: GENERIC.to_owned(),
            },
        ),
        (
            "unreviewed",
            a_recording_never_scanned().bound_to_context("{}"),
            Unconfirmed::ContextBoundSignaturesUnreviewed,
        ),
        (
            "unknown",
            a_recording_never_scanned().knowing_no_context_bound_signatures(),
            Unconfirmed::ContextBoundSignaturesUnknown,
        ),
    ] {
        assert_eq!(
            proof_on_the_recording_in_an_archive(name, &reference),
            Proof::NotConfirmed(expected)
        );
        assert_eq!(proof_on_the_recording(name, &reference), proved_as_data());
    }
}

#[test]
fn the_same_content_scanned_elsewhere_in_the_input_without_the_detection_contradicts_its_type() {
    let twice = |never_scanned: &[usize], elsewhere: &[&'static str]| {
        a_recording_never_scanned().scanning(
            ARCHIVE,
            sees(
                Verdict::NothingFound,
                &[
                    (ARCHIVE, None, &[]),
                    (RECORDING, Some(0), &[]),
                    (NESTED, Some(0), &[]),
                    (RECORDING, Some(2), elsewhere),
                ],
            )
            .never_scanning(never_scanned),
        )
    };
    assert_eq!(
        proof_on_the_recording_in_an_archive("elsewhere-too", &twice(&[1, 3], &[])),
        proved_as_data()
    );
    assert_eq!(
        proof_on_the_recording_in_an_archive("elsewhere-detected", &twice(&[1], &[GENERIC])),
        proved_as_data()
    );
    for reported in [&[][..], &["Win.Other"][..]] {
        assert_eq!(
            proof_on_the_recording_in_an_archive("elsewhere-scanned", &twice(&[1], reported)),
            Proof::NotConfirmed(Unconfirmed::ReachedElsewhereWithoutIt {
                object: content_of(RECORDING),
                elsewhere: vec![ReachedElsewhere {
                    reference_path: ObjectPath(vec![content_of(NESTED), content_of(RECORDING)]),
                    reported: reported.iter().map(|name| (*name).to_owned()).collect(),
                }],
            })
        );
    }
}

#[test]
fn a_file_never_scanned_is_told_to_be_data_only_where_debar_exported_its_very_bytes() {
    let scratch = Scratch::new("never-scanned-not-exported");
    let request = scratch.request(ARCHIVE, &[RECORDING], GENERIC);
    let object = content_of(RECORDING);
    assert_eq!(
        proof_of(&scratch, &request, &a_recording_never_scanned()),
        Proof::NotConfirmed(Unconfirmed::ObjectNotExported { object })
    );
    scratch.file(&format!("objects/{object}"), CARVED);
    assert_eq!(
        proof_of(&scratch, &request, &a_recording_never_scanned()),
        Proof::NotConfirmed(Unconfirmed::ExportedContentDiffers {
            object,
            exported: content_of(CARVED),
        })
    );
}

#[test]
fn another_name_than_the_reference_reported_without_every_match_is_never_proved_as_data() {
    let scratch = Scratch::new("never-scanned-first-match");
    let reference = a_recording_never_scanned();
    assert_eq!(
        proof_of(
            &scratch,
            &scratch.first_match_request(RECORDING, &[], GENERIC),
            &reference,
        ),
        Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput {
            object: content_of(RECORDING),
            reported: BTreeSet::new(),
        })
    );
    assert_eq!(reference.scanned_as_data(), BTreeSet::new());
}

#[test]
fn the_type_explains_a_miss_only_where_every_identical_sibling_is_left_out_for_it() {
    let siblings = |never_scanned: &[usize], second: &[&'static str]| {
        a_recording_never_scanned().scanning(
            ARCHIVE,
            sees(
                Verdict::StrongIndicator,
                &[
                    (ARCHIVE, None, &[]),
                    (RECORDING, Some(0), &[]),
                    (RECORDING, Some(0), second),
                ],
            )
            .never_scanning(never_scanned),
        )
    };
    assert_eq!(
        proof_on_the_recording_in_an_archive("siblings", &siblings(&[1, 2], &[])),
        proved_as_data()
    );
    for (never_scanned, second) in [(&[1][..], &[][..]), (&[1][..], &[GENERIC][..])] {
        let reference = siblings(never_scanned, second);
        assert_eq!(
            proof_on_the_recording_in_an_archive("a-sibling-scanned", &reference),
            Proof::NotConfirmed(Unconfirmed::NotReportedInWholeInput {
                object: content_of(RECORDING),
                reported: BTreeSet::new(),
            })
        );
        assert_eq!(reference.scanned_as_data(), BTreeSet::new());
    }
}

const NAMED_BY_A_PROGRAM: &str = "Beside.Program";

fn a_reference_whose_programs_are_turned_off(
    held: &'static [(&'static [u8], Option<u64>, &'static [&'static str])],
    without_the_start_up_program: Option<Seen>,
) -> ReferenceStandIn {
    ReferenceStandIn {
        without_start_up_programs: without_the_start_up_program
            .map(|seen| BTreeMap::from([(content_of(ARCHIVE), seen)])),
        ..ReferenceStandIn::default().scanning(ARCHIVE, sees(Verdict::NothingFound, held))
    }
}

#[test]
fn a_detection_missed_while_a_start_up_program_is_loaded_is_proved_by_the_same_scan_without_it() {
    let scratch = Scratch::new("programs-turned-off");
    let reference = a_reference_whose_programs_are_turned_off(
        &[(ARCHIVE, None, &[]), (ENTRY, Some(0), &[])],
        Some(sees(
            Verdict::StrongIndicator,
            &[
                (ARCHIVE, None, &[]),
                (ENTRY, Some(0), &[NAMED_BY_A_PROGRAM]),
            ],
        )),
    );

    assert_eq!(
        proof_of(
            &scratch,
            &scratch.request(ARCHIVE, &[ENTRY], NAMED_BY_A_PROGRAM),
            &reference
        ),
        Proof::Confirmed(Confirmation::InWholeInputWithoutStartUpPrograms {
            object: content_of(ENTRY)
        })
    );
}

#[test]
fn a_detection_provable_only_in_the_whole_input_is_not_proved_by_leaving_a_program_out() {
    let scratch = Scratch::new("programs-turned-off-first-match");
    let reference = a_reference_whose_programs_are_turned_off(
        &[(ARCHIVE, None, &[])],
        Some(sees(
            Verdict::StrongIndicator,
            &[(ARCHIVE, None, &[NAMED_BY_A_PROGRAM])],
        )),
    );

    assert_eq!(
        proof_of(
            &scratch,
            &scratch.first_match_request(ARCHIVE, &[], NAMED_BY_A_PROGRAM),
            &reference
        ),
        missed_on_the_input(ARCHIVE)
    );
}

#[test]
fn a_detection_the_reference_misses_without_the_start_up_program_too_is_not_proved_by_it() {
    for (name, without_it) in [
        ("no start-up program", None),
        (
            "missed",
            Some(sees(Verdict::NothingFound, &[(ARCHIVE, None, &[])])),
        ),
        (
            "another name",
            Some(sees(
                Verdict::StrongIndicator,
                &[(ARCHIVE, None, &["Another.Program"])],
            )),
        ),
        (
            "trusted",
            Some(sees(
                Verdict::Trusted,
                &[(ARCHIVE, None, &[NAMED_BY_A_PROGRAM])],
            )),
        ),
        (
            "limit",
            Some(sees(
                Verdict::StrongIndicator,
                &[(
                    ARCHIVE,
                    None,
                    &[NAMED_BY_A_PROGRAM, "Heuristics.Limits.Exceeded.MaxFiles"],
                )],
            )),
        ),
        (
            "elsewhere",
            Some(sees(
                Verdict::StrongIndicator,
                &[
                    (ARCHIVE, None, &[]),
                    (ENTRY, Some(0), &[NAMED_BY_A_PROGRAM]),
                ],
            )),
        ),
        (
            "another type",
            Some(Seen {
                file_type: Some("CL_TYPE_HTML"),
                ..sees(
                    Verdict::StrongIndicator,
                    &[(ARCHIVE, None, &[NAMED_BY_A_PROGRAM])],
                )
            }),
        ),
    ] {
        let scratch = Scratch::new(&format!(
            "programs-not-turned-off-{}",
            name.replace(' ', "-")
        ));
        assert_eq!(
            proof_of(
                &scratch,
                &scratch.request(ARCHIVE, &[], NAMED_BY_A_PROGRAM),
                &a_reference_whose_programs_are_turned_off(&[(ARCHIVE, None, &[])], without_it)
            ),
            missed_on_the_input(ARCHIVE),
            "{name}"
        );
    }
}
