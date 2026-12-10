mod error;
mod record;
mod sha256;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};

pub use error::ReportError;
pub use sha256::{NotLowercaseHexSha256, Sha256};

pub const SCHEMA_VERSION: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ObjectId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    NothingFound,
    Trusted,
    StrongIndicator,
    PotentiallyUnwanted,
}

impl fmt::Display for Verdict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NothingFound => "nothing_found",
            Self::Trusted => "trusted",
            Self::StrongIndicator => "strong_indicator",
            Self::PotentiallyUnwanted => "potentially_unwanted",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Limit {
    ScanTime,
    FileSize,
    ScanSize,
    Files,
    Recursion,
    VbaModuleSize,
    DecodedScriptSize,
    HeldBytes,
    UndecodedCompression,
    NotBuilt,
    DamagedStructure,
    MissingVolume,
    AlternateDataStream,
    ServiceData,
    Encrypted,
    ExtraSize,
    ExtraFiles,
    AddedScanTime,
    ExtraContentFailed,
    ExtraDepth,
    EmailLineFolds,
    EmailHeaderBytes,
    EmailHeaders,
    EmailMimeArguments,
    EmailMimeParts,
    Decoder,
    DecodedFolderSize,
    SectionHashBytesPerObjectByte,
    LargestHashedSection,
    IconGroupEntries,
    RtfObjectDataDepth,
    RegularExpressionObjectSize,
    RegularExpressionSteps,
    RegularExpressionChoices,
    RegularExpressionStack,
    RegularExpressionInstructionsPerStep,
    WaitingCandidates,
    SpillSpace,
    ProgramWork,
    ProgramState,
    #[serde(rename = "type-finds")]
    HeldTypeFinds,
    TypeFindsLeftOut,
}

const EVERY_LIMIT: [Limit; 42] = [
    Limit::ScanTime,
    Limit::FileSize,
    Limit::ScanSize,
    Limit::Files,
    Limit::Recursion,
    Limit::VbaModuleSize,
    Limit::DecodedScriptSize,
    Limit::HeldBytes,
    Limit::UndecodedCompression,
    Limit::NotBuilt,
    Limit::DamagedStructure,
    Limit::MissingVolume,
    Limit::AlternateDataStream,
    Limit::ServiceData,
    Limit::Encrypted,
    Limit::ExtraSize,
    Limit::ExtraFiles,
    Limit::AddedScanTime,
    Limit::ExtraContentFailed,
    Limit::ExtraDepth,
    Limit::EmailLineFolds,
    Limit::EmailHeaderBytes,
    Limit::EmailHeaders,
    Limit::EmailMimeArguments,
    Limit::EmailMimeParts,
    Limit::Decoder,
    Limit::DecodedFolderSize,
    Limit::SectionHashBytesPerObjectByte,
    Limit::LargestHashedSection,
    Limit::IconGroupEntries,
    Limit::RtfObjectDataDepth,
    Limit::RegularExpressionObjectSize,
    Limit::RegularExpressionSteps,
    Limit::RegularExpressionChoices,
    Limit::RegularExpressionStack,
    Limit::RegularExpressionInstructionsPerStep,
    Limit::WaitingCandidates,
    Limit::SpillSpace,
    Limit::ProgramWork,
    Limit::ProgramState,
    Limit::HeldTypeFinds,
    Limit::TypeFindsLeftOut,
];

impl Limit {
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        EVERY_LIMIT.into_iter().find(|limit| limit.name() == name)
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ScanTime => "scan-time",
            Self::FileSize => "file-size",
            Self::ScanSize => "scan-size",
            Self::Files => "files",
            Self::Recursion => "recursion",
            Self::VbaModuleSize => "vba-module-size",
            Self::DecodedScriptSize => "decoded-script-size",
            Self::HeldBytes => "held-bytes",
            Self::UndecodedCompression => "undecoded-compression",
            Self::NotBuilt => "not-built",
            Self::DamagedStructure => "damaged-structure",
            Self::MissingVolume => "missing-volume",
            Self::AlternateDataStream => "alternate-data-stream",
            Self::ServiceData => "service-data",
            Self::Encrypted => "encrypted",
            Self::ExtraSize => "extra-size",
            Self::ExtraFiles => "extra-files",
            Self::AddedScanTime => "added-scan-time",
            Self::ExtraContentFailed => "extra-content-failed",
            Self::ExtraDepth => "extra-depth",
            Self::EmailLineFolds => "email-line-folds",
            Self::EmailHeaderBytes => "email-header-bytes",
            Self::EmailHeaders => "email-headers",
            Self::EmailMimeArguments => "email-mime-arguments",
            Self::EmailMimeParts => "email-mime-parts",
            Self::Decoder => "decoder",
            Self::DecodedFolderSize => "decoded-folder-size",
            Self::SectionHashBytesPerObjectByte => "section-hash-bytes-per-object-byte",
            Self::LargestHashedSection => "largest-hashed-section",
            Self::IconGroupEntries => "icon-group-entries",
            Self::RtfObjectDataDepth => "rtf-object-data-depth",
            Self::RegularExpressionObjectSize => "regular-expression-object-size",
            Self::RegularExpressionSteps => "regular-expression-steps",
            Self::RegularExpressionChoices => "regular-expression-choices",
            Self::RegularExpressionStack => "regular-expression-stack",
            Self::RegularExpressionInstructionsPerStep => {
                "regular-expression-instructions-per-step"
            }
            Self::WaitingCandidates => "waiting-candidates",
            Self::SpillSpace => "spill-space",
            Self::ProgramWork => "program-work",
            Self::ProgramState => "program-state",
            Self::HeldTypeFinds => "type-finds",
            Self::TypeFindsLeftOut => "type-finds-left-out",
        }
    }

    pub fn every_name() -> impl Iterator<Item = &'static str> {
        EVERY_LIMIT.into_iter().map(Self::name)
    }
}

impl fmt::Display for Limit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scanner {
    pub name: String,
    pub version: String,
    pub databases: Vec<DatabaseVersion>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseVersion {
    pub name: String,
    pub version: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub id: ObjectId,
    pub parent: Option<ObjectId>,
    pub depth: u32,
    pub file_type: Option<String>,
    pub size: u64,
    pub sha256: Sha256,
    pub detections: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    scanner: Scanner,
    verdict: Verdict,
    limits_reached: Option<BTreeSet<Limit>>,
    top_level: Object,
    descendants: Vec<Object>,
}

impl Report {
    pub fn from_parts(
        scanner: Scanner,
        verdict: Verdict,
        objects: Vec<Object>,
    ) -> Result<Self, ReportError> {
        let mut objects = objects.into_iter();
        let top_level = objects.next().ok_or(ReportError::NoTopLevelObject)?;
        let descendants: Vec<Object> = objects.collect();
        check_object_tree(&top_level, &descendants)?;
        Ok(Self {
            scanner,
            verdict,
            limits_reached: None,
            top_level,
            descendants,
        })
    }

    pub fn read(input: impl BufRead) -> Result<Self, ReportError> {
        let records = record::read_lines(input)?;
        let facts = record::top_level_facts(&records)?;
        let report = Self::from_parts(
            facts.scanner,
            facts.verdict,
            records
                .into_iter()
                .map(record::Record::into_object)
                .collect(),
        )?;
        Ok(match facts.limits_reached {
            Some(limits) => report.with_limits_reached(limits),
            None => report,
        })
    }

    #[must_use]
    pub fn with_limits_reached(mut self, limits: BTreeSet<Limit>) -> Self {
        self.limits_reached = Some(limits);
        self
    }

    pub fn write(&self, output: impl Write) -> Result<(), ReportError> {
        record::write_lines(
            output,
            &self.scanner,
            self.verdict,
            self.limits_reached.as_ref(),
            self.objects(),
        )
    }

    #[must_use]
    pub fn scanner(&self) -> &Scanner {
        &self.scanner
    }

    #[must_use]
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    #[must_use]
    pub fn limits_reached(&self) -> Option<&BTreeSet<Limit>> {
        self.limits_reached.as_ref()
    }

    #[must_use]
    pub fn top_level(&self) -> &Object {
        &self.top_level
    }

    pub fn objects(&self) -> impl Iterator<Item = &Object> {
        std::iter::once(&self.top_level).chain(&self.descendants)
    }

    #[must_use]
    pub fn children_of(&self, parent: ObjectId) -> Vec<&Object> {
        self.descendants
            .iter()
            .filter(|object| object.parent == Some(parent))
            .collect()
    }
}

fn check_object_tree(top_level: &Object, descendants: &[Object]) -> Result<(), ReportError> {
    if top_level.parent.is_some() {
        return Err(ReportError::FirstRecordIsNotTopLevel);
    }
    if top_level.depth != 0 {
        return Err(ReportError::TopLevelNotAtDepthZero);
    }
    let mut depth_by_id = BTreeMap::from([(top_level.id, top_level.depth)]);
    for (line, child) in (2..).zip(descendants) {
        let Some(parent) = child.parent else {
            return Err(ReportError::SecondTopLevelObject { line });
        };
        let Some(&parent_depth) = depth_by_id.get(&parent) else {
            return Err(ReportError::UnknownParent { line, parent });
        };
        if child.depth <= parent_depth {
            return Err(ReportError::NotDeeperThanParent { line });
        }
        if depth_by_id.insert(child.id, child.depth).is_some() {
            return Err(ReportError::DuplicateId { line, id: child.id });
        }
    }
    Ok(())
}
