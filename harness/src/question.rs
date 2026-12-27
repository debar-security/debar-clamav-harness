use std::env::consts::ARCH;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use harness_report::{SCHEMA_VERSION, Sha256};
use serde::Serialize;
use sha2::{Digest, Sha256 as Sha256Hasher};

use crate::inputs::{Inputs, InputsError};
use crate::start_up_programs::is_a_start_up_program;

const NAMED_BY_DIGEST: &str = "@sha256:";
const EXTENDED_SIGNATURES_EXTENSION: &str = "ndb";
const PROGRAMS_EXTENSION: &str = "cbc";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    handed: Vec<Handed>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Handed {
    Word(String),
    Image(String),
    Content {
        #[serde(skip)]
        path: PathBuf,
        mounted_at: &'static str,
        content: Sha256,
    },
    EachInputAt(&'static str),
    Unseen(Unseen),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unseen {
    ContainerName,
    Labels,
    ReportsOwner,
    ReportsAt(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub struct ContainerRun<'run> {
    pub name: &'run str,
    pub labels: &'run [String],
    pub owner: &'run str,
    pub inputs: &'run Path,
    pub reports: &'run Path,
}

#[derive(Serialize)]
struct WrittenQuestion<'question> {
    architecture: &'static str,
    report_schema: u64,
    handed: &'question [Handed],
}

impl Question {
    #[must_use]
    pub fn new(handed: Vec<Handed>) -> Self {
        Self { handed }
    }

    #[must_use]
    pub fn container_arguments(&self, run: &ContainerRun<'_>) -> Vec<String> {
        self.handed
            .iter()
            .flat_map(|handed| match handed {
                Handed::Word(word) | Handed::Image(word) => vec![word.clone()],
                Handed::Content {
                    path, mounted_at, ..
                } => read_only_volume(path, mounted_at),
                Handed::EachInputAt(mount) => read_only_volume(run.inputs, mount),
                Handed::Unseen(Unseen::ContainerName) => {
                    vec!["--name".to_owned(), run.name.to_owned()]
                }
                Handed::Unseen(Unseen::Labels) => run
                    .labels
                    .iter()
                    .flat_map(|label| ["--label".to_owned(), label.clone()])
                    .collect(),
                Handed::Unseen(Unseen::ReportsOwner) => {
                    vec!["--user".to_owned(), run.owner.to_owned()]
                }
                Handed::Unseen(Unseen::ReportsAt(mount)) => vec![
                    "--volume".to_owned(),
                    format!("{}:{mount}", run.reports.display()),
                ],
            })
            .collect()
    }

    #[must_use]
    pub fn names_its_image_by_digest(&self) -> bool {
        self.handed
            .iter()
            .any(|handed| matches!(handed, Handed::Image(image) if image.contains(NAMED_BY_DIGEST)))
    }

    pub fn written(&self) -> serde_json::Result<String> {
        serde_json::to_string(&WrittenQuestion {
            architecture: ARCH,
            report_schema: SCHEMA_VERSION,
            handed: &self.handed,
        })
    }
}

fn read_only_volume(path: &Path, mounted_at: &str) -> Vec<String> {
    vec![
        "--volume".to_owned(),
        format!("{}:{mounted_at}:ro", path.display()),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Databases {
    directory: PathBuf,
    content: Sha256,
}

impl Databases {
    pub fn read(directory: &Path) -> Result<Self, InputsError> {
        let files = Inputs::find(directory)?;
        let mut every_file = Sha256Hasher::new();
        for relative in files.relative_paths() {
            let path = files.root().join(relative);
            let content =
                content_of_file(&path).map_err(|error| InputsError::Unreadable { path, error })?;
            let name = relative.as_os_str().as_encoded_bytes();
            every_file.update(format!("{content} {} ", name.len()));
            every_file.update(name);
        }
        Ok(Self {
            directory: directory.to_owned(),
            content: Sha256::from_digest(every_file.finalize().into()),
        })
    }

    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn signatures_if_all_are_extended(&self) -> Result<Option<Vec<String>>, InputsError> {
        let unreadable = |path: &Path, error| InputsError::Unreadable {
            path: path.to_owned(),
            error,
        };
        let mut lines = Vec::new();
        for entry in
            fs::read_dir(&self.directory).map_err(|error| unreadable(&self.directory, error))?
        {
            let entry = entry.map_err(|error| unreadable(&self.directory, error))?;
            let path = entry.path();
            let is_a_file = entry
                .file_type()
                .map_err(|error| unreadable(&path, error))?
                .is_file();
            if !is_a_file || path.extension() != Some(EXTENDED_SIGNATURES_EXTENSION.as_ref()) {
                return Ok(None);
            }
            let content = fs::read(&path).map_err(|error| unreadable(&path, error))?;
            lines.extend(
                String::from_utf8_lossy(&content)
                    .lines()
                    .map(ToOwned::to_owned),
            );
        }
        Ok(Some(lines))
    }

    pub fn without_start_up_programs(
        &self,
        destination: &Path,
    ) -> Result<Option<Self>, InputsError> {
        let unreadable = |path: &Path, error| InputsError::Unreadable {
            path: path.to_owned(),
            error,
        };
        let mut kept = Vec::new();
        let mut leaves_one_out = false;
        for entry in
            fs::read_dir(&self.directory).map_err(|error| unreadable(&self.directory, error))?
        {
            let entry = entry.map_err(|error| unreadable(&self.directory, error))?;
            let path = entry.path();
            let is_a_file = entry
                .file_type()
                .map_err(|error| unreadable(&path, error))?
                .is_file();
            if !is_a_file {
                return Ok(None);
            }
            let is_a_start_up_program = path.extension() == Some(PROGRAMS_EXTENSION.as_ref())
                && is_a_start_up_program(
                    &fs::read(&path).map_err(|error| unreadable(&path, error))?,
                );
            if is_a_start_up_program {
                leaves_one_out = true;
            } else {
                kept.push((destination.join(entry.file_name()), path));
            }
        }
        if !leaves_one_out {
            return Ok(None);
        }
        fs::create_dir_all(destination).map_err(|error| unreadable(destination, error))?;
        for (copy, path) in kept {
            fs::copy(&path, &copy).map_err(|error| unreadable(&copy, error))?;
        }
        Self::read(destination).map(Some)
    }

    #[must_use]
    pub fn handed_at(&self, mounted_at: &'static str) -> Handed {
        Handed::Content {
            path: self.directory.clone(),
            mounted_at,
            content: self.content,
        }
    }
}

pub fn content_of_file(path: &Path) -> io::Result<Sha256> {
    let mut hasher = Sha256Hasher::new();
    io::copy(&mut File::open(path)?, &mut hasher)?;
    Ok(Sha256::from_digest(hasher.finalize().into()))
}

#[must_use]
pub fn content_of_text(text: &str) -> Sha256 {
    Sha256::from_digest(Sha256Hasher::digest(text).into())
}
