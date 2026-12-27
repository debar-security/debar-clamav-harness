use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use harness_report::Sha256;
use serde::{Deserialize, Serialize};

use crate::moment::Moment;
use crate::printable_name::printable;
use crate::question::{Question, content_of_text};

pub const LONGEST_SCAN_WHOSE_ANSWER_IS_KEPT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum About {
    Input { name: String, content: Sha256 },
    Databases,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub asked_at: Moment,
    pub text: String,
}

pub type AnswersByQuestion = BTreeMap<About, Answer>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Asking {
    #[default]
    WhatIsNotKept,
    Everything,
}

#[derive(Debug)]
pub struct AnswerBook {
    kept: Option<PathBuf>,
    asking: Asking,
    asked_at: Moment,
    written_to: Option<PathBuf>,
    used: Mutex<BTreeMap<String, AnswersByQuestion>>,
}

#[derive(Debug)]
pub enum AnswersError {
    Unusable { path: PathBuf, error: io::Error },
    Damaged { path: PathBuf, line: usize },
    AnotherQuestion { path: PathBuf },
    AnsweredTwice { path: PathBuf, about: About },
    AnsweredOtherwise { about: About, kept_at: Moment },
    QuestionNotWritten(serde_json::Error),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuestionLine {
    question: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerLine {
    about: About,
    asked_at: Moment,
    answer: String,
}

impl AnswerBook {
    #[must_use]
    pub fn new(
        kept: Option<PathBuf>,
        asking: Asking,
        asked_at: Moment,
        written_to: Option<PathBuf>,
    ) -> Self {
        Self {
            kept,
            asking,
            asked_at,
            written_to,
            used: Mutex::default(),
        }
    }

    #[must_use]
    pub fn asked_at(&self) -> Moment {
        self.asked_at
    }

    #[must_use]
    pub fn asking(&self) -> Asking {
        self.asking
    }

    #[must_use]
    pub fn takes_part_in(&self, question: &Question) -> bool {
        (self.kept.is_some() || self.written_to.is_some()) && question.names_its_image_by_digest()
    }

    #[must_use]
    pub fn writes(&self, question: &Question) -> bool {
        self.written_to.is_some() && question.names_its_image_by_digest()
    }

    pub fn kept(
        &self,
        question: &Question,
        wanted: impl Fn(&About) -> bool,
    ) -> Result<AnswersByQuestion, AnswersError> {
        let Some(directory) = &self.kept else {
            return Ok(BTreeMap::new());
        };
        let written = question
            .written()
            .map_err(AnswersError::QuestionNotWritten)?;
        let path = directory.join(file_name(&written));
        let unusable = |error| AnswersError::Unusable {
            path: path.clone(),
            error,
        };
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(missing) if missing.kind() == io::ErrorKind::NotFound => {
                fs::metadata(directory).map_err(unusable)?;
                return Ok(BTreeMap::new());
            }
            Err(error) => return Err(unusable(error)),
        };
        let mut lines = BufReader::new(file).lines().zip(1_usize..);
        let first = match lines.next() {
            Some((line, _)) => line.map_err(unusable)?,
            None => String::new(),
        };
        let asked: QuestionLine =
            serde_json::from_str(&first).map_err(|_| AnswersError::Damaged {
                path: path.clone(),
                line: 1,
            })?;
        if asked.question != written {
            return Err(AnswersError::AnotherQuestion { path });
        }
        let mut answers = BTreeMap::new();
        for (line, number) in lines {
            let line: AnswerLine =
                serde_json::from_str(&line.map_err(unusable)?).map_err(|_| {
                    AnswersError::Damaged {
                        path: path.clone(),
                        line: number,
                    }
                })?;
            if !wanted(&line.about) {
                continue;
            }
            let answer = Answer {
                asked_at: line.asked_at,
                text: line.answer,
            };
            if answers.insert(line.about.clone(), answer).is_some() {
                return Err(AnswersError::AnsweredTwice {
                    path,
                    about: line.about,
                });
            }
        }
        Ok(answers)
    }

    pub fn use_answers(
        &self,
        question: &Question,
        answers: AnswersByQuestion,
    ) -> Result<(), AnswersError> {
        if !self.writes(question) {
            return Ok(());
        }
        let written = question
            .written()
            .map_err(AnswersError::QuestionNotWritten)?;
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(written)
            .or_default()
            .extend(answers);
        Ok(())
    }

    pub fn write(&self) -> Result<(), AnswersError> {
        let Some(directory) = &self.written_to else {
            return Ok(());
        };
        write_answers(
            directory,
            &self.used.lock().unwrap_or_else(PoisonError::into_inner),
        )
    }
}

fn write_answers(
    directory: &Path,
    every_question: &BTreeMap<String, AnswersByQuestion>,
) -> Result<(), AnswersError> {
    let unusable = |path: &Path| {
        let path = path.to_owned();
        move |error| AnswersError::Unusable { path, error }
    };
    fs::create_dir_all(directory).map_err(unusable(directory))?;
    for (question, answers) in every_question {
        let path = directory.join(file_name(question));
        let mut file = BufWriter::new(File::create(&path).map_err(unusable(&path))?);
        let mut write_line = |line: serde_json::Result<String>| {
            let line = line.map_err(AnswersError::QuestionNotWritten)?;
            writeln!(file, "{line}").map_err(unusable(&path))
        };
        write_line(serde_json::to_string(&QuestionLine {
            question: question.clone(),
        }))?;
        for (about, answer) in answers {
            write_line(serde_json::to_string(&AnswerLine {
                about: about.clone(),
                asked_at: answer.asked_at,
                answer: answer.text.clone(),
            }))?;
        }
        file.flush().map_err(unusable(&path))?;
    }
    Ok(())
}

fn file_name(question: &str) -> String {
    format!("{}.jsonl", content_of_text(question))
}

#[must_use]
pub fn times_of_scans_run_one_after_another(
    started: SystemTime,
    ended: &[Option<SystemTime>],
) -> Vec<Option<Duration>> {
    std::iter::once(Some(started))
        .chain(ended.iter().copied())
        .zip(ended)
        .map(|(began, ended)| (*ended)?.duration_since(began?).ok())
        .collect()
}

#[must_use]
pub fn is_whole(scans: &[(String, Option<Duration>)]) -> bool {
    scans
        .windows(2)
        .all(|pair| pair.first().map(|(answer, _)| answer) == pair.last().map(|(answer, _)| answer))
        && scans
            .iter()
            .any(|(_, time)| time.is_some_and(|time| time <= LONGEST_SCAN_WHOSE_ANSWER_IS_KEPT))
}

impl fmt::Display for About {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input { name, content } => write!(formatter, "{} ({content})", printable(name)),
            Self::Databases => formatter.write_str("the databases"),
        }
    }
}

impl fmt::Display for AnswersError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unusable { path, error } => {
                write!(
                    formatter,
                    "cannot use the kept answers {}: {error}",
                    path.display()
                )
            }
            Self::Damaged { path, line } => {
                write!(
                    formatter,
                    "{}:{line}: this is no kept answer",
                    path.display()
                )
            }
            Self::AnotherQuestion { path } => write!(
                formatter,
                "{} holds the answers to another question than its name says",
                path.display()
            ),
            Self::AnsweredTwice { path, about } => {
                write!(formatter, "{} answers {about} twice", path.display())
            }
            Self::AnsweredOtherwise { about, kept_at } => write!(
                formatter,
                "the reference answers otherwise on {about} than the answer kept from {kept_at} (seconds since 1970): find out why, then make the kept answers again"
            ),
            Self::QuestionNotWritten(error) => {
                write!(formatter, "cannot write a question or an answer: {error}")
            }
        }
    }
}

impl std::error::Error for AnswersError {}
