use std::fmt;

use harness_report::{Sha256, Verdict};

use crate::difference::{DifferenceKind, reports_more_than};
use crate::run::ComparedInput;

#[derive(Debug, Default)]
pub struct CleanJudgement {
    pub false_positives: Vec<FalsePositive>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FalsePositive {
    DetectionOnlyInDebar {
        input: Sha256,
        signature: String,
    },
    StrongerVerdict {
        input: Sha256,
        reference: Verdict,
        debar: Verdict,
    },
}

#[must_use]
pub fn judge_clean(compared: &[ComparedInput]) -> CleanJudgement {
    let mut judgement = CleanJudgement::default();
    for input in compared {
        judgement.false_positives.extend(
            input
                .debar_detections
                .difference(&input.reference_detections)
                .map(|signature| FalsePositive::DetectionOnlyInDebar {
                    input: input.input,
                    signature: signature.clone(),
                }),
        );
        judgement
            .false_positives
            .extend(
                input
                    .differences
                    .iter()
                    .filter_map(|difference| match difference.kind {
                        DifferenceKind::VerdictDiffers { reference, debar }
                            if reports_more_than(debar, reference) =>
                        {
                            Some(FalsePositive::StrongerVerdict {
                                input: input.input,
                                reference,
                                debar,
                            })
                        }
                        _ => None,
                    }),
            );
    }
    judgement
}

impl CleanJudgement {
    #[must_use]
    pub fn fails(&self) -> bool {
        !self.false_positives.is_empty()
    }
}

impl FalsePositive {
    #[must_use]
    pub fn input(&self) -> Sha256 {
        match self {
            Self::DetectionOnlyInDebar { input, .. } | Self::StrongerVerdict { input, .. } => {
                *input
            }
        }
    }
}

impl fmt::Display for FalsePositive {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DetectionOnlyInDebar { signature, .. } => write!(
                formatter,
                "Debar detects {signature}, which the reference does not report anywhere in this clean input"
            ),
            Self::StrongerVerdict {
                reference, debar, ..
            } => write!(
                formatter,
                "Debar's verdict is {debar} where the reference's is {reference}"
            ),
        }
    }
}
