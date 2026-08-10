//! Checked Metal runtime for exact full-shape composition workloads.

mod cache;
mod csp;

use std::fmt;

use metal::MTLCommandBufferStatus;
use stwo::core::fields::m31::BaseField;

pub(crate) use csp::{CspBucketInput, CspCompositionInputs, prewarm_csp, try_evaluate_csp};

const SCHEMA_ERROR: u32 = 1 << 31;

/// Four canonical M31 coordinate columns in structure-of-arrays order.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct BucketOutput {
    pub(crate) coordinates: [Vec<BaseField>; 4],
}

/// A failure observed after a command buffer was committed.
///
/// Callers must never replay the operation on CPU after this error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PostSubmitError {
    CommandBuffer(MTLCommandBufferStatus),
    SchemaMismatch,
    NonCanonicalOutput {
        bucket: &'static str,
        coordinate: usize,
        row: usize,
        value: u32,
    },
}

impl fmt::Display for PostSubmitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CommandBuffer(status) => {
                write!(formatter, "composition Metal command failed: {status:?}")
            }
            Self::SchemaMismatch => {
                formatter.write_str("composition Metal schema manifest mismatch")
            }
            Self::NonCanonicalOutput {
                bucket,
                coordinate,
                row,
                value,
            } => write!(
                formatter,
                "{bucket} emitted non-canonical value {value} at coordinate {coordinate}, row {row}"
            ),
        }
    }
}

impl std::error::Error for PostSubmitError {}
