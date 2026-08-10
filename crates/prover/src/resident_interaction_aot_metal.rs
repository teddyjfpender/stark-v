//! Exact all-or-nothing Metal LogUp generation for the reviewed RV32IM Hot-10.

use std::fmt;
use std::sync::{Mutex, OnceLock};

use metal::{CommandQueue, ComputePipelineState, Device, Library, MTLCommandBufferStatus};
use stwo::core::ColumnVec;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;

use crate::relations::Relations;
use crate::resident_interaction_aot_manifest::{
    RESIDENT_KECCAK2K_SCHEMA_DIGEST, RESIDENT_PROGRAMS, RESIDENT_SHA2K_SCHEMA_DIGEST,
};
use crate::resident_interaction_schema::{
    KECCAK2K_SCHEMA_DIGEST, ResidentShape, SHA2K_SCHEMA_DIGEST, capture_resident_shape,
    shape_digest,
};

mod binding;
mod dispatch;
mod parameters;

const METALLIB: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/resident_interaction_aot.metallib"
));

#[derive(Clone, Copy)]
pub(crate) struct ProgramInput<'a> {
    pub(crate) rows: usize,
    pub(crate) sources: &'a [&'a [BaseField]],
}

pub(crate) struct ExactResidentInputs<'a> {
    pub(crate) shape: ResidentShape,
    pub(crate) programs: [ProgramInput<'a>; 10],
    pub(crate) relations: &'a Relations,
}

pub(crate) struct ProgramOutput {
    pub(crate) trace: ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
    pub(crate) claimed_sum: SecureField,
}

pub(crate) struct ExactResidentOutputs {
    pub(crate) programs: [ProgramOutput; 10],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PostSubmitError {
    CommandBuffer(MTLCommandBufferStatus),
    SchemaMismatch,
    Pole {
        instance_mask: u32,
        first_rows: [u32; 10],
    },
    NonCanonicalClaim {
        instance: usize,
        coordinate: usize,
        value: u32,
    },
    NonCanonicalOutput {
        instance: usize,
        coordinate_column: usize,
        row: usize,
        value: u32,
    },
}

impl fmt::Display for PostSubmitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CommandBuffer(status) => {
                write!(
                    formatter,
                    "resident interaction Metal command failed: {status:?}"
                )
            }
            Self::SchemaMismatch => {
                formatter.write_str("resident interaction AIR/schema manifest mismatch")
            }
            Self::Pole {
                instance_mask,
                first_rows,
            } => write!(
                formatter,
                "resident interaction denominator pole mask 0x{instance_mask:03x}, first rows {first_rows:?}"
            ),
            Self::NonCanonicalClaim {
                instance,
                coordinate,
                value,
            } => write!(
                formatter,
                "resident interaction instance {instance} emitted non-canonical claim coordinate {coordinate}: {value}"
            ),
            Self::NonCanonicalOutput {
                instance,
                coordinate_column,
                row,
                value,
            } => write!(
                formatter,
                "resident interaction instance {instance} emitted non-canonical output column {coordinate_column}, row {row}: {value}"
            ),
        }
    }
}

impl std::error::Error for PostSubmitError {}

struct Context {
    device: Device,
    queue: CommandQueue,
    pipelines: [ComputePipelineState; 4],
}

// Metal objects are reference counted and every call is serialized by this context's mutex.
unsafe impl Send for Context {}

fn pipeline(device: &Device, library: &Library, name: &str) -> Option<ComputePipelineState> {
    let function = library.get_function(name, None).ok()?;
    device
        .new_compute_pipeline_state_with_function(&function)
        .ok()
}

fn context() -> Option<&'static Mutex<Context>> {
    static CONTEXT: OnceLock<Option<Mutex<Context>>> = OnceLock::new();
    CONTEXT
        .get_or_init(|| {
            let device = Device::system_default()?;
            if !device.has_unified_memory() {
                return None;
            }
            let library = device.new_library_with_data(METALLIB).ok()?;
            let pipelines = [
                "resident_interaction_generate",
                "resident_interaction_scan_local",
                "resident_interaction_scan_blocks",
                "resident_interaction_scan_finalize",
            ]
            .map(|name| pipeline(&device, &library, name));
            let [Some(generate), Some(local), Some(blocks), Some(finalize)] = pipelines else {
                return None;
            };
            Some(Mutex::new(Context {
                queue: device.new_command_queue(),
                device,
                pipelines: [generate, local, blocks, finalize],
            }))
        })
        .as_ref()
}

fn expected_digest(shape: ResidentShape) -> [u32; 8] {
    match shape {
        ResidentShape::Sha2K => RESIDENT_SHA2K_SCHEMA_DIGEST,
        ResidentShape::Keccak2K => RESIDENT_KECCAK2K_SCHEMA_DIGEST,
    }
}

fn live_schema_matches(shape: ResidentShape) -> bool {
    static SHA: OnceLock<bool> = OnceLock::new();
    static KECCAK: OnceLock<bool> = OnceLock::new();
    let cache = match shape {
        ResidentShape::Sha2K => &SHA,
        ResidentShape::Keccak2K => &KECCAK,
    };
    *cache.get_or_init(|| {
        let expected = match shape {
            ResidentShape::Sha2K => SHA2K_SCHEMA_DIGEST,
            ResidentShape::Keccak2K => KECCAK2K_SCHEMA_DIGEST,
        };
        expected == expected_digest(shape)
            && capture_resident_shape(shape)
                .map(|captured| shape_digest(&captured) == expected)
                .unwrap_or(false)
    })
}

fn exact_shape(inputs: &ExactResidentInputs<'_>) -> bool {
    inputs
        .programs
        .iter()
        .zip(RESIDENT_PROGRAMS)
        .all(|(program, manifest)| {
            let expected_log = match inputs.shape {
                ResidentShape::Sha2K => manifest.sha_log,
                ResidentShape::Keccak2K => manifest.keccak_log,
            };
            program.rows == 1usize << expected_log
                && program.rows.is_power_of_two()
                && program.sources.len() == manifest.source_columns.len()
                && program
                    .sources
                    .iter()
                    .all(|source| source.len() == program.rows)
        })
}

#[must_use]
pub(crate) fn prewarm() -> bool {
    metal::objc::rc::autoreleasepool(|| context().is_some())
}

/// Generates all ten exact interaction programs in one checked command buffer.
///
/// `Ok(None)` is returned only before submission. Every post-submit failure is terminal.
pub(crate) fn try_generate(
    inputs: ExactResidentInputs<'_>,
) -> Result<Option<ExactResidentOutputs>, PostSubmitError> {
    if !exact_shape(&inputs) || !live_schema_matches(inputs.shape) {
        return Ok(None);
    }
    let Some(parameter_words) = parameters::relation_words(inputs.relations) else {
        return Ok(None);
    };
    metal::objc::rc::autoreleasepool(|| {
        let Some(context) = context() else {
            return Ok(None);
        };
        let Ok(context) = context.lock() else {
            return Ok(None);
        };
        let Some(bound) = binding::BoundPrograms::new(&context.device, &inputs) else {
            return Ok(None);
        };
        dispatch::submit(
            &context,
            bound,
            &parameter_words,
            expected_digest(inputs.shape),
        )
        .map(Some)
    })
}

#[cfg(test)]
fn try_generate_with_manifest(
    inputs: ExactResidentInputs<'_>,
    manifest: [u32; 8],
) -> Result<Option<ExactResidentOutputs>, PostSubmitError> {
    if !exact_shape(&inputs) || !live_schema_matches(inputs.shape) {
        return Ok(None);
    }
    let Some(parameter_words) = parameters::relation_words(inputs.relations) else {
        return Ok(None);
    };
    metal::objc::rc::autoreleasepool(|| {
        let Some(context) = context() else {
            return Ok(None);
        };
        let Ok(context) = context.lock() else {
            return Ok(None);
        };
        let Some(bound) = binding::BoundPrograms::new(&context.device, &inputs) else {
            return Ok(None);
        };
        dispatch::submit(&context, bound, &parameter_words, manifest).map(Some)
    })
}

#[cfg(test)]
mod tests;
