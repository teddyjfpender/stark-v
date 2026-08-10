//! Exact Metal LogUp generation for the six fixed preprocessed lookup tables.
//!
//! The production CPU/Metal prover uses this reviewed all-six adapter. The MSL is compiled by
//! `build.rs`; admission is all-or-nothing before submission, and after `commit` every error is
//! terminal.

use std::ffi::c_void;
use std::fmt;
use std::sync::{Mutex, OnceLock};

use metal::{
    Buffer, CommandQueue, ComputePipelineState, Device, MTLCommandBufferStatus, MTLResourceOptions,
};
use stwo::core::ColumnVec;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;

use crate::lookup_interaction_aot_manifest::{
    LOOKUP_LOG_SIZES, LOOKUP_MANIFEST_SHA256, LOOKUP_PROGRAM_COUNT,
};
use crate::lookup_interaction_aot_schema::schema_is_exact;
use crate::relations::Relations;

const THREADS: usize = 256;
const PAGE: usize = 16 * 1024;
const PARAM_COUNT: usize = 20;
const METALLIB: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/lookup_interaction_aot.metallib"));

pub struct ExactLookupInputs<'a> {
    /// Canonical lookup-manifest order. Each slice is one scalar
    /// multiplicity column in bit-reversed circle-domain storage order.
    pub multiplicities: [&'a [BaseField]; LOOKUP_PROGRAM_COUNT],
    pub relations: &'a Relations,
}

pub struct LookupProgramOutput {
    pub trace: ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
    pub claimed_sum: SecureField,
}

pub struct ExactLookupOutputs {
    /// Output order is the canonical lookup-manifest order.
    pub programs: [LookupProgramOutput; LOOKUP_PROGRAM_COUNT],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PostSubmitError {
    CommandBuffer(MTLCommandBufferStatus),
    ManifestMismatch,
    Pole {
        instance_mask: u32,
        first_rows: [u32; LOOKUP_PROGRAM_COUNT],
    },
    NonCanonicalClaim {
        instance: usize,
        coordinate: usize,
        value: u32,
    },
}

impl fmt::Display for PostSubmitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CommandBuffer(status) => {
                write!(formatter, "lookup Metal command failed: {status:?}")
            }
            Self::ManifestMismatch => write!(formatter, "lookup Metal AIR manifest mismatch"),
            Self::Pole {
                instance_mask,
                first_rows,
            } => write!(
                formatter,
                "lookup denominator pole mask 0x{instance_mask:02x}, first rows {first_rows:?}"
            ),
            Self::NonCanonicalClaim {
                instance,
                coordinate,
                value,
            } => write!(
                formatter,
                "lookup instance {instance} emitted non-canonical claim coordinate {coordinate}: {value}"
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

// Metal handles are reference counted and all use is serialized by the mutex.
unsafe impl Send for Context {}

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
                "lookup_interaction_generate",
                "lookup_interaction_scan_local",
                "lookup_interaction_scan_blocks",
                "lookup_interaction_scan_finalize",
            ]
            .map(|name| {
                let function = library.get_function(name, None).ok()?;
                device
                    .new_compute_pipeline_state_with_function(&function)
                    .ok()
            });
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

/// Warms only this phase-one lookup cache; it is separate from Fib and dominant-interaction caches.
#[must_use]
pub fn prewarm() -> bool {
    metal::objc::rc::autoreleasepool(|| context().is_some())
}

fn no_copy_shape(values: &[BaseField], expected_rows: usize) -> bool {
    values.len() == expected_rows
        && (values.as_ptr() as usize).is_multiple_of(PAGE)
        && std::mem::size_of_val(values).is_multiple_of(PAGE)
}

fn has_exact_shape(inputs: &ExactLookupInputs<'_>) -> bool {
    schema_is_exact()
        && inputs
            .multiplicities
            .iter()
            .zip(LOOKUP_LOG_SIZES)
            .all(|(values, log_size)| no_copy_shape(values, 1usize << log_size))
}

fn buffer_with_data<T>(device: &Device, values: &[T]) -> Buffer {
    device.new_buffer_with_data(
        values.as_ptr().cast::<c_void>(),
        std::mem::size_of_val(values) as u64,
        MTLResourceOptions::StorageModeShared,
    )
}

fn bind_no_copy(device: &Device, values: &[BaseField]) -> Buffer {
    debug_assert!(no_copy_shape(values, values.len()));
    device.new_buffer_with_bytes_no_copy(
        values.as_ptr().cast::<c_void>(),
        std::mem::size_of_val(values) as u64,
        MTLResourceOptions::StorageModeShared,
        None,
    )
}

fn bind_no_copy_mut(device: &Device, values: &mut [BaseField]) -> Option<Buffer> {
    no_copy_shape(values, values.len()).then(|| {
        device.new_buffer_with_bytes_no_copy(
            values.as_mut_ptr().cast::<c_void>(),
            std::mem::size_of_val(values) as u64,
            MTLResourceOptions::StorageModeShared,
            None,
        )
    })
}

fn push_relation<const N: usize>(
    words: &mut Vec<u32>,
    relation: &stwo_constraint_framework::logup::LookupElements<N>,
) {
    for value in relation.alpha_powers.iter().chain([&relation.z]) {
        words.extend(value.to_m31_array().map(|coordinate| coordinate.0));
    }
}

fn relation_words(relations: &Relations) -> Vec<u32> {
    let mut words = Vec::with_capacity(PARAM_COUNT * 4);
    push_relation(&mut words, &relations.bitwise.0);
    push_relation(&mut words, &relations.range_check_20.0);
    push_relation(&mut words, &relations.range_check_8_11.0);
    push_relation(&mut words, &relations.range_check_8_8_4.0);
    push_relation(&mut words, &relations.range_check_8_8.0);
    push_relation(&mut words, &relations.range_check_m31.0);
    assert_eq!(words.len(), PARAM_COUNT * 4);
    words
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LookupGeometry {
    rows: u32,
    row_inverse: u32,
    block_base: u32,
    block_count: u32,
    program: u32,
    reserved0: u32,
    reserved1: u32,
    reserved2: u32,
}

struct BoundPrograms {
    input_buffers: Vec<Buffer>,
    output_buffers: Vec<Buffer>,
    output_columns: [[BaseColumn; 4]; LOOKUP_PROGRAM_COUNT],
    input_addresses: Buffer,
    output_addresses: Buffer,
    geometries: [LookupGeometry; LOOKUP_PROGRAM_COUNT],
    total_blocks: usize,
}

impl BoundPrograms {
    fn new(device: &Device, inputs: &ExactLookupInputs<'_>) -> Option<Self> {
        let mut output_columns: [[BaseColumn; 4]; LOOKUP_PROGRAM_COUNT] =
            std::array::from_fn(|program| {
                std::array::from_fn(|_| BaseColumn::zeros(1 << LOOKUP_LOG_SIZES[program]))
            });
        if output_columns
            .iter()
            .flatten()
            .any(|column| !no_copy_shape(column.as_slice(), column.len()))
        {
            return None;
        }

        let input_buffers: Vec<_> = inputs
            .multiplicities
            .iter()
            .map(|values| bind_no_copy(device, values))
            .collect();
        let input_addresses: Vec<_> = input_buffers
            .iter()
            .map(|buffer| buffer.gpu_address())
            .collect();
        let mut output_buffers = Vec::with_capacity(LOOKUP_PROGRAM_COUNT * 4);
        let mut output_addresses = Vec::with_capacity(LOOKUP_PROGRAM_COUNT * 4);
        for column in output_columns.iter_mut().flatten() {
            let buffer = bind_no_copy_mut(device, column.as_mut_slice())?;
            output_addresses.push(buffer.gpu_address());
            output_buffers.push(buffer);
        }

        let mut block_base = 0usize;
        let geometries = std::array::from_fn(|program| {
            let rows = 1usize << LOOKUP_LOG_SIZES[program];
            let block_count = rows / THREADS;
            let geometry = LookupGeometry {
                rows: rows as u32,
                row_inverse: BaseField::from_u32_unchecked(rows as u32).inverse().0,
                block_base: block_base as u32,
                block_count: block_count as u32,
                program: program as u32,
                reserved0: 0,
                reserved1: 0,
                reserved2: 0,
            };
            block_base += block_count;
            geometry
        });
        Some(Self {
            input_addresses: buffer_with_data(device, &input_addresses),
            output_addresses: buffer_with_data(device, &output_addresses),
            input_buffers,
            output_buffers,
            output_columns,
            geometries,
            total_blocks: block_base,
        })
    }

    fn into_outputs(self, claimed_words: &[u32]) -> Result<ExactLookupOutputs, PostSubmitError> {
        let mut claims = [SecureField::from_m31_array([BaseField::from_u32_unchecked(0); 4]);
            LOOKUP_PROGRAM_COUNT];
        for (instance, claim) in claims.iter_mut().enumerate() {
            let base = instance * 4;
            let mut coordinates = [BaseField::from_u32_unchecked(0); 4];
            for (coordinate, output) in coordinates.iter_mut().enumerate() {
                let value = claimed_words[base + coordinate];
                if value >= P {
                    return Err(PostSubmitError::NonCanonicalClaim {
                        instance,
                        coordinate,
                        value,
                    });
                }
                *output = BaseField::from_u32_unchecked(value);
            }
            *claim = SecureField::from_m31_array(coordinates);
        }
        let mut columns = self.output_columns.into_iter();
        let programs = std::array::from_fn(|instance| LookupProgramOutput {
            trace: columns
                .next()
                .expect("one output per admitted lookup")
                .into_iter()
                .map(|column| {
                    CircleEvaluation::new(
                        CanonicCoset::new(LOOKUP_LOG_SIZES[instance]).circle_domain(),
                        column,
                    )
                })
                .collect(),
            claimed_sum: claims[instance],
        });
        Ok(ExactLookupOutputs { programs })
    }
}

/// Generates all fixed lookup programs in one checked command buffer.
///
/// `Ok(None)` is possible only before submission. Every failure after `commit` is terminal.
pub fn try_generate(
    inputs: ExactLookupInputs<'_>,
) -> Result<Option<ExactLookupOutputs>, PostSubmitError> {
    try_generate_with_manifest(inputs, LOOKUP_MANIFEST_SHA256)
}

fn try_generate_with_manifest(
    inputs: ExactLookupInputs<'_>,
    manifest: [u32; 8],
) -> Result<Option<ExactLookupOutputs>, PostSubmitError> {
    if !has_exact_shape(&inputs) {
        return Ok(None);
    }
    metal::objc::rc::autoreleasepool(|| try_generate_inner(inputs, manifest))
}

fn try_generate_inner(
    inputs: ExactLookupInputs<'_>,
    manifest: [u32; 8],
) -> Result<Option<ExactLookupOutputs>, PostSubmitError> {
    let Some(context) = context() else {
        return Ok(None);
    };
    let Ok(context) = context.lock() else {
        return Ok(None);
    };
    let Some(bound) = BoundPrograms::new(&context.device, &inputs) else {
        return Ok(None);
    };
    dispatch::submit(&context, bound, inputs.relations, manifest).map(Some)
}

mod dispatch;
#[cfg(test)]
mod tests;
