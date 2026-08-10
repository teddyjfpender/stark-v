//! Full-shape CSP composition runtime for exact SHA-2KiB and Keccak-2KiB geometries.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use metal::{
    Buffer, CommandQueue, ComputePipelineState, Device, MTLResourceOptions, MTLResourceUsage,
    MTLSize,
};
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::utils::bit_reverse;
use tracing::info;

use super::cache::{binary_archive, persist_archive, pipeline};
use super::{BucketOutput, PostSubmitError, SCHEMA_ERROR};
use crate::composition_csp_aot_manifest::{
    CSP_ALPHA0_SLOTS, CSP_COMPONENT_COUNT, CSP_KECCAK2K_KERNELS, CSP_KECCAK2K_SCHEMA_DIGEST,
    CSP_KECCAK2K_TRACE_LOGS, CSP_SECURE_PARAM_COUNT, CSP_SHA2K_KERNELS, CSP_SHA2K_SCHEMA_DIGEST,
    CSP_SHA2K_TRACE_LOGS, CSP_WEIGHT_COUNT, CspKernelManifest,
};
use crate::composition_csp_aot_schema::{CspShape, column_size_inverse, live_schema_matches};

const PAGE: usize = 16 * 1024;
const DENOM_COUNT: usize = 2;
const CSP_METALLIB: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/composition_csp_aot.metallib"));

#[derive(Clone, Copy)]
pub(crate) struct CspBucketInput<'a> {
    pub(crate) sources: &'a [&'a [BaseField]],
    pub(crate) denom_inv: &'a [BaseField],
}

pub(crate) struct CspCompositionInputs<'a> {
    pub(crate) shape: CspShape,
    pub(crate) buckets: Vec<CspBucketInput<'a>>,
    pub(crate) secure_params: &'a [SecureField],
    pub(crate) base_params: &'a [BaseField],
    pub(crate) weights: &'a [SecureField],
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct CspCompositionOutputs {
    pub(crate) buckets: Vec<BucketOutput>,
}

struct Context {
    device: Device,
    queue: CommandQueue,
    pipelines: Vec<ComputePipelineState>,
}

// Metal handles are reference counted and every use is serialized by the mutex.
unsafe impl Send for Context {}

fn manifest(shape: CspShape) -> (&'static [CspKernelManifest], [u32; 8], &'static [u32; 27]) {
    match shape {
        CspShape::Sha2K => (
            &CSP_SHA2K_KERNELS,
            CSP_SHA2K_SCHEMA_DIGEST,
            &CSP_SHA2K_TRACE_LOGS,
        ),
        CspShape::Keccak2K => (
            &CSP_KECCAK2K_KERNELS,
            CSP_KECCAK2K_SCHEMA_DIGEST,
            &CSP_KECCAK2K_TRACE_LOGS,
        ),
    }
}

fn build_context(shape: CspShape) -> Option<Mutex<Context>> {
    let started = Instant::now();
    let device = Device::system_default()?;
    if !device.has_unified_memory() {
        return None;
    }
    let library = device.new_library_with_data(CSP_METALLIB).ok()?;
    let namespace = format!("csp-{}", shape.label());
    let archive = binary_archive(&device, &namespace, CSP_METALLIB);
    let archive_ref = archive
        .as_ref()
        .map(|(archive, _, populate)| (archive, *populate));
    let (kernels, _, _) = manifest(shape);
    let pipelines = kernels
        .iter()
        .map(|kernel| pipeline(&device, &library, kernel.name, archive_ref))
        .collect::<Option<Vec<_>>>()?;
    if let Some((archive, path, true)) = &archive {
        persist_archive(archive, path);
    }
    info!(
        "CSP composition {} context in {:?}: pipelines={}",
        shape.label(),
        started.elapsed(),
        pipelines.len()
    );
    Some(Mutex::new(Context {
        queue: device.new_command_queue(),
        device,
        pipelines,
    }))
}

fn context(shape: CspShape) -> Option<&'static Mutex<Context>> {
    static SHA: OnceLock<Option<Mutex<Context>>> = OnceLock::new();
    static KECCAK: OnceLock<Option<Mutex<Context>>> = OnceLock::new();
    match shape {
        CspShape::Sha2K => SHA.get_or_init(|| build_context(shape)).as_ref(),
        CspShape::Keccak2K => KECCAK.get_or_init(|| build_context(shape)).as_ref(),
    }
}

#[must_use]
pub(crate) fn prewarm_csp(shape: CspShape) -> bool {
    metal::objc::rc::autoreleasepool(|| context(shape).is_some())
}

fn expected_denominators(trace_log: u32) -> [BaseField; DENOM_COUNT] {
    let trace_domain = CanonicCoset::new(trace_log);
    let eval_domain = CanonicCoset::new(trace_log + 1).circle_domain();
    let mut values = [
        coset_vanishing(trace_domain.coset(), eval_domain.at(0)).inverse(),
        coset_vanishing(trace_domain.coset(), eval_domain.at(1)).inverse(),
    ];
    bit_reverse(&mut values);
    values
}

fn canonical_base(values: &[BaseField]) -> bool {
    values.iter().all(|value| value.0 < P)
}

fn canonical_secure(values: &[SecureField]) -> bool {
    values
        .iter()
        .flat_map(|value| value.to_m31_array())
        .all(|value| value.0 < P)
}

fn exact_literal_alpha0(values: &[SecureField]) -> bool {
    CSP_ALPHA0_SLOTS.iter().all(|&slot| {
        values
            .get(slot)
            .is_some_and(|value| value.to_m31_array().map(|word| word.0) == [1, 0, 0, 0])
    })
}

fn schema_matches(shape: CspShape, digest: [u32; 8]) -> bool {
    static SHA: OnceLock<bool> = OnceLock::new();
    static KECCAK: OnceLock<bool> = OnceLock::new();
    match shape {
        CspShape::Sha2K => *SHA.get_or_init(|| live_schema_matches(shape, digest)),
        CspShape::Keccak2K => *KECCAK.get_or_init(|| live_schema_matches(shape, digest)),
    }
}

fn exact_shape(inputs: &CspCompositionInputs<'_>) -> bool {
    let (kernels, digest, logs) = manifest(inputs.shape);
    inputs.buckets.len() == kernels.len()
        && inputs.secure_params.len() == CSP_SECURE_PARAM_COUNT
        && canonical_secure(inputs.secure_params)
        && exact_literal_alpha0(inputs.secure_params)
        && inputs.base_params.len() == CSP_COMPONENT_COUNT
        && canonical_base(inputs.base_params)
        && inputs
            .base_params
            .iter()
            .zip(logs)
            .all(|(actual, log)| actual.0 == column_size_inverse(*log))
        && inputs.weights.len() == CSP_WEIGHT_COUNT
        && canonical_secure(inputs.weights)
        && inputs.buckets.iter().zip(kernels).all(|(bucket, kernel)| {
            let rows = 1usize << kernel.eval_log;
            bucket.sources.len() == kernel.sources
                && bucket.sources.iter().all(|source| source.len() == rows)
                && bucket.denom_inv.len() == DENOM_COUNT
                && canonical_base(bucket.denom_inv)
                && bucket
                    .denom_inv
                    .iter()
                    .zip(expected_denominators(kernel.eval_log - 1))
                    .all(|(actual, expected)| actual.0 == expected.0)
        })
        && schema_matches(inputs.shape, digest)
}

fn buffer<T>(device: &Device, values: &[T]) -> Buffer {
    device.new_buffer_with_data(
        values.as_ptr().cast::<c_void>(),
        std::mem::size_of_val(values) as u64,
        MTLResourceOptions::StorageModeShared,
    )
}

fn bind_source(device: &Device, values: &[BaseField]) -> Option<Buffer> {
    let bytes = std::mem::size_of_val(values);
    if (values.as_ptr() as usize).is_multiple_of(PAGE) && bytes.is_multiple_of(PAGE) {
        return Some(device.new_buffer_with_bytes_no_copy(
            values.as_ptr().cast::<c_void>(),
            bytes as u64,
            MTLResourceOptions::StorageModeShared,
            None,
        ));
    }
    None
}

fn bind_output(device: &Device, values: &mut [BaseField]) -> Buffer {
    let bytes = std::mem::size_of_val(values);
    if (values.as_mut_ptr() as usize).is_multiple_of(PAGE) && bytes.is_multiple_of(PAGE) {
        device.new_buffer_with_bytes_no_copy(
            values.as_mut_ptr().cast::<c_void>(),
            bytes as u64,
            MTLResourceOptions::StorageModeShared,
            None,
        )
    } else {
        device.new_buffer(bytes as u64, MTLResourceOptions::StorageModeShared)
    }
}

struct BoundBucket {
    sources: Vec<Buffer>,
    addresses: Buffer,
    denom_inv: Buffer,
    outputs: [Buffer; 4],
    output_values: [Vec<BaseField>; 4],
}

impl BoundBucket {
    fn new(device: &Device, input: CspBucketInput<'_>, rows: usize) -> Option<Self> {
        let mut unique = Vec::<&[BaseField]>::new();
        let mut unique_indices = HashMap::new();
        let source_indices = input
            .sources
            .iter()
            .map(|source| {
                let key = (source.as_ptr() as usize, source.len());
                *unique_indices.entry(key).or_insert_with(|| {
                    let index = unique.len();
                    unique.push(*source);
                    index
                })
            })
            .collect::<Vec<_>>();

        let mut sources = Vec::new();
        let mut unique_addresses = vec![0u64; unique.len()];
        let mut slab_entries = Vec::new();
        let mut slab_words = 0usize;
        const SLAB_ALIGNMENT_WORDS: usize = PAGE / size_of::<BaseField>();
        for (index, source) in unique.iter().enumerate() {
            if let Some(bound) = bind_source(device, source) {
                unique_addresses[index] = bound.gpu_address();
                sources.push(bound);
            } else {
                slab_words = slab_words.checked_add(SLAB_ALIGNMENT_WORDS - 1)?
                    / SLAB_ALIGNMENT_WORDS
                    * SLAB_ALIGNMENT_WORDS;
                let offset = slab_words;
                slab_words = slab_words.checked_add(source.len())?;
                slab_entries.push((index, *source, offset));
            }
        }
        if slab_words != 0 {
            let slab_bytes = slab_words.checked_mul(size_of::<BaseField>())?;
            let slab = device.new_buffer(slab_bytes as u64, MTLResourceOptions::StorageModeShared);
            for (index, source, offset) in slab_entries {
                // SAFETY: checked arithmetic placed each non-overlapping source
                // range inside the live shared slab. Source and destination are
                // distinct allocations and contain initialized BaseField words.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        source.as_ptr(),
                        slab.contents().cast::<BaseField>().add(offset),
                        source.len(),
                    );
                }
                unique_addresses[index] = slab.gpu_address() + (offset * 4) as u64;
            }
            sources.push(slab);
        }
        let addresses = source_indices
            .into_iter()
            .map(|index| unique_addresses[index])
            .collect::<Vec<_>>();
        let mut output_values = std::array::from_fn(|_| vec![BaseField::default(); rows]);
        let outputs = output_values
            .each_mut()
            .map(|values| bind_output(device, values));
        Some(Self {
            sources,
            addresses: buffer(device, &addresses),
            denom_inv: buffer(device, input.denom_inv),
            outputs,
            output_values,
        })
    }

    fn into_output(self, bucket: &'static str) -> Result<BucketOutput, PostSubmitError> {
        let mut coordinates = self.output_values;
        for (coordinate, (buffer, values)) in
            self.outputs.into_iter().zip(&mut coordinates).enumerate()
        {
            // SAFETY: this live shared buffer has exactly `values.len()` aligned words,
            // and checked command completion ended all device writes before this read.
            let words = unsafe {
                std::slice::from_raw_parts(buffer.contents().cast::<u32>(), values.len())
            };
            if let Some((row, &value)) = words.iter().enumerate().find(|(_, value)| **value >= P) {
                return Err(PostSubmitError::NonCanonicalOutput {
                    bucket,
                    coordinate,
                    row,
                    value,
                });
            }
            if !std::ptr::eq(buffer.contents().cast::<BaseField>(), values.as_ptr()) {
                // SAFETY: pointer inequality denotes the separate Metal allocation;
                // equal initialized ranges do not overlap and `values` is exclusive.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        buffer.contents().cast::<BaseField>(),
                        values.as_mut_ptr(),
                        values.len(),
                    );
                }
            }
        }
        Ok(BucketOutput { coordinates })
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DispatchParams {
    n_rows: u32,
    row_start: u32,
}

pub(crate) fn try_evaluate_csp(
    inputs: CspCompositionInputs<'_>,
) -> Result<Option<CspCompositionOutputs>, PostSubmitError> {
    if !exact_shape(&inputs) {
        return Ok(None);
    }
    metal::objc::rc::autoreleasepool(|| try_evaluate_inner(inputs))
}

fn try_evaluate_inner(
    inputs: CspCompositionInputs<'_>,
) -> Result<Option<CspCompositionOutputs>, PostSubmitError> {
    let (_, manifest_digest, _) = manifest(inputs.shape);
    try_evaluate_inner_with_manifest(inputs, manifest_digest)
}

fn try_evaluate_inner_with_manifest(
    inputs: CspCompositionInputs<'_>,
    manifest_digest: [u32; 8],
) -> Result<Option<CspCompositionOutputs>, PostSubmitError> {
    let total_started = Instant::now();
    let shape = inputs.shape;
    let context_started = Instant::now();
    let Some(context) = context(inputs.shape) else {
        return Ok(None);
    };
    info!(
        "CSP composition {} context initialization in {:?}",
        shape.label(),
        context_started.elapsed()
    );
    let lock_started = Instant::now();
    let Ok(context) = context.lock() else {
        return Ok(None);
    };
    info!(
        "CSP composition {} context lock in {:?}",
        shape.label(),
        lock_started.elapsed()
    );
    let (kernels, _, _) = manifest(inputs.shape);
    let binding_started = Instant::now();
    let Some(buckets) = inputs
        .buckets
        .iter()
        .zip(kernels)
        .map(|(input, kernel)| BoundBucket::new(&context.device, *input, 1usize << kernel.eval_log))
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(None);
    };
    let secure_words = inputs
        .secure_params
        .iter()
        .flat_map(|value| value.to_m31_array())
        .map(|value| value.0)
        .collect::<Vec<_>>();
    let base_words = inputs
        .base_params
        .iter()
        .map(|value| value.0)
        .collect::<Vec<_>>();
    let weight_words = inputs
        .weights
        .iter()
        .flat_map(|value| value.to_m31_array())
        .map(|value| value.0)
        .collect::<Vec<_>>();
    let secure = buffer(&context.device, &secure_words);
    let base = buffer(&context.device, &base_words);
    let weights = buffer(&context.device, &weight_words);
    let manifest_buffer = buffer(&context.device, &manifest_digest);
    let error = buffer(&context.device, &[0u32]);
    info!(
        "CSP composition {} binding/allocation in {:?}: buckets={}, logical_sources={}",
        shape.label(),
        binding_started.elapsed(),
        buckets.len(),
        inputs
            .buckets
            .iter()
            .map(|bucket| bucket.sources.len())
            .sum::<usize>()
    );

    let encoding_started = Instant::now();
    let command = context.queue.new_command_buffer();
    let encoder = command.new_compute_command_encoder();
    for (((pipeline, bucket), input), kernel) in context
        .pipelines
        .iter()
        .zip(&buckets)
        .zip(&inputs.buckets)
        .zip(kernels)
    {
        encoder.set_compute_pipeline_state(pipeline);
        encoder.set_buffer(0, Some(&bucket.addresses), 0);
        encoder.set_buffer(1, Some(&secure), 0);
        encoder.set_buffer(2, Some(&base), 0);
        encoder.set_buffer(3, Some(&weights), 0);
        encoder.set_buffer(4, Some(&bucket.denom_inv), 0);
        for (coordinate, output) in bucket.outputs.iter().enumerate() {
            encoder.set_buffer(5 + coordinate as u64, Some(output), 0);
        }
        let dispatch = DispatchParams {
            n_rows: (1usize << kernel.eval_log) as u32,
            row_start: 0,
        };
        encoder.set_bytes(
            9,
            size_of::<DispatchParams>() as u64,
            (&dispatch as *const DispatchParams).cast::<c_void>(),
        );
        encoder.set_buffer(10, Some(&manifest_buffer), 0);
        encoder.set_buffer(11, Some(&error), 0);
        for source in &bucket.sources {
            encoder.use_resource(source, MTLResourceUsage::Read);
        }
        debug_assert_eq!(input.sources.len(), kernel.sources);
        encoder.dispatch_threads(
            MTLSize::new(1u64 << kernel.eval_log, 1, 1),
            MTLSize::new(256, 1, 1),
        );
    }
    encoder.end_encoding();
    info!(
        "CSP composition {} encoding in {:?}",
        shape.label(),
        encoding_started.elapsed()
    );
    let gpu_started = Instant::now();
    command.commit();
    if let Err(status) = stwo::prover::backend::metal::record_checked_completion(command) {
        return Err(PostSubmitError::CommandBuffer(status));
    }
    // SAFETY: checked command completion ended the only atomic device access.
    if unsafe { *error.contents().cast::<u32>() } & SCHEMA_ERROR != 0 {
        return Err(PostSubmitError::SchemaMismatch);
    }
    let submit_wait_elapsed = gpu_started.elapsed();
    info!(
        "CSP composition {} GPU commit/wait in {:?}",
        shape.label(),
        submit_wait_elapsed
    );
    let outputs_started = Instant::now();
    let outputs = buckets
        .into_iter()
        .zip(kernels)
        .map(|(bucket, kernel)| bucket.into_output(kernel.name))
        .collect::<Result<Vec<_>, _>>()?;
    let materialize_elapsed = outputs_started.elapsed();
    let total_elapsed = total_started.elapsed();
    info!(
        "CSP composition {} output materialization in {:?}; runtime total {:?}",
        shape.label(),
        materialize_elapsed,
        total_elapsed
    );
    Ok(Some(CspCompositionOutputs { buckets: outputs }))
}

#[cfg(test)]
mod tests;
