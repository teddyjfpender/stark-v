//! One-command-buffer generate, scan, finalize, and checked extraction.

use metal::{Buffer, MTLResourceOptions, MTLResourceUsage, MTLSize};

use super::binding::{BoundPrograms, THREADS, buffer_with_data};
use super::{Context, ExactResidentOutputs, PostSubmitError};

const PROGRAM_COUNT: usize = 10;
const SCHEMA_ERROR: u32 = 1 << 31;
const POLE_MASK: u32 = (1 << PROGRAM_COUNT) - 1;

pub(super) fn submit(
    context: &Context,
    bound: BoundPrograms,
    parameter_words: &[u32],
    manifest: [u32; 8],
) -> Result<ExactResidentOutputs, PostSubmitError> {
    let geometries = buffer_with_data(&context.device, &bound.geometries);
    let parameters = buffer_with_data(&context.device, parameter_words);
    let manifest = buffer_with_data(&context.device, &manifest);
    let mut error_initial = [u32::MAX; 1 + PROGRAM_COUNT];
    error_initial[0] = 0;
    let errors = buffer_with_data(&context.device, &error_initial);
    let blocks = context.device.new_buffer(
        (bound.total_blocks * 16) as u64,
        MTLResourceOptions::StorageModeShared,
    );
    let claims = context.device.new_buffer(
        (PROGRAM_COUNT * 16) as u64,
        MTLResourceOptions::StorageModeShared,
    );
    let command = context.queue.new_command_buffer();

    let encoder = command.new_compute_command_encoder();
    encoder.set_compute_pipeline_state(&context.pipelines[0]);
    set_buffers(
        encoder,
        &[
            &bound.source_addresses,
            &bound.output_addresses,
            &parameters,
            &geometries,
            &manifest,
            &errors,
        ],
    );
    for source in &bound.source_buffers {
        encoder.use_resource(source, MTLResourceUsage::Read);
    }
    use_outputs(encoder, &bound);
    dispatch_groups(encoder, bound.total_blocks);

    let encoder = command.new_compute_command_encoder();
    encoder.set_compute_pipeline_state(&context.pipelines[1]);
    set_buffers(
        encoder,
        &[&bound.output_addresses, &geometries, &blocks, &errors],
    );
    use_outputs(encoder, &bound);
    dispatch_groups(encoder, bound.total_blocks);

    let encoder = command.new_compute_command_encoder();
    encoder.set_compute_pipeline_state(&context.pipelines[2]);
    set_buffers(encoder, &[&geometries, &blocks, &claims, &errors]);
    encoder.dispatch_threads(
        MTLSize::new(PROGRAM_COUNT as u64, 1, 1),
        MTLSize::new(PROGRAM_COUNT as u64, 1, 1),
    );
    encoder.end_encoding();

    let encoder = command.new_compute_command_encoder();
    encoder.set_compute_pipeline_state(&context.pipelines[3]);
    set_buffers(
        encoder,
        &[
            &bound.output_addresses,
            &geometries,
            &blocks,
            &claims,
            &errors,
        ],
    );
    use_outputs(encoder, &bound);
    dispatch_groups(encoder, bound.total_blocks);

    command.commit();
    if let Err(status) = stwo::prover::backend::metal::record_checked_completion(command) {
        return Err(PostSubmitError::CommandBuffer(status));
    }
    // SAFETY: `errors` owns exactly eleven aligned shared u32 words and remains live. Checked
    // completion and the held context lock exclude GPU or concurrent host mutation while read.
    let error_words =
        unsafe { std::slice::from_raw_parts(errors.contents().cast::<u32>(), 1 + PROGRAM_COUNT) };
    if error_words[0] & SCHEMA_ERROR != 0 {
        return Err(PostSubmitError::SchemaMismatch);
    }
    let instance_mask = error_words[0] & POLE_MASK;
    if instance_mask != 0 {
        return Err(PostSubmitError::Pole {
            instance_mask,
            first_rows: error_words[1..].try_into().unwrap(),
        });
    }
    // SAFETY: `claims` owns exactly forty aligned shared u32 words, all initialized by the
    // completed scan-blocks pass on this error-free path. It remains live through extraction.
    let claim_words =
        unsafe { std::slice::from_raw_parts(claims.contents().cast::<u32>(), PROGRAM_COUNT * 4) };
    bound.into_outputs(claim_words)
}

fn set_buffers(encoder: &metal::ComputeCommandEncoderRef, buffers: &[&Buffer]) {
    for (index, buffer) in buffers.iter().enumerate() {
        encoder.set_buffer(index as u64, Some(buffer), 0);
    }
}

fn use_outputs(encoder: &metal::ComputeCommandEncoderRef, bound: &BoundPrograms) {
    for output in bound.output_buffers() {
        encoder.use_resource(output, MTLResourceUsage::Read | MTLResourceUsage::Write);
    }
}

fn dispatch_groups(encoder: &metal::ComputeCommandEncoderRef, groups: usize) {
    encoder.dispatch_thread_groups(
        MTLSize::new(groups as u64, 1, 1),
        MTLSize::new(THREADS as u64, 1, 1),
    );
    encoder.end_encoding();
}
