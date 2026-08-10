use metal::{MTLResourceOptions, MTLResourceUsage, MTLSize};

use super::*;

pub(super) fn submit(
    context: &Context,
    bound: BoundPrograms,
    relations: &Relations,
    manifest: [u32; 8],
) -> Result<ExactLookupOutputs, PostSubmitError> {
    let geometry = buffer_with_data(&context.device, &bound.geometries);
    let parameters = buffer_with_data(&context.device, &relation_words(relations));
    let manifest = buffer_with_data(&context.device, &manifest);
    let errors = buffer_with_data(
        &context.device,
        &[
            0,
            u32::MAX,
            u32::MAX,
            u32::MAX,
            u32::MAX,
            u32::MAX,
            u32::MAX,
        ],
    );
    let blocks = context.device.new_buffer(
        (bound.total_blocks * 16) as u64,
        MTLResourceOptions::StorageModeShared,
    );
    let claims = context.device.new_buffer(
        (LOOKUP_PROGRAM_COUNT * 16) as u64,
        MTLResourceOptions::StorageModeShared,
    );
    let command = context.queue.new_command_buffer();

    let encoder = command.new_compute_command_encoder();
    encoder.set_compute_pipeline_state(&context.pipelines[0]);
    set_buffers(
        encoder,
        &[
            &bound.input_addresses,
            &bound.output_addresses,
            &parameters,
            &geometry,
            &manifest,
            &errors,
        ],
    );
    for input in &bound.input_buffers {
        encoder.use_resource(input, MTLResourceUsage::Read);
    }
    use_outputs(encoder, &bound);
    dispatch_groups(encoder, bound.total_blocks);

    let encoder = command.new_compute_command_encoder();
    encoder.set_compute_pipeline_state(&context.pipelines[1]);
    set_buffers(
        encoder,
        &[
            &bound.output_addresses,
            &geometry,
            &blocks,
            &manifest,
            &errors,
        ],
    );
    use_outputs(encoder, &bound);
    dispatch_groups(encoder, bound.total_blocks);

    let encoder = command.new_compute_command_encoder();
    encoder.set_compute_pipeline_state(&context.pipelines[2]);
    set_buffers(encoder, &[&geometry, &blocks, &claims, &manifest, &errors]);
    encoder.dispatch_threads(
        MTLSize::new(LOOKUP_PROGRAM_COUNT as u64, 1, 1),
        MTLSize::new(LOOKUP_PROGRAM_COUNT as u64, 1, 1),
    );
    encoder.end_encoding();

    let encoder = command.new_compute_command_encoder();
    encoder.set_compute_pipeline_state(&context.pipelines[3]);
    set_buffers(
        encoder,
        &[
            &bound.output_addresses,
            &geometry,
            &blocks,
            &claims,
            &manifest,
            &errors,
        ],
    );
    use_outputs(encoder, &bound);
    dispatch_groups(encoder, bound.total_blocks);

    command.commit();
    if let Err(status) = stwo::prover::backend::metal::record_checked_completion(command) {
        return Err(PostSubmitError::CommandBuffer(status));
    }
    // SAFETY: `errors` is a live, nonzero StorageModeShared allocation of exactly seven
    // `u32` words. Metal's `contents` pointer is suitably aligned for `u32`, and the buffer
    // handle remains alive through this read. Checked command completion above guarantees that
    // GPU writes have finished; this immutable slice is used only while no GPU or host writes occur.
    let error_words = unsafe {
        std::slice::from_raw_parts(errors.contents().cast::<u32>(), 1 + LOOKUP_PROGRAM_COUNT)
    };
    if error_words[0] & 1 != 0 {
        return Err(PostSubmitError::ManifestMismatch);
    }
    let instance_mask = error_words[0] >> 1;
    if instance_mask != 0 {
        return Err(PostSubmitError::Pole {
            instance_mask,
            first_rows: error_words[1..].try_into().unwrap(),
        });
    }
    // SAFETY: `claims` is a live, nonzero StorageModeShared allocation of exactly twenty-four
    // `u32` words, all initialized by the completed kernels. Metal's `contents` pointer is suitably
    // aligned for `u32`, and the buffer handle outlives `into_outputs`. Checked command completion
    // above ends GPU mutation; the slice remains immutable for the duration of this host read.
    let claim_words = unsafe {
        std::slice::from_raw_parts(claims.contents().cast::<u32>(), LOOKUP_PROGRAM_COUNT * 4)
    };
    bound.into_outputs(claim_words)
}

fn set_buffers(encoder: &metal::ComputeCommandEncoderRef, buffers: &[&Buffer]) {
    for (index, buffer) in buffers.iter().enumerate() {
        encoder.set_buffer(index as u64, Some(buffer), 0);
    }
}

fn use_outputs(encoder: &metal::ComputeCommandEncoderRef, bound: &BoundPrograms) {
    for output in &bound.output_buffers {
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
