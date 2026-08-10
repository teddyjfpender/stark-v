//! Exact SHA/Keccak adapter for full-shape Metal composition evaluation.

mod admission;
mod bindings;
mod csp;

#[cfg(test)]
mod tests;

use std::time::Instant;

use stwo::core::fields::qm31::SecureField;
use stwo::prover::backend::CpuBackend;
use stwo::prover::composition_stage::{
    CompositionPolynomialStage, CompositionPolynomialStageError, CompositionPolynomialStageInputs,
};
use stwo::prover::secure_column::SecureColumnByCoords;
use stwo::prover::{AccumulationOps, DomainEvaluationAccumulator};
use tracing::info;

use admission::{CONSTRAINT_COUNTS, admitted_shape};
use csp::CspBindings;

use crate::components::Components;
use crate::composition_aot_metal::{BucketOutput, PostSubmitError, try_evaluate_csp};
use crate::composition_csp_aot_manifest::{CSP_KECCAK2K_KERNELS, CSP_SHA2K_KERNELS};
use crate::composition_csp_aot_schema::CspShape;

pub(crate) struct RiscvCompositionStage<'a> {
    components: &'a Components,
}

pub(crate) use admission::trace_csp_shape;
#[cfg(test)]
pub(crate) use bindings::{ComponentSourcePosition, component_source_layout};

impl<'a> RiscvCompositionStage<'a> {
    pub(crate) const fn new(components: &'a Components) -> Self {
        Self { components }
    }
}

impl CompositionPolynomialStage<CpuBackend> for RiscvCompositionStage<'_> {
    fn try_compute(
        &self,
        inputs: CompositionPolynomialStageInputs<'_, '_, '_, CpuBackend>,
    ) -> Result<
        Option<stwo::prover::poly::circle::SecureCirclePoly<CpuBackend>>,
        CompositionPolynomialStageError,
    > {
        let Some(shape) = admitted_shape(self.components, &inputs) else {
            return Ok(None);
        };
        try_exact_shape(self.components, &inputs, shape)
    }
}

fn try_exact_shape(
    components: &Components,
    inputs: &CompositionPolynomialStageInputs<'_, '_, '_, CpuBackend>,
    shape: CspShape,
) -> Result<
    Option<stwo::prover::poly::circle::SecureCirclePoly<CpuBackend>>,
    CompositionPolynomialStageError,
> {
    let total_started = Instant::now();
    let binding_started = Instant::now();
    let Some(bindings) = CspBindings::new(components, inputs.trace, shape) else {
        return Ok(None);
    };
    info!(
        "RV32IM AOT composition {} binding preparation in {:?}",
        shape.label(),
        binding_started.elapsed()
    );

    let weight_started = Instant::now();
    let mut accumulator = DomainEvaluationAccumulator::<CpuBackend>::new(
        inputs.random_coeff,
        inputs.composition_log_degree_bound,
        inputs.total_constraints,
        inputs.evaluation_mode,
    );
    let mut weights = Vec::with_capacity(inputs.total_constraints);
    for (index, count) in CONSTRAINT_COUNTS.into_iter().enumerate() {
        let [mut column] = accumulator.columns([(shape.trace_logs()[index] + 1, count)]);
        // FrameworkComponent reverses each split before evaluating constraints.
        column.random_coeff_powers.reverse();
        weights.extend(column.random_coeff_powers);
    }
    if !weights_match(&weights) {
        return Ok(None);
    }
    info!(
        "RV32IM AOT composition {} weight preparation in {:?}",
        shape.label(),
        weight_started.elapsed()
    );

    let metal_started = Instant::now();
    let outputs = try_evaluate_csp(bindings.inputs(&weights)).map_err(map_post_submit_error)?;
    let Some(outputs) = outputs else {
        return Ok(None);
    };
    let kernels = match shape {
        CspShape::Sha2K => CSP_SHA2K_KERNELS.as_slice(),
        CspShape::Keccak2K => CSP_KECCAK2K_KERNELS.as_slice(),
    };
    if outputs.buckets.len() != kernels.len() {
        return Err(CompositionPolynomialStageError::InvalidResult);
    }
    for (output, kernel) in outputs.buckets.into_iter().zip(kernels) {
        inject_bucket(&mut accumulator, kernel.eval_log, output);
    }
    info!(
        "RV32IM AOT composition {} checked Metal evaluation/injection in {:?}",
        shape.label(),
        metal_started.elapsed()
    );

    let finalize_started = Instant::now();
    let result = accumulator.finalize(inputs.twiddles);
    info!(
        "RV32IM AOT composition {} finalize in {:?}; stage total {:?}",
        shape.label(),
        finalize_started.elapsed(),
        total_started.elapsed()
    );
    Ok(Some(result))
}

fn weights_match(weights: &[SecureField]) -> bool {
    weights.len() == 925
}

fn inject_bucket(
    accumulator: &mut DomainEvaluationAccumulator<CpuBackend>,
    log_size: u32,
    output: BucketOutput,
) {
    let contribution = SecureColumnByCoords {
        columns: output.coordinates,
    };
    let [column] = accumulator.columns([(log_size, 0)]);
    <CpuBackend as AccumulationOps>::accumulate(column.col, &contribution);
}

fn map_post_submit_error(error: PostSubmitError) -> CompositionPolynomialStageError {
    match error {
        PostSubmitError::CommandBuffer(_) => {
            CompositionPolynomialStageError::SubmittedComputationFailed
        }
        PostSubmitError::SchemaMismatch | PostSubmitError::NonCanonicalOutput { .. } => {
            CompositionPolynomialStageError::InvalidResult
        }
    }
}
