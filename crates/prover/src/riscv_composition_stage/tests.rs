use metal::MTLCommandBufferStatus;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::prover::backend::CpuBackend;
use stwo::prover::{AccumulationOps, CompositionPolynomialStageError};

use super::admission::{COMPONENT_COUNT, CONSTRAINT_COUNTS, TOTAL_CONSTRAINTS};
use super::{map_post_submit_error, weights_match};
use crate::composition_aot_metal::PostSubmitError;

#[test]
fn constraint_inventory_is_canonical() {
    assert_eq!(CONSTRAINT_COUNTS.len(), COMPONENT_COUNT);
    assert_eq!(CONSTRAINT_COUNTS.iter().sum::<usize>(), TOTAL_CONSTRAINTS);
    assert_eq!(TOTAL_CONSTRAINTS, 925);
}

#[test]
fn full_shape_weights_follow_framework_component_and_constraint_order() {
    let random_coeff = SecureField::from(BaseField::from_u32_unchecked(7));
    let powers =
        <CpuBackend as AccumulationOps>::generate_secure_powers(random_coeff, TOTAL_CONSTRAINTS);
    let mut remaining = powers.clone();
    let mut weights = Vec::with_capacity(TOTAL_CONSTRAINTS);
    for count in CONSTRAINT_COUNTS {
        let mut component = remaining.split_off(remaining.len() - count);
        component.reverse();
        weights.extend(component);
    }
    assert!(remaining.is_empty());
    assert!(weights_match(&weights));
    assert_eq!(weights.len(), powers.len());
    assert!(!weights_match(&weights[..weights.len() - 1]));
}

#[test]
fn every_observable_post_submit_error_is_terminal() {
    assert_eq!(
        map_post_submit_error(PostSubmitError::SchemaMismatch),
        CompositionPolynomialStageError::InvalidResult
    );
    assert_eq!(
        map_post_submit_error(PostSubmitError::NonCanonicalOutput {
            bucket: "test",
            coordinate: 0,
            row: 0,
            value: u32::MAX,
        }),
        CompositionPolynomialStageError::InvalidResult
    );
}

#[test]
fn command_buffer_failure_maps_to_terminal_stage_error() {
    assert_eq!(
        map_post_submit_error(PostSubmitError::CommandBuffer(
            MTLCommandBufferStatus::Error,
        )),
        CompositionPolynomialStageError::SubmittedComputationFailed
    );
}
