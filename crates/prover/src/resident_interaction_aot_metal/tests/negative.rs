//! Fail-closed admission and terminal-policy tests for the Hot-10 runtime.

use stwo::core::fields::m31::P;
use stwo::core::fields::qm31::SecureField;
use stwo::prover::backend::metal::MetalSession;

use super::super::{
    PostSubmitError, expected_digest, prewarm, try_generate, try_generate_with_manifest,
};
use super::support::{
    SHA_RELATION_SEED, ShapeFixture, exact_inputs, force_base_alu_imm_program_access_pole,
    relations,
};
use crate::resident_interaction_schema::ResidentShape;

#[test]
#[ignore = "bounded Apple-GPU fail-closed test; run alone"]
fn hot10_metal_fail_closed_negative_gates() {
    assert!(prewarm(), "Hot-10 Metal context must be available");
    let fixture = ShapeFixture::new(ResidentShape::Sha2K);
    let sources = fixture.sources();
    let relations = relations(SHA_RELATION_SEED ^ 0x0bad_f00d);

    let pre_submit_session =
        MetalSession::admit().expect("unified-memory Metal session is required");

    let mut wrong_shape = exact_inputs(&fixture, &sources, &relations);
    wrong_shape.shape = ResidentShape::Keccak2K;
    assert!(matches!(try_generate(wrong_shape), Ok(None)));

    let mut short_sources = fixture.sources();
    short_sources[4].pop();
    assert!(matches!(
        try_generate(exact_inputs(&fixture, &short_sources, &relations)),
        Ok(None)
    ));

    let mut noncanonical = relations.clone();
    noncanonical.registers_state.0.alpha_powers[1] = SecureField::from_u32_unchecked(P, 0, 0, 0);
    assert!(matches!(
        try_generate(exact_inputs(&fixture, &sources, &noncanonical)),
        Ok(None)
    ));

    let pre_submit_report = pre_submit_session.finish();
    assert_eq!(pre_submit_report.successful_submissions, 0);
    assert_eq!(pre_submit_report.failed_submissions, 0);

    let manifest_session = MetalSession::admit().expect("unified-memory Metal session is required");
    let mut stale_manifest = expected_digest(ResidentShape::Sha2K);
    stale_manifest[7] ^= 1;
    let manifest_result =
        try_generate_with_manifest(exact_inputs(&fixture, &sources, &relations), stale_manifest);
    assert!(matches!(
        manifest_result,
        Err(PostSubmitError::SchemaMismatch)
    ));
    let manifest_report = manifest_session.finish();
    assert_eq!(manifest_report.successful_submissions, 1);
    assert_eq!(manifest_report.failed_submissions, 0);

    let pole_session = MetalSession::admit().expect("unified-memory Metal session is required");
    let mut pole_relations = relations;
    force_base_alu_imm_program_access_pole(&mut pole_relations, &fixture.traces[0], 0);
    let pole_result = try_generate(exact_inputs(&fixture, &sources, &pole_relations));
    let Err(PostSubmitError::Pole {
        instance_mask,
        first_rows,
    }) = pole_result
    else {
        panic!("injected pole returned outputs or the wrong terminal error");
    };
    let mut expected_rows = [u32::MAX; 10];
    expected_rows[0] = 0;
    assert_eq!(instance_mask, 1);
    assert_eq!(first_rows, expected_rows);
    let pole_report = pole_session.finish();
    assert_eq!(pole_report.successful_submissions, 1);
    assert_eq!(pole_report.failed_submissions, 0);
}
