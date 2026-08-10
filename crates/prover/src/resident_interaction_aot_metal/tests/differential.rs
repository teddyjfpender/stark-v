//! Exhaustive full-domain Hot-10 CPU ↔ Metal differential.

use stwo::prover::backend::metal::MetalSession;

use super::super::{prewarm, try_generate};
use super::support::{
    KECCAK_RELATION_SEED, SHA_RELATION_SEED, ShapeFixture, assert_outputs_match_cpu, exact_inputs,
    relations,
};
use crate::resident_interaction_schema::ResidentShape;

fn run_shape(shape: ResidentShape, relation_seed: u64) {
    let fixture = ShapeFixture::new(shape);
    let sources = fixture.sources();
    let relations = relations(relation_seed);
    let outputs = try_generate(exact_inputs(&fixture, &sources, &relations))
        .expect("submitted Hot-10 work must complete")
        .expect("the exact reviewed shape must be admitted");
    assert_outputs_match_cpu(&fixture, &relations, outputs);
}

#[test]
#[ignore = "bounded full-domain Apple-GPU semantic differential; run alone"]
fn hot10_full_domain_metal_matches_cpu_every_row() {
    assert!(prewarm(), "Hot-10 Metal context must be available");
    let session = MetalSession::admit().expect("unified-memory Metal session is required");

    run_shape(ResidentShape::Sha2K, SHA_RELATION_SEED);
    run_shape(ResidentShape::Keccak2K, KECCAK_RELATION_SEED);

    let report = session.finish();
    assert_eq!(report.failed_submissions, 0);
    assert_eq!(report.successful_submissions, 2);
    eprintln!(
        "Hot-10 exhaustive differential: device={} checked_successes={} checked_failures={}",
        report.device_name, report.successful_submissions, report.failed_submissions
    );
}
