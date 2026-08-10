use stwo::core::fields::m31::P;
use stwo::core::fields::qm31::SecureField;

use super::*;

mod differential;
mod negative;
mod support;

#[test]
fn live_sha_and_keccak_schemas_match_generated_manifest() {
    assert!(live_schema_matches(ResidentShape::Sha2K));
    assert!(live_schema_matches(ResidentShape::Keccak2K));
    assert_eq!(RESIDENT_PROGRAMS.len(), 10);
    assert_eq!(
        crate::resident_interaction_aot_manifest::RESIDENT_SOURCE_DIGEST,
        crate::resident_interaction_codegen::EXPECTED_SOURCE_DIGEST
    );
    assert_eq!(
        crate::resident_interaction_aot_manifest::RESIDENT_FRACTION_COUNT,
        crate::resident_interaction_schema::FRACTION_COUNT
    );
    assert_eq!(
        crate::resident_interaction_aot_manifest::RESIDENT_SECURE_COLUMN_COUNT,
        crate::resident_interaction_schema::SECURE_COLUMN_COUNT
    );
    assert_eq!(
        crate::resident_interaction_aot_manifest::RESIDENT_BASE_COLUMN_COUNT,
        crate::resident_interaction_schema::BASE_COLUMN_COUNT
    );
    assert_eq!(
        crate::resident_interaction_aot_manifest::RESIDENT_SOURCE_FILES,
        crate::resident_interaction_codegen::EXPECTED_SOURCE_FILES
    );
    assert_eq!(
        crate::resident_interaction_aot_manifest::RESIDENT_SOURCE_BYTES,
        crate::resident_interaction_codegen::EXPECTED_SOURCE_BYTES
    );
}

#[test]
fn relation_admission_requires_canonical_coordinates_and_literal_alpha0() {
    let relations = Relations::dummy();
    assert!(parameters::relation_words(&relations).is_some());

    let mut noncanonical = relations.clone();
    noncanonical.registers_state.0.alpha_powers[1] = SecureField::from_u32_unchecked(P, 0, 0, 0);
    assert!(parameters::relation_words(&noncanonical).is_none());

    let mut wrong_alpha0 = relations;
    wrong_alpha0.registers_state.0.alpha_powers[0] = SecureField::from_u32_unchecked(2, 0, 0, 0);
    assert!(parameters::relation_words(&wrong_alpha0).is_none());
}
