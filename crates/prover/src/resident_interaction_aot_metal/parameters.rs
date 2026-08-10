//! Canonical host serialization of the reviewed 92-SecureField relation ABI.

use stwo::core::fields::m31::P;
use stwo_constraint_framework::logup::LookupElements;

use crate::relations::Relations;
use crate::resident_interaction_aot_manifest::{
    RESIDENT_ALPHA0_SLOTS, RESIDENT_RELATION_PARAM_COUNT,
};

fn push<const N: usize>(words: &mut Vec<u32>, relation: &LookupElements<N>) -> Option<()> {
    for value in relation.alpha_powers.iter().chain([&relation.z]) {
        let coordinates = value.to_m31_array().map(|coordinate| coordinate.0);
        if coordinates.iter().any(|coordinate| *coordinate >= P) {
            return None;
        }
        words.extend(coordinates);
    }
    Some(())
}

pub(super) fn relation_words(relations: &Relations) -> Option<Vec<u32>> {
    let mut words = Vec::with_capacity(RESIDENT_RELATION_PARAM_COUNT * 4);
    push(&mut words, &relations.registers_state.0)?;
    push(&mut words, &relations.memory_access.0)?;
    push(&mut words, &relations.program_access.0)?;
    push(&mut words, &relations.merkle.0)?;
    push(&mut words, &relations.poseidon2.0)?;
    push(&mut words, &relations.poseidon2_io.0)?;
    push(&mut words, &relations.bitwise.0)?;
    push(&mut words, &relations.range_check_20.0)?;
    push(&mut words, &relations.range_check_8_11.0)?;
    push(&mut words, &relations.range_check_8_8_4.0)?;
    push(&mut words, &relations.range_check_8_8.0)?;
    push(&mut words, &relations.range_check_m31.0)?;
    if words.len() != RESIDENT_RELATION_PARAM_COUNT * 4 {
        return None;
    }
    RESIDENT_ALPHA0_SLOTS
        .iter()
        .all(|slot| words[slot * 4..slot * 4 + 4] == [1, 0, 0, 0])
        .then_some(words)
}
