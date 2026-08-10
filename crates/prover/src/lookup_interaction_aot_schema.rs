//! Live canonical admission manifest for fixed lookup interaction acceleration.

use sha2::{Digest, Sha256};

use crate::components::lookups;
use crate::lookup_interaction_aot_manifest::{
    LOOKUP_ARITIES, LOOKUP_LOG_SIZES, LOOKUP_MANIFEST_SHA256, LOOKUP_NAMES, LOOKUP_PARAM_BASES,
    LOOKUP_PROGRAM_COUNT, LOOKUP_RELATION_NAMES, LOOKUP_SCHEMA_DIGESTS,
};
use crate::preprocessed::PreprocessedTable;

#[derive(Clone, Copy)]
pub struct LiveSpec {
    pub name: &'static str,
    pub log_size: u32,
    pub parameter_base: u32,
    pub program: air::trace::interaction_program::InteractionProgram,
}

fn programs() -> [air::trace::interaction_program::InteractionProgram; LOOKUP_PROGRAM_COUNT] {
    [
        lookups::bitwise::witness::INTERACTION_PROGRAM,
        lookups::range_check_20::witness::INTERACTION_PROGRAM,
        lookups::range_check_8_11::witness::INTERACTION_PROGRAM,
        lookups::range_check_8_8_4::witness::INTERACTION_PROGRAM,
        lookups::range_check_8_8::witness::INTERACTION_PROGRAM,
        lookups::range_check_m31::witness::INTERACTION_PROGRAM,
    ]
}

pub fn live_specs() -> [LiveSpec; LOOKUP_PROGRAM_COUNT] {
    let programs = programs();
    let log_sizes = [
        crate::preprocessed::bitwise::Table::LOG_SIZE,
        crate::preprocessed::range_check_20::Table::LOG_SIZE,
        crate::preprocessed::range_check_8_11::Table::LOG_SIZE,
        crate::preprocessed::range_check_8_8_4::Table::LOG_SIZE,
        crate::preprocessed::range_check_8_8::Table::LOG_SIZE,
        crate::preprocessed::range_check_m31::Table::LOG_SIZE,
    ];
    let mut parameter_base = 0u32;
    std::array::from_fn(|index| {
        let program = programs[index];
        let spec = LiveSpec {
            name: program.component,
            log_size: log_sizes[index],
            parameter_base,
            program,
        };
        parameter_base += program
            .entries
            .first()
            .map_or(0, |entry| entry.relation.arity() as u32 + 1);
        spec
    })
}

fn append_bytes(canonical: &mut Vec<u8>, bytes: &[u8]) {
    canonical.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    canonical.extend_from_slice(bytes);
}

pub fn canonical_live_manifest() -> Vec<u8> {
    use air::trace::interaction_program as schema;

    let mut canonical = Vec::new();
    append_bytes(
        &mut canonical,
        b"stark-v/fixed-lookup-interaction-air-schema/v2",
    );
    append_bytes(&mut canonical, schema::DENOMINATOR_SEMANTICS.as_bytes());
    append_bytes(&mut canonical, schema::COLUMN_SEMANTICS.as_bytes());
    append_bytes(&mut canonical, schema::STORAGE_SEMANTICS.as_bytes());
    canonical.extend_from_slice(&(LOOKUP_PROGRAM_COUNT as u64).to_le_bytes());
    for spec in live_specs() {
        let program = spec.program;
        append_bytes(&mut canonical, program.component.as_bytes());
        canonical.extend_from_slice(&spec.log_size.to_le_bytes());
        canonical.extend_from_slice(&spec.parameter_base.to_le_bytes());
        canonical.extend_from_slice(&(program.batch_size as u64).to_le_bytes());
        canonical.extend_from_slice(&(program.entries.len() as u64).to_le_bytes());
        for entry in program.entries {
            canonical.extend_from_slice(&entry.relation.ordinal().to_le_bytes());
            append_bytes(&mut canonical, entry.relation.name().as_bytes());
            canonical.extend_from_slice(&(entry.relation.arity() as u64).to_le_bytes());
            canonical.extend_from_slice(&(entry.arity as u64).to_le_bytes());
        }
        canonical.extend_from_slice(&(program.batches.len() as u64).to_le_bytes());
        for batch in program.batches {
            canonical.extend_from_slice(&(batch.first_entry as u64).to_le_bytes());
            canonical.extend_from_slice(&(batch.entry_count as u64).to_le_bytes());
        }
        canonical.extend_from_slice(&(program.output_columns as u64).to_le_bytes());
        canonical.extend_from_slice(&(program.coordinate_columns as u64).to_le_bytes());
        canonical.extend_from_slice(&program.schema_digest);
    }
    canonical
}

pub fn live_manifest_sha256() -> [u8; 32] {
    Sha256::digest(canonical_live_manifest()).into()
}

pub fn live_manifest_digest_words() -> [u32; 8] {
    let digest = live_manifest_sha256();
    std::array::from_fn(|index| {
        u32::from_le_bytes(digest[index * 4..index * 4 + 4].try_into().unwrap())
    })
}

pub fn schema_is_exact() -> bool {
    if live_manifest_digest_words() != LOOKUP_MANIFEST_SHA256 {
        return false;
    }
    let specs = live_specs();
    let exact = specs.iter().enumerate().all(|(index, spec)| {
        let program = spec.program;
        spec.name == LOOKUP_NAMES[index]
            && spec.log_size == LOOKUP_LOG_SIZES[index]
            && spec.parameter_base == LOOKUP_PARAM_BASES[index]
            && program.batch_size == 2
            && program.entries.len() == 1
            && program.entries[0].relation.name() == LOOKUP_RELATION_NAMES[index]
            && program.entries[0].relation.arity() == LOOKUP_ARITIES[index]
            && program.entries[0].arity == LOOKUP_ARITIES[index]
            && program.batches.len() == 1
            && program.batches[0].first_entry == 0
            && program.batches[0].entry_count == 1
            && program.output_columns == 1
            && program.coordinate_columns == 4
            && program.schema_digest == LOOKUP_SCHEMA_DIGESTS[index]
    });
    exact
        && specs
            .last()
            .is_some_and(|spec| spec.parameter_base as usize + LOOKUP_ARITIES[5] + 1 == 20)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::{canonical_live_manifest, live_manifest_sha256};

    #[test]
    fn runtime_sha256_matches_reference() {
        let canonical = canonical_live_manifest();
        let reference: [u8; 32] = Sha256::digest(&canonical).into();
        assert_eq!(live_manifest_sha256(), reference);
        assert_ne!(reference[..16], reference[16..]);
    }
}
