use std::time::Instant;

use stwo_constraint_framework::{INTERACTION_TRACE_IDX, ORIGINAL_TRACE_IDX};

use super::*;

#[test]
fn hot10_capture_inventory_is_exact_and_shape_invariant() {
    let started = Instant::now();
    let sha = capture_resident_shape(ResidentShape::Sha2K).expect("SHA Hot-10 capture");
    let keccak = capture_resident_shape(ResidentShape::Keccak2K).expect("Keccak Hot-10 capture");

    assert_eq!(sha.fraction_count(), FRACTION_COUNT);
    assert_eq!(sha.secure_column_count(), SECURE_COLUMN_COUNT);
    assert_eq!(keccak.fraction_count(), FRACTION_COUNT);
    assert_eq!(keccak.secure_column_count(), SECURE_COLUMN_COUNT);
    assert_eq!(sha.components.len(), HOT_COMPONENT_INDICES.len());
    assert!(HOT_COMPONENT_INDICES.iter().all(|index| *index < 21));

    let mut total_nodes = 0usize;
    let mut total_sources = 0usize;
    for (slot, (sha_component, keccak_component)) in
        sha.components.iter().zip(&keccak.components).enumerate()
    {
        assert_eq!(sha_component.index(), HOT_COMPONENT_INDICES[slot]);
        assert_eq!(keccak_component.index(), HOT_COMPONENT_INDICES[slot]);
        assert_eq!(
            sha_component.component.trace_log,
            SHA2K_HOT_TRACE_LOGS[slot]
        );
        assert_eq!(
            keccak_component.component.trace_log,
            KECCAK2K_HOT_TRACE_LOGS[slot]
        );
        assert_eq!(
            sha_component.fraction_count(),
            COMPONENT_FRACTION_COUNTS[slot]
        );
        assert_eq!(
            sha_component.batch_count(),
            COMPONENT_SECURE_COLUMN_COUNTS[slot]
        );
        assert_eq!(
            sha_component.reachable.base_count(),
            COMPONENT_BASE_NODE_COUNTS[slot]
        );
        assert_eq!(
            sha_component.reachable.ext_count(),
            COMPONENT_EXT_NODE_COUNTS[slot]
        );
        assert_eq!(
            sha_component.reachable.sources().len(),
            COMPONENT_SOURCE_COUNTS[slot]
        );
        assert_eq!(component_digest(sha_component), COMPONENT_DAG_DIGESTS[slot]);
        assert_eq!(
            component_digest(sha_component),
            component_digest(keccak_component),
            "{} fraction DAG differs by geometry",
            sha_component.name()
        );
        assert_eq!(sha_component.reachable, keccak_component.reachable);
        assert_eq!(
            sha_component.component.dag.column_indices[INTERACTION_TRACE_IDX],
            sha_component.batch_count() * 4
        );
        total_nodes += sha_component.reachable.node_count();
        total_sources += sha_component.reachable.sources().len();
        eprintln!(
            "resident_hot10 component={} index={} fractions={} batches={} base_nodes={} ext_nodes={} nodes={} sources={} digest={:08x?}",
            sha_component.name(),
            sha_component.index(),
            sha_component.fraction_count(),
            sha_component.batch_count(),
            sha_component.reachable.base_count(),
            sha_component.reachable.ext_count(),
            sha_component.reachable.node_count(),
            sha_component.reachable.sources().len(),
            component_digest(sha_component),
        );
    }
    assert_eq!(total_nodes, sha.reachable_node_count());
    assert_eq!(total_sources, sha.reachable_binding_count());
    eprintln!(
        "resident_hot10 totals fractions={} secure_columns={} base_columns={} nodes={total_nodes} sources={total_sources} sha_digest={:08x?} keccak_digest={:08x?} capture_seconds={:.3}",
        sha.fraction_count(),
        sha.secure_column_count(),
        sha.secure_column_count() * 4,
        shape_digest(&sha),
        shape_digest(&keccak),
        started.elapsed().as_secs_f64(),
    );
}

#[test]
fn reachability_excludes_composition_only_nodes() {
    let shape = capture_resident_shape(ResidentShape::Sha2K).unwrap();
    for component in &shape.components {
        assert!(
            component.reachable.node_count() < component.component.dag.node_count(),
            "{} unexpectedly retained its entire composition DAG",
            component.name()
        );
        assert!(component.reachable.sources().iter().all(|source| {
            matches!(
                source,
                SourceBinding::Column {
                    interaction: ORIGINAL_TRACE_IDX,
                    ..
                }
            )
        }));
    }
}

#[test]
fn schema_digest_binds_geometry_and_literal_alpha0_contract() {
    let sha = capture_resident_shape(ResidentShape::Sha2K).unwrap();
    let keccak = capture_resident_shape(ResidentShape::Keccak2K).unwrap();
    assert_ne!(shape_digest(&sha), shape_digest(&keccak));
    assert_eq!(shape_digest(&sha), SHA2K_SCHEMA_DIGEST);
    assert_eq!(shape_digest(&keccak), KECCAK2K_SCHEMA_DIGEST);
    let alpha0 = sha
        .relation_parameters
        .iter()
        .filter(|parameter| parameter.is_literal_alpha0)
        .collect::<Vec<_>>();
    assert_eq!(alpha0.len(), RELATION_ALPHA0_SLOTS.len());
    for (parameter, expected_slot) in alpha0.into_iter().zip(RELATION_ALPHA0_SLOTS) {
        assert_eq!(parameter.abi_index, expected_slot);
        assert_eq!(parameter.words, [1, 0, 0, 0]);
    }
}
