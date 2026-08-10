use std::collections::BTreeMap;

use super::*;

#[test]
fn relation_alpha0_literals_preserve_the_full_abi() {
    let captured = capture_shape(CspShape::Sha2K);
    assert_eq!(captured.relation_parameters.len(), 92);
    assert_eq!(captured.parameter_map().unwrap().len(), 80);
    let slots = captured
        .relation_parameters
        .iter()
        .filter(|parameter| parameter.is_literal_alpha0)
        .map(|parameter| {
            assert_eq!(parameter.words, [1, 0, 0, 0]);
            parameter.abi_index
        })
        .collect::<Vec<_>>();
    assert_eq!(slots, RELATION_ALPHA0_SLOTS);
}

#[test]
fn typed_dag_capture_passes_node_budget() {
    let shapes = [
        capture_shape(CspShape::Sha2K),
        capture_shape(CspShape::Keccak2K),
    ];
    let mut unique = BTreeMap::new();
    for shape in &shapes {
        assert_eq!(
            shape.buckets().len(),
            if shape.shape == CspShape::Sha2K {
                14
            } else {
                15
            }
        );
        for component in &shape.components {
            unique
                .entry((component.name, component.dag.digest()))
                .or_insert_with(|| component.dag.node_count());
        }
    }
    let poseidon = shapes[0].components[19].dag.node_count();
    let total: usize = unique.values().sum();
    eprintln!(
        "CSP typed DAG budget: poseidon_nodes={poseidon} unique_programs={} total_nodes={total}",
        unique.len()
    );
    assert!(
        poseidon < 20_000,
        "Poseidon DAG node gate failed: {poseidon}"
    );
    assert!(total < 100_000, "total DAG node gate failed: {total}");
}

#[test]
fn captures_are_deterministic() {
    for shape in [CspShape::Sha2K, CspShape::Keccak2K] {
        let first = capture_shape(shape);
        let second = capture_shape(shape);
        assert_eq!(
            first
                .components
                .iter()
                .map(|component| component.dag.digest())
                .collect::<Vec<_>>(),
            second
                .components
                .iter()
                .map(|component| component.dag.digest())
                .collect::<Vec<_>>()
        );
    }
}
