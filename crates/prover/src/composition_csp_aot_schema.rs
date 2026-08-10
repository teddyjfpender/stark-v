//! Exact SHA/Keccak CSP shapes captured through the typed AIR DAG.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::logup::LookupElements;
use stwo_constraint_framework::{FrameworkEval, InfoEvaluator};

use crate::aot_dag::{DagEvaluator, DagProgram};
use crate::components;
use crate::composition_schedule::{COMPONENT_COUNT, COMPONENT_NAMES, CONSTRAINT_COUNTS};
use crate::relations::Relations;

pub(crate) const SHA2K_TRACE_LOGS: [u32; COMPONENT_COUNT] = [
    4, 11, 17, 7, 7, 4, 6, 5, 15, 4, 4, 8, 4, 4, 16, 4, 13, 10, 15, 15, 4, 18, 20, 19, 20, 16, 15,
];
pub(crate) const KECCAK2K_TRACE_LOGS: [u32; COMPONENT_COUNT] = [
    5, 13, 17, 8, 7, 4, 8, 6, 17, 4, 4, 8, 4, 4, 16, 4, 12, 11, 14, 14, 4, 18, 20, 19, 20, 16, 15,
];
pub(crate) const COMPONENT_SOURCE_COUNTS: [usize; COMPONENT_COUNT] = [
    30, 61, 73, 50, 61, 153, 30, 50, 78, 58, 70, 32, 97, 121, 73, 90, 20, 25, 22, 453, 12, 9, 6, 7,
    8, 7, 7,
];
pub(crate) const RELATION_ABI: [(&str, usize); 12] = [
    ("registers_state", 2),
    ("memory_access", 7),
    ("program_access", 5),
    ("merkle", 4),
    ("poseidon2", 16),
    ("poseidon2_io", 32),
    ("bitwise", 4),
    ("range_check_20", 1),
    ("range_check_8_11", 2),
    ("range_check_8_8_4", 3),
    ("range_check_8_8", 2),
    ("range_check_m31", 2),
];
/// Secure-parameter ABI slots occupied by each relation's literal alpha^0 = 1.
pub(crate) const RELATION_ALPHA0_SLOTS: [usize; RELATION_ABI.len()] =
    [0, 3, 11, 17, 22, 39, 72, 77, 79, 82, 86, 89];

pub(crate) fn column_size_inverse(trace_log_size: u32) -> u32 {
    use stwo::core::fields::m31::BaseField;

    assert!(trace_log_size < 31);
    BaseField::from_u32_unchecked(1u32 << trace_log_size)
        .inverse()
        .0
}

mod shape;
pub(crate) use shape::CspShape;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RelationParameter {
    pub(crate) words: [u32; 4],
    pub(crate) name: String,
    pub(crate) abi_index: usize,
    pub(crate) is_literal_alpha0: bool,
}

pub(crate) struct CapturedCspComponent {
    pub(crate) index: usize,
    pub(crate) name: &'static str,
    pub(crate) trace_log: u32,
    pub(crate) dag: DagProgram,
    pub(crate) info: InfoEvaluator,
}

impl CapturedCspComponent {
    pub(crate) fn source_count(&self) -> usize {
        self.info.preprocessed_columns.len()
            + self.info.mask_offsets.iter().map(Vec::len).sum::<usize>()
    }

    #[cfg(test)]
    pub(crate) fn source_slot(
        &self,
        source_start: usize,
        interaction: usize,
        column: usize,
    ) -> usize {
        assert!(interaction < self.info.mask_offsets.len());
        assert!(column < self.info.mask_offsets[interaction].len());
        source_start
            + self.info.preprocessed_columns.len()
            + self.info.mask_offsets[..interaction]
                .iter()
                .map(Vec::len)
                .sum::<usize>()
            + column
    }
}

pub(crate) struct CapturedCspShape {
    pub(crate) shape: CspShape,
    pub(crate) relation_parameters: Vec<RelationParameter>,
    pub(crate) components: Vec<CapturedCspComponent>,
}

impl CapturedCspShape {
    pub(crate) fn buckets(&self) -> BTreeMap<u32, Vec<usize>> {
        let mut buckets = BTreeMap::<u32, Vec<usize>>::new();
        for component in &self.components {
            buckets
                .entry(component.trace_log + 1)
                .or_default()
                .push(component.index);
        }
        buckets
    }

    pub(crate) fn parameter_map(&self) -> Option<BTreeMap<[u32; 4], String>> {
        if !self.relation_abi_is_exact() {
            return None;
        }
        let mut parameters = BTreeMap::new();
        for parameter in &self.relation_parameters {
            if parameter.is_literal_alpha0 {
                if parameter.words != [1, 0, 0, 0] {
                    return None;
                }
                continue;
            }
            if parameters
                .insert(parameter.words, parameter.name.clone())
                .is_some()
            {
                return None;
            }
        }
        Some(parameters)
    }

    fn relation_abi_is_exact(&self) -> bool {
        let mut expected = Vec::with_capacity(92);
        for (relation, arity) in RELATION_ABI {
            for alpha in 0..arity {
                expected.push((format!("{relation}_alpha{alpha}"), alpha == 0));
            }
            expected.push((format!("{relation}_z"), false));
        }
        self.relation_parameters.len() == expected.len()
            && self
                .relation_parameters
                .iter()
                .zip(expected)
                .enumerate()
                .all(|(index, (actual, (name, is_literal_alpha0)))| {
                    actual.abi_index == index
                        && actual.name == name
                        && actual.is_literal_alpha0 == is_literal_alpha0
                        && (!is_literal_alpha0 || actual.words == [1, 0, 0, 0])
                })
            && self
                .relation_parameters
                .iter()
                .filter(|parameter| parameter.is_literal_alpha0)
                .map(|parameter| parameter.abi_index)
                .eq(RELATION_ALPHA0_SLOTS)
    }
}

pub(crate) fn shape_digest(shape: &CapturedCspShape) -> Option<[u32; 8]> {
    let parameters = shape.parameter_map()?;
    let mut hash = Sha256::new();
    hash.update(b"stark-v/csp-aot-live-shape/v4\0");
    // These strings are a deliberately explicit lowering contract. Any change
    // to representation, binding, weighting, denominator, or output semantics
    // must update the live digest and therefore every checked kernel wrapper.
    hash.update(b"m31-load:raw-P-canonicalizes-to-zero;all-host-scalars-and-output-coordinates-must-be-less-than-P\0");
    hash.update(b"source-order:preprocessed-access-order-then-interaction-trees-ascending-and-trace-columns-ascending\0");
    hash.update(b"secure-abi:all-relation-alphas-then-z-in-relation-abi-order;then-claimed-sums-component-0-through-26\0");
    hash.update(b"relation-alpha0:each-generated-alpha0-slot-is-raw-exact-qm31-one-and-lowered-as-a-literal;host-rejects-before-submit\0");
    hash.update(b"relation-parameter-lowering:secure-parameter-leaves-are-typed-ExtNode-Param-before-arithmetic;only-parameter-free-deferred-subtrees-constant-fold\0");
    hash.update(b"base-abi:component-i-is-exact-inverse-of-2-pow-trace-log-i;reject-plus-P\0");
    hash.update(b"weights:component-order-0-through-26;local-constraint-order;weight-at-global-j-is-alpha-pow-924-minus-j\0");
    hash.update(b"denominator:two-bit-reversed-coset-vanishing-inverses-for-trace-log;select-by-eval-row-shift-trace-log\0");
    hash.update(b"output:four-canonical-M31-coordinate-columns-in-qm31-array-order\0");
    hash.update(b"dispatch:one-checked-command-buffer-for-all-selected-shape-buckets;post-submit-errors-terminal\0");
    hash.update(shape.shape.label().as_bytes());
    for (name, arity) in RELATION_ABI {
        hash.update((name.len() as u64).to_le_bytes());
        hash.update(name.as_bytes());
        hash.update((arity as u64).to_le_bytes());
    }
    for slot in RELATION_ALPHA0_SLOTS {
        hash.update((slot as u64).to_le_bytes());
    }
    for relation in &shape.relation_parameters {
        hash.update((relation.abi_index as u64).to_le_bytes());
        hash.update([u8::from(relation.is_literal_alpha0)]);
        hash.update((relation.name.len() as u64).to_le_bytes());
        hash.update(relation.name.as_bytes());
    }
    let mut constraint_start = 0usize;
    for component in &shape.components {
        hash.update((component.index as u64).to_le_bytes());
        hash.update((component.name.len() as u64).to_le_bytes());
        hash.update(component.name.as_bytes());
        hash.update(component.trace_log.to_le_bytes());
        hash.update((component.dag.constraints.len() as u64).to_le_bytes());
        hash.update((component.source_count() as u64).to_le_bytes());
        hash.update((constraint_start as u64).to_le_bytes());
        for local in 0..component.dag.constraints.len() {
            let global = constraint_start + local;
            hash.update((local as u64).to_le_bytes());
            hash.update(((924 - global) as u64).to_le_bytes());
        }
        constraint_start += component.dag.constraints.len();
        for word in component.dag.normalized_digest(&parameters) {
            hash.update(word.to_le_bytes());
        }
        for column in &component.info.preprocessed_columns {
            hash.update((column.id.len() as u64).to_le_bytes());
            hash.update(column.id.as_bytes());
        }
        for tree in component.info.mask_offsets.iter() {
            hash.update((tree.len() as u64).to_le_bytes());
            for offsets in tree {
                hash.update((offsets.len() as u64).to_le_bytes());
                for offset in offsets {
                    hash.update((*offset as i64).to_le_bytes());
                }
            }
        }
    }
    assert_eq!(constraint_start, 925);
    for (eval_log, components) in shape.buckets().iter().rev() {
        hash.update(eval_log.to_le_bytes());
        hash.update((components.len() as u64).to_le_bytes());
        let mut source_start = 0usize;
        for index in components {
            hash.update((*index as u64).to_le_bytes());
            hash.update((source_start as u64).to_le_bytes());
            source_start += shape.components[*index].source_count();
        }
        hash.update((source_start as u64).to_le_bytes());
    }
    let digest: [u8; 32] = hash.finalize().into();
    Some(std::array::from_fn(|index| {
        u32::from_le_bytes(digest[index * 4..index * 4 + 4].try_into().unwrap())
    }))
}

pub(crate) fn live_schema_matches(shape: CspShape, expected: [u32; 8]) -> bool {
    shape_digest(&capture_shape(shape)) == Some(expected)
}

fn tagged_secure(index: usize) -> SecureField {
    let base = 100_000 + index as u32 * 37;
    SecureField::from_u32_unchecked(base, base + 7, base + 17, base + 29)
}

fn tag_relation<const N: usize>(
    relation: &mut LookupElements<N>,
    name: &str,
    next: &mut usize,
    parameters: &mut Vec<RelationParameter>,
) {
    for (index, alpha) in relation.alpha_powers.iter_mut().enumerate() {
        let abi_index = *next;
        let is_literal_alpha0 = index == 0;
        *alpha = if is_literal_alpha0 {
            SecureField::from_u32_unchecked(1, 0, 0, 0)
        } else {
            tagged_secure(abi_index)
        };
        parameters.push(RelationParameter {
            words: alpha.to_m31_array().map(|word| word.0),
            name: format!("{name}_alpha{index}"),
            abi_index,
            is_literal_alpha0,
        });
        *next += 1;
    }
    let abi_index = *next;
    relation.z = tagged_secure(*next);
    parameters.push(RelationParameter {
        words: relation.z.to_m31_array().map(|word| word.0),
        name: format!("{name}_z"),
        abi_index,
        is_literal_alpha0: false,
    });
    *next += 1;
}

fn tagged_relations() -> (Relations, Vec<RelationParameter>) {
    let mut relations = Relations::dummy();
    let mut parameters = Vec::new();
    let mut next = 0;
    tag_relation(
        &mut relations.registers_state.0,
        "registers_state",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.memory_access.0,
        "memory_access",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.program_access.0,
        "program_access",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.merkle.0,
        "merkle",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.poseidon2.0,
        "poseidon2",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.poseidon2_io.0,
        "poseidon2_io",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.bitwise.0,
        "bitwise",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.range_check_20.0,
        "range_check_20",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.range_check_8_11.0,
        "range_check_8_11",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.range_check_8_8_4.0,
        "range_check_8_8_4",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.range_check_8_8.0,
        "range_check_8_8",
        &mut next,
        &mut parameters,
    );
    tag_relation(
        &mut relations.range_check_m31.0,
        "range_check_m31",
        &mut next,
        &mut parameters,
    );
    (relations, parameters)
}

fn capture<E: FrameworkEval>(
    index: usize,
    name: &'static str,
    eval: &E,
    parameters: &BTreeMap<[u32; 4], String>,
) -> CapturedCspComponent {
    let trace_log = eval.log_size();
    let dag = eval
        .evaluate(DagEvaluator::new_with_secure_parameters(parameters.clone()))
        .finish();
    let info = eval.evaluate(InfoEvaluator::new(
        trace_log,
        vec![],
        SecureField::from_u32_unchecked(0, 0, 0, 0),
    ));
    assert_eq!(dag.constraints.len(), info.n_constraints);
    assert_eq!(dag.constraints.len(), CONSTRAINT_COUNTS[index]);
    assert_eq!(dag.preprocessed_columns, info.preprocessed_columns);
    for (captured, offsets) in dag.column_indices.iter().zip(info.mask_offsets.iter()) {
        assert_eq!(*captured, offsets.len());
    }
    CapturedCspComponent {
        index,
        name,
        trace_log,
        dag,
        info,
    }
}

macro_rules! capture_component {
    ($components:ident, $index:expr, $module:ident, $logs:ident, $relations:ident, $parameters:ident) => {
        $components.push(capture(
            $index,
            COMPONENT_NAMES[$index],
            &components::$module::air::Eval {
                log_size: $logs[$index],
                relations: $relations.clone(),
            },
            &$parameters,
        ));
    };
}

macro_rules! capture_lookup {
    ($components:ident, $index:expr, $module:ident, $logs:ident, $relations:ident, $parameters:ident) => {
        $components.push(capture(
            $index,
            COMPONENT_NAMES[$index],
            &components::lookups::$module::air::Eval {
                log_size: $logs[$index],
                relations: $relations.clone(),
            },
            &$parameters,
        ));
    };
}

pub(crate) fn capture_shape(shape: CspShape) -> CapturedCspShape {
    let logs = shape.trace_logs();
    let (relations, relation_parameters) = tagged_relations();
    let parameters = relation_parameters
        .iter()
        .filter(|parameter| !parameter.is_literal_alpha0)
        .map(|parameter| (parameter.words, parameter.name.clone()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(parameters.len(), 80);
    let mut captured = Vec::with_capacity(COMPONENT_COUNT);
    capture_component!(captured, 0, auipc, logs, relations, parameters);
    capture_component!(captured, 1, base_alu_imm, logs, relations, parameters);
    capture_component!(captured, 2, base_alu_reg, logs, relations, parameters);
    capture_component!(captured, 3, branch_eq, logs, relations, parameters);
    capture_component!(captured, 4, branch_lt, logs, relations, parameters);
    capture_component!(captured, 5, div, logs, relations, parameters);
    capture_component!(captured, 6, jal, logs, relations, parameters);
    capture_component!(captured, 7, jalr, logs, relations, parameters);
    capture_component!(captured, 8, load_store, logs, relations, parameters);
    capture_component!(captured, 9, lt_imm, logs, relations, parameters);
    capture_component!(captured, 10, lt_reg, logs, relations, parameters);
    capture_component!(captured, 11, lui, logs, relations, parameters);
    capture_component!(captured, 12, mul, logs, relations, parameters);
    capture_component!(captured, 13, mulh, logs, relations, parameters);
    capture_component!(captured, 14, shifts_imm, logs, relations, parameters);
    capture_component!(captured, 15, shifts_reg, logs, relations, parameters);
    capture_component!(captured, 16, program, logs, relations, parameters);
    capture_component!(captured, 17, memory, logs, relations, parameters);
    capture_component!(captured, 18, merkle, logs, relations, parameters);
    captured.push(capture(
        19,
        COMPONENT_NAMES[19],
        &air::poseidon2::component::air::Eval {
            log_size: logs[19],
            relations: relations.clone(),
        },
        &parameters,
    ));
    capture_component!(captured, 20, clock_update, logs, relations, parameters);
    capture_lookup!(captured, 21, bitwise, logs, relations, parameters);
    capture_lookup!(captured, 22, range_check_20, logs, relations, parameters);
    capture_lookup!(captured, 23, range_check_8_11, logs, relations, parameters);
    capture_lookup!(captured, 24, range_check_8_8_4, logs, relations, parameters);
    capture_lookup!(captured, 25, range_check_8_8, logs, relations, parameters);
    capture_lookup!(captured, 26, range_check_m31, logs, relations, parameters);
    assert_eq!(captured.len(), COMPONENT_COUNT);
    CapturedCspShape {
        shape,
        relation_parameters,
        components: captured,
    }
}

#[cfg(test)]
#[path = "composition_csp_aot_schema/tests.rs"]
mod tests;

#[cfg(test)]
mod differential;
