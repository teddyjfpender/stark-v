//! Bounded FrameworkComponent ↔ typed-DAG interpreter differential.

use std::collections::{BTreeMap, BTreeSet};

use num_traits::{One, Zero};
use stwo::core::air::Component;
use stwo::core::air::accumulation::PointEvaluationAccumulator;
use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::TreeVec;
use stwo::core::poly::circle::CanonicCoset;
use stwo_constraint_framework::{FrameworkComponent, FrameworkEval, TraceLocationAllocator};

use super::{CspShape, capture_shape};
#[cfg(all(feature = "metal", target_os = "macos"))]
use crate::aot_dag::BaseNode;
use crate::aot_dag::{DagEvaluator, DagInterpreterInputs, DagProgram, interpret_constraints};
use crate::components;
use crate::relations::Relations;
#[cfg(all(feature = "metal", target_os = "macos"))]
use crate::riscv_composition_stage::{ComponentSourcePosition, component_source_layout};

#[cfg(all(feature = "metal", target_os = "macos"))]
fn assert_host_source_order<E: FrameworkEval>(framework: &FrameworkComponent<E>, dag: &DagProgram) {
    let layout = component_source_layout(framework).unwrap_or_else(|| {
        panic!(
            "canonical host source layout for {}; masks={:?}; locations={:?}",
            std::any::type_name::<E>(),
            framework
                .mask_offsets()
                .iter()
                .map(Vec::len)
                .collect::<Vec<_>>(),
            framework
                .trace_locations()
                .iter()
                .map(|location| (location.tree_index, location.col_start, location.col_end))
                .collect::<Vec<_>>()
        )
    });
    let preprocessed = framework.preprocessed_column_indices().len();
    assert_eq!(
        layout.len(),
        preprocessed + framework.mask_offsets().iter().map(Vec::len).sum::<usize>()
    );
    let mut referenced = vec![false; layout.len()];
    for node in dag.arena.base_nodes() {
        match node {
            BaseNode::Column {
                interaction,
                column,
                ..
            } => {
                let slot = preprocessed
                    + framework.mask_offsets()[..*interaction]
                        .iter()
                        .map(Vec::len)
                        .sum::<usize>()
                    + column;
                assert!(matches!(
                    layout[slot],
                    ComponentSourcePosition::Trace {
                        interaction: actual_interaction,
                        local_column: actual_column,
                        ..
                    } if actual_interaction == *interaction && actual_column == *column
                ));
                referenced[slot] = true;
            }
            BaseNode::Preprocessed { id, access } => {
                assert_eq!(framework.preprocessed_columns()[*access].id, *id);
                assert!(matches!(
                    layout[*access],
                    ComponentSourcePosition::Preprocessed {
                        access: actual,
                        ..
                    } if actual == *access
                ));
                referenced[*access] = true;
            }
            _ => {}
        }
    }
    assert!(referenced.into_iter().all(|value| value));
}

fn tagged_base(interaction: usize, column: usize, offset: isize) -> BaseField {
    let key = interaction
        .wrapping_mul(1_009)
        .wrapping_add(column.wrapping_mul(131))
        .wrapping_add(offset.unsigned_abs().wrapping_mul(17));
    if (key + usize::from(offset < 0)).is_multiple_of(19) {
        BaseField::from_u32_unchecked(P)
    } else {
        BaseField::from_u32_unchecked(((key as u64 * 65_537 + 97) % (P as u64 - 1)) as u32 + 1)
    }
}

fn tagged_preprocessed(access: usize) -> BaseField {
    tagged_base(0, access, 0)
}

fn canonical(value: SecureField) -> SecureField {
    SecureField::from_m31_array(value.to_m31_array().map(|coordinate| {
        BaseField::from_u32_unchecked(if coordinate.0 == P { 0 } else { coordinate.0 })
    }))
}

fn global_mask<E: FrameworkEval>(
    framework: &FrameworkComponent<E>,
) -> TreeVec<Vec<Vec<SecureField>>> {
    let mut mask = framework
        .mask_offsets()
        .iter()
        .map(|columns| vec![vec![]; columns.len()])
        .collect::<Vec<_>>();
    if mask.is_empty() {
        mask.push(vec![]);
    }
    let preprocessed_count = framework
        .preprocessed_column_indices()
        .iter()
        .copied()
        .max()
        .map_or(0, |index| index + 1);
    mask[0] = vec![vec![SecureField::zero()]; preprocessed_count];
    for (access, &global) in framework.preprocessed_column_indices().iter().enumerate() {
        mask[0][global][0] = tagged_preprocessed(access).into();
    }
    for (interaction, columns) in framework.mask_offsets().iter().enumerate().skip(1) {
        mask[interaction] = columns
            .iter()
            .enumerate()
            .map(|(column, offsets)| {
                offsets
                    .iter()
                    .map(|offset| tagged_base(interaction, column, *offset).into())
                    .collect()
            })
            .collect();
    }
    TreeVec::new(mask)
}

fn check<E: FrameworkEval + Sync>(eval: E, salt: u32) -> DagProgram {
    let secure_parameters = eval
        .evaluate(stwo_constraint_framework::RelationParameterEvaluator::new())
        .into_parameters()
        .into_iter()
        .flat_map(|(relation, parameters)| {
            parameters
                .alphas
                .into_iter()
                .enumerate()
                .map({
                    let relation = relation.clone();
                    move |(index, value)| (format!("{relation}_alpha{index}"), value)
                })
                .chain(std::iter::once((format!("{relation}_z"), parameters.z)))
        })
        .collect::<BTreeMap<_, _>>();
    let formal_parameters = secure_parameters
        .iter()
        .filter(|(name, value)| {
            !(name.ends_with("_alpha0") && value.to_m31_array().map(|word| word.0) == [1, 0, 0, 0])
        })
        .map(|(name, value)| (value.to_m31_array().map(|word| word.0), name.clone()))
        .collect();
    let trace_log = eval.log_size();
    let dag = eval
        .evaluate(DagEvaluator::new_with_secure_parameters(formal_parameters))
        .finish();
    let claimed = SecureField::from_u32_unchecked(salt, salt + 1, salt + 2, salt + 3);
    let mut allocator = TraceLocationAllocator::default();
    let framework = FrameworkComponent::new(&mut allocator, eval, claimed);
    assert_eq!(framework.n_constraints(), dag.constraints.len());
    #[cfg(all(feature = "metal", target_os = "macos"))]
    assert_host_source_order(&framework, &dag);

    let alpha = SecureField::from_u32_unchecked(3, 5, 7, 11);
    let point = CanonicCoset::new(trace_log + 1).circle_domain().at(7);
    let denominator = coset_vanishing(CanonicCoset::new(trace_log).coset(), point).inverse();
    let mask = global_mask(&framework);
    let mut actual = PointEvaluationAccumulator::new(alpha);
    framework.evaluate_constraint_quotients_at_point(
        point.into_ef(),
        &mask,
        &mut actual,
        trace_log,
    );
    let actual = canonical(actual.finalize());

    let values = interpret_constraints(
        &dag,
        &DagInterpreterInputs {
            trace_log,
            claimed_sum: claimed,
            column: &tagged_base,
            preprocessed: &|_, access| tagged_preprocessed(access),
            secure_parameter: &|name| secure_parameters.get(name).copied(),
        },
    )
    .expect("reviewed DAG is interpretable");
    let mut weights = vec![SecureField::one(); values.len()];
    let mut power = SecureField::one();
    for weight in weights.iter_mut().rev() {
        *weight = power;
        power *= alpha;
    }
    let expected = canonical(
        values
            .into_iter()
            .zip(weights)
            .fold(SecureField::zero(), |sum, (value, weight)| {
                sum + value * weight
            })
            * denominator,
    );
    assert_eq!(actual, expected);
    dag
}

fn run_all(relations: &Relations) -> Vec<DagProgram> {
    let mut dags = Vec::with_capacity(27);
    macro_rules! check_component {
        ($index:expr, $module:ident, $log:expr) => {
            dags.push(check(
                components::$module::air::Eval {
                    log_size: $log,
                    relations: relations.clone(),
                },
                101 + $index * 17,
            ));
        };
    }
    check_component!(0, auipc, 4);
    check_component!(1, base_alu_imm, 11);
    check_component!(2, base_alu_reg, 17);
    check_component!(3, branch_eq, 7);
    check_component!(4, branch_lt, 7);
    check_component!(5, div, 4);
    check_component!(6, jal, 6);
    check_component!(7, jalr, 5);
    check_component!(8, load_store, 15);
    check_component!(9, lt_imm, 4);
    check_component!(10, lt_reg, 4);
    check_component!(11, lui, 8);
    check_component!(12, mul, 4);
    check_component!(13, mulh, 4);
    check_component!(14, shifts_imm, 16);
    check_component!(15, shifts_reg, 4);
    check_component!(16, program, 13);
    check_component!(17, memory, 10);
    check_component!(18, merkle, 15);
    dags.push(check(
        air::poseidon2::component::air::Eval {
            log_size: 15,
            relations: relations.clone(),
        },
        424,
    ));
    check_component!(20, clock_update, 4);
    macro_rules! check_lookup {
        ($index:expr, $module:ident, $log:expr) => {
            dags.push(check(
                components::lookups::$module::air::Eval {
                    log_size: $log,
                    relations: relations.clone(),
                },
                101 + $index * 17,
            ));
        };
    }
    check_lookup!(21, bitwise, 18);
    check_lookup!(22, range_check_20, 20);
    check_lookup!(23, range_check_8_11, 19);
    check_lookup!(24, range_check_8_8_4, 20);
    check_lookup!(25, range_check_8_8, 16);
    check_lookup!(26, range_check_m31, 15);
    dags
}

fn nonliteral_relation_words(relations: &Relations) -> BTreeSet<[u32; 4]> {
    let mut words = BTreeSet::new();
    macro_rules! relation {
        ($field:ident) => {{
            let elements = &relations.$field.0;
            assert_eq!(
                elements.alpha_powers[0].to_m31_array().map(|value| value.0),
                [1, 0, 0, 0]
            );
            for value in elements.alpha_powers.iter().skip(1).chain([&elements.z]) {
                assert!(words.insert(value.to_m31_array().map(|word| word.0)));
            }
        }};
    }
    relation!(registers_state);
    relation!(memory_access);
    relation!(program_access);
    relation!(merkle);
    relation!(poseidon2);
    relation!(poseidon2_io);
    relation!(bitwise);
    relation!(range_check_20);
    relation!(range_check_8_11);
    relation!(range_check_8_8_4);
    relation!(range_check_8_8);
    relation!(range_check_m31);
    assert_eq!(words.len(), 80);
    words
}

#[test]
fn every_live_component_matches_typed_dag_interpreter() {
    let capture = capture_shape(CspShape::Sha2K);
    let captured_tags = capture
        .relation_parameters
        .iter()
        .filter(|parameter| !parameter.is_literal_alpha0)
        .map(|parameter| parameter.words)
        .collect::<BTreeSet<_>>();
    assert_eq!(captured_tags.len(), 80);

    let mut seeded_dags = Vec::new();
    let mut prior_words = BTreeSet::new();
    for seed in [0x71d3_44a2_88e1_03c5, 0xb9c2_05df_117a_e643] {
        let mut channel = Blake2sChannel::default();
        channel.mix_u64(seed);
        let relations = Relations::draw(&mut channel);
        let words = nonliteral_relation_words(&relations);
        assert!(words.is_disjoint(&captured_tags));
        assert!(words.is_disjoint(&prior_words));
        prior_words.extend(&words);
        seeded_dags.push(run_all(&relations));
    }
    assert_eq!(seeded_dags[0], seeded_dags[1]);
    assert_eq!(
        seeded_dags[0],
        capture
            .components
            .into_iter()
            .map(|component| component.dag)
            .collect::<Vec<_>>(),
        "formal lowering must leave no relation-derived constants in the generated DAG"
    );
}
