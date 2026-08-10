//! Production-relation admission diagnostics for the exact CSP DAG contract.

use std::collections::{BTreeMap, BTreeSet};

use num_traits::Zero;
use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::{FrameworkComponent, FrameworkEval, TraceLocationAllocator};

use super::{component_dag_digest, formal_parameter_map};
use crate::aot_dag::{DagEvaluator, DagProgram, ExtNode};
use crate::components;
use crate::composition_csp_aot_manifest::CSP_SHA2K_DAG_DIGESTS;
use crate::composition_csp_aot_schema::{CspShape, capture_shape};
use crate::relations::Relations;

fn used_parameters(
    program: &DagProgram,
    parameters: &BTreeMap<[u32; 4], String>,
) -> BTreeSet<String> {
    program
        .arena
        .ext_nodes()
        .iter()
        .filter_map(|node| match node {
            ExtNode::Const(words) => parameters.get(words).cloned(),
            ExtNode::Param(name) if name != "claimed_sum" => Some(name.clone()),
            _ => None,
        })
        .collect()
}

fn normalized_ext_node(node: &ExtNode, parameters: &BTreeMap<[u32; 4], String>) -> String {
    match node {
        ExtNode::Const(words) if parameters.contains_key(words) => {
            format!("Formal({})", parameters[words])
        }
        _ => format!("{node:?}"),
    }
}

fn check<E: FrameworkEval>(
    index: usize,
    eval: E,
    expected: &DagProgram,
    expected_parameters: &BTreeMap<[u32; 4], String>,
) {
    let mut allocator = TraceLocationAllocator::default();
    let framework = FrameworkComponent::new(&mut allocator, eval, SecureField::zero());
    let actual_parameters = formal_parameter_map(&framework).expect("unique production parameters");
    let actual = framework
        .evaluate(DagEvaluator::new_with_secure_parameters(
            actual_parameters.clone(),
        ))
        .finish();
    let expected_used = used_parameters(expected, expected_parameters);
    let actual_used = used_parameters(&actual, &actual_parameters);
    let actual_digest = component_dag_digest(&framework).expect("production digest");
    eprintln!(
        "CSP_ADMISSION index={index} formal={} expected_used={} actual_used={} expected={:08x?} actual={:08x?}",
        actual_parameters.len(),
        expected_used.len(),
        actual_used.len(),
        CSP_SHA2K_DAG_DIGESTS[index],
        actual_digest,
    );
    if actual_digest != CSP_SHA2K_DAG_DIGESTS[index] {
        eprintln!(
            "CSP_ADMISSION index={index} expected_names={expected_used:?} actual_names={actual_used:?}"
        );
        if let Some((node, (expected, actual))) = expected
            .arena
            .base_nodes()
            .iter()
            .zip(actual.arena.base_nodes())
            .enumerate()
            .find(|(_, (expected, actual))| expected != actual)
        {
            eprintln!(
                "CSP_ADMISSION index={index} first_base_node={node} expected={expected:?} actual={actual:?}"
            );
        }
        if let Some((node, (expected, actual))) = expected
            .arena
            .ext_nodes()
            .iter()
            .map(|node| normalized_ext_node(node, expected_parameters))
            .zip(
                actual
                    .arena
                    .ext_nodes()
                    .iter()
                    .map(|node| normalized_ext_node(node, &actual_parameters)),
            )
            .enumerate()
            .find(|(_, (expected, actual))| expected != actual)
        {
            eprintln!(
                "CSP_ADMISSION index={index} first_ext_node={node} expected={expected} actual={actual}"
            );
        }
    }
    assert_eq!(
        actual_used, expected_used,
        "component {index} parameter coverage"
    );
    assert_eq!(
        actual_digest, CSP_SHA2K_DAG_DIGESTS[index],
        "component {index} digest"
    );
}

#[test]
fn exact_sha_production_relations_match_manifest_dags() {
    let mut channel = Blake2sChannel::default();
    channel.mix_u64(0xc5a0_2ad0_1551_0a11);
    let relations = Relations::draw(&mut channel);
    let captured = capture_shape(CspShape::Sha2K);
    let expected_parameters = captured.parameter_map().expect("unique tagged parameters");
    let logs = CspShape::Sha2K.trace_logs();
    macro_rules! component {
        ($index:expr, $module:ident) => {
            check(
                $index,
                components::$module::air::Eval {
                    log_size: logs[$index],
                    relations: relations.clone(),
                },
                &captured.components[$index].dag,
                &expected_parameters,
            );
        };
    }
    component!(0, auipc);
    component!(1, base_alu_imm);
    component!(2, base_alu_reg);
    component!(3, branch_eq);
    component!(4, branch_lt);
    component!(5, div);
    component!(6, jal);
    component!(7, jalr);
    component!(8, load_store);
    component!(9, lt_imm);
    component!(10, lt_reg);
    component!(11, lui);
    component!(12, mul);
    component!(13, mulh);
    component!(14, shifts_imm);
    component!(15, shifts_reg);
    component!(16, program);
    component!(17, memory);
    component!(18, merkle);
    check(
        19,
        air::poseidon2::component::air::Eval {
            log_size: logs[19],
            relations: relations.clone(),
        },
        &captured.components[19].dag,
        &expected_parameters,
    );
    component!(20, clock_update);
    macro_rules! lookup {
        ($index:expr, $module:ident) => {
            check(
                $index,
                components::lookups::$module::air::Eval {
                    log_size: logs[$index],
                    relations: relations.clone(),
                },
                &captured.components[$index].dag,
                &expected_parameters,
            );
        };
    }
    lookup!(21, bitwise);
    lookup!(22, range_check_20);
    lookup!(23, range_check_8_11);
    lookup!(24, range_check_8_8_4);
    lookup!(25, range_check_8_8);
    lookup!(26, range_check_m31);
}
