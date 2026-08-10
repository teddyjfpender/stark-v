//! Exact admission for the reviewed SHA/Keccak full-shape composition kernels.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use stwo::prover::EvaluationMode;
use stwo::prover::backend::CpuBackend;
use stwo::prover::composition_stage::CompositionPolynomialStageInputs;
use stwo_constraint_framework::{FrameworkComponent, FrameworkEval, RelationParameterEvaluator};

use super::bindings::component_source_layout;
use crate::aot_dag::DagEvaluator;
use crate::components::{Components, Traces};
use crate::composition_csp_aot_manifest::{
    CSP_KECCAK2K_DAG_DIGESTS, CSP_KECCAK2K_TRACE_LOGS, CSP_SHA2K_DAG_DIGESTS, CSP_SHA2K_TRACE_LOGS,
};
use crate::composition_csp_aot_schema::CspShape;
pub(crate) use crate::composition_schedule::{
    COMPONENT_COUNT, CONSTRAINT_COUNTS, TOTAL_CONSTRAINTS,
};

pub(crate) fn admitted_shape(
    components: &Components,
    inputs: &CompositionPolynomialStageInputs<'_, '_, '_, CpuBackend>,
) -> Option<CspShape> {
    (common_shape(components, inputs) && inputs.composition_log_degree_bound == 21)
        .then(|| csp_shape(components))
        .flatten()
}

fn common_shape(
    components: &Components,
    inputs: &CompositionPolynomialStageInputs<'_, '_, '_, CpuBackend>,
) -> bool {
    if inputs.total_constraints != TOTAL_CONSTRAINTS
        || inputs.log_blowup_factor != 1
        || !matches!(
            inputs.evaluation_mode,
            EvaluationMode::SubDomain { log_expansion: 0 }
        )
        || inputs.component_provers.components.len() != COMPONENT_COUNT
    {
        return false;
    }
    let generated = components.cpu_provers();
    let canonical: [&dyn stwo::prover::ComponentProver<CpuBackend>; COMPONENT_COUNT] = [
        &components.auipc,
        &components.base_alu_imm,
        &components.base_alu_reg,
        &components.branch_eq,
        &components.branch_lt,
        &components.div,
        &components.jal,
        &components.jalr,
        &components.load_store,
        &components.lt_imm,
        &components.lt_reg,
        &components.lui,
        &components.mul,
        &components.mulh,
        &components.shifts_imm,
        &components.shifts_reg,
        &components.program,
        &components.memory,
        &components.merkle,
        &components.poseidon2,
        &components.clock_update,
        &components.bitwise,
        &components.range_check_20,
        &components.range_check_8_11,
        &components.range_check_8_8_4,
        &components.range_check_8_8,
        &components.range_check_m31,
    ];
    if generated.len() != COMPONENT_COUNT {
        return false;
    }
    canonical
        .iter()
        .zip(&generated)
        .zip(&inputs.component_provers.components)
        .zip(CONSTRAINT_COUNTS)
        .all(|(((&canonical, &generated), &actual), count)| {
            let canonical_ptr =
                canonical as *const dyn stwo::prover::ComponentProver<CpuBackend> as *const ();
            let generated_ptr =
                generated as *const dyn stwo::prover::ComponentProver<CpuBackend> as *const ();
            let actual_ptr =
                actual as *const dyn stwo::prover::ComponentProver<CpuBackend> as *const ();
            canonical_ptr == generated_ptr
                && canonical_ptr == actual_ptr
                && actual.n_constraints() == count
        })
}

fn component_logs(components: &Components) -> [u32; COMPONENT_COUNT] {
    [
        components.auipc.log_size(),
        components.base_alu_imm.log_size(),
        components.base_alu_reg.log_size(),
        components.branch_eq.log_size(),
        components.branch_lt.log_size(),
        components.div.log_size(),
        components.jal.log_size(),
        components.jalr.log_size(),
        components.load_store.log_size(),
        components.lt_imm.log_size(),
        components.lt_reg.log_size(),
        components.lui.log_size(),
        components.mul.log_size(),
        components.mulh.log_size(),
        components.shifts_imm.log_size(),
        components.shifts_reg.log_size(),
        components.program.log_size(),
        components.memory.log_size(),
        components.merkle.log_size(),
        components.poseidon2.log_size(),
        components.clock_update.log_size(),
        components.bitwise.log_size(),
        components.range_check_20.log_size(),
        components.range_check_8_11.log_size(),
        components.range_check_8_8_4.log_size(),
        components.range_check_8_8.log_size(),
        components.range_check_m31.log_size(),
    ]
}

fn formal_parameter_map<E: FrameworkEval>(
    component: &FrameworkComponent<E>,
) -> Option<BTreeMap<[u32; 4], String>> {
    let mut result = BTreeMap::new();
    for (relation, parameters) in component
        .evaluate(RelationParameterEvaluator::new())
        .into_parameters()
    {
        for (index, alpha) in parameters.alphas.into_iter().enumerate() {
            let words = alpha.to_m31_array().map(|value| value.0);
            if index == 0 {
                if words != [1, 0, 0, 0] {
                    return None;
                }
                continue;
            }
            result
                .insert(words, format!("{relation}_alpha{index}"))
                .is_none()
                .then_some(())?;
        }
        let words = parameters.z.to_m31_array().map(|value| value.0);
        result
            .insert(words, format!("{relation}_z"))
            .is_none()
            .then_some(())?;
    }
    Some(result)
}

fn component_dag_digest<E: FrameworkEval>(component: &FrameworkComponent<E>) -> Option<[u32; 8]> {
    component_source_layout(component)?;
    let parameters = formal_parameter_map(component)?;
    Some(
        component
            .evaluate(DagEvaluator::new_with_secure_parameters(parameters.clone()))
            .finish()
            .normalized_digest(&parameters),
    )
}

fn live_dags_match(components: &Components, expected: &[[u32; 8]; COMPONENT_COUNT]) -> bool {
    macro_rules! digest {
        ($field:ident) => {
            component_dag_digest(&components.$field)
        };
    }
    let actual = [
        digest!(auipc),
        digest!(base_alu_imm),
        digest!(base_alu_reg),
        digest!(branch_eq),
        digest!(branch_lt),
        digest!(div),
        digest!(jal),
        digest!(jalr),
        digest!(load_store),
        digest!(lt_imm),
        digest!(lt_reg),
        digest!(lui),
        digest!(mul),
        digest!(mulh),
        digest!(shifts_imm),
        digest!(shifts_reg),
        digest!(program),
        digest!(memory),
        digest!(merkle),
        digest!(poseidon2),
        digest!(clock_update),
        digest!(bitwise),
        digest!(range_check_20),
        digest!(range_check_8_11),
        digest!(range_check_8_8_4),
        digest!(range_check_8_8),
        digest!(range_check_m31),
    ];
    actual
        .into_iter()
        .zip(expected)
        .all(|(actual, expected)| actual == Some(*expected))
}

fn csp_shape(components: &Components) -> Option<CspShape> {
    static SHA_DAGS: OnceLock<bool> = OnceLock::new();
    static KECCAK_DAGS: OnceLock<bool> = OnceLock::new();
    let logs = component_logs(components);
    if logs == CSP_SHA2K_TRACE_LOGS
        && *SHA_DAGS.get_or_init(|| live_dags_match(components, &CSP_SHA2K_DAG_DIGESTS))
    {
        return Some(CspShape::Sha2K);
    }
    if logs == CSP_KECCAK2K_TRACE_LOGS
        && *KECCAK_DAGS.get_or_init(|| live_dags_match(components, &CSP_KECCAK2K_DAG_DIGESTS))
    {
        return Some(CspShape::Keccak2K);
    }
    None
}

pub(crate) fn trace_csp_shape(traces: &Traces) -> Option<CspShape> {
    let tables = [
        traces.auipc.as_slice(),
        traces.base_alu_imm.as_slice(),
        traces.base_alu_reg.as_slice(),
        traces.branch_eq.as_slice(),
        traces.branch_lt.as_slice(),
        traces.div.as_slice(),
        traces.jal.as_slice(),
        traces.jalr.as_slice(),
        traces.load_store.as_slice(),
        traces.lt_imm.as_slice(),
        traces.lt_reg.as_slice(),
        traces.lui.as_slice(),
        traces.mul.as_slice(),
        traces.mulh.as_slice(),
        traces.shifts_imm.as_slice(),
        traces.shifts_reg.as_slice(),
        traces.program.as_slice(),
        traces.memory.as_slice(),
        traces.merkle.as_slice(),
        traces.poseidon2.as_slice(),
        traces.clock_update.as_slice(),
        traces.bitwise.as_slice(),
        traces.range_check_20.as_slice(),
        traces.range_check_8_11.as_slice(),
        traces.range_check_8_8_4.as_slice(),
        traces.range_check_8_8.as_slice(),
        traces.range_check_m31.as_slice(),
    ];
    let mut logs = [0; COMPONENT_COUNT];
    for (index, table) in tables.into_iter().enumerate() {
        let first = table.first()?;
        let log = first.domain.log_size();
        if !table.iter().all(|column| column.domain.log_size() == log) {
            return None;
        }
        logs[index] = log;
    }
    CspShape::from_trace_logs(&logs)
}

#[cfg(test)]
#[path = "admission/diagnostic.rs"]
mod diagnostic;
