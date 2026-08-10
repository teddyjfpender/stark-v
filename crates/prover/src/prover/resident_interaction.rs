//! Exact-shape host adapter for the all-ten resident interaction phase.

use stwo::core::fields::m31::BaseField;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;

use crate::components::{InteractionTraceOutput, InteractionTraceOverrides, Traces};
use crate::relations::Relations;
use crate::resident_interaction_aot_manifest::RESIDENT_PROGRAMS;
use crate::resident_interaction_aot_metal::{
    ExactResidentInputs, ExactResidentOutputs, PostSubmitError, ProgramInput,
};
use crate::resident_interaction_schema::ResidentShape;

type MainTrace = [CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>];

fn trace_log(trace: &MainTrace) -> Option<u32> {
    let domain = trace.first()?.domain;
    trace
        .iter()
        .all(|column| column.domain == domain)
        .then_some(domain.log_size())
}

fn exact_shape(traces: &Traces) -> Option<ResidentShape> {
    super::resident_interaction_shape(crate::riscv_composition_stage::trace_csp_shape(traces))
}

fn bind_sources<'a>(
    trace: &'a MainTrace,
    program: usize,
    expected_log: u32,
) -> Option<Vec<&'a [BaseField]>> {
    let manifest = RESIDENT_PROGRAMS[program];
    if trace_log(trace)? != expected_log {
        return None;
    }
    let rows = 1usize << expected_log;
    manifest
        .source_columns
        .iter()
        .map(|column| {
            let values = trace.get(*column)?.values.as_slice();
            (values.len() == rows).then_some(values)
        })
        .collect()
}

fn bound_sources<'a>(
    traces: &'a Traces,
    shape: ResidentShape,
) -> Option<[Vec<&'a [BaseField]>; 10]> {
    let logs = shape.hot_trace_logs();
    Some([
        bind_sources(&traces.base_alu_imm, 0, logs[0])?,
        bind_sources(&traces.base_alu_reg, 1, logs[1])?,
        bind_sources(&traces.branch_eq, 2, logs[2])?,
        bind_sources(&traces.branch_lt, 3, logs[3])?,
        bind_sources(&traces.load_store, 4, logs[4])?,
        bind_sources(&traces.shifts_imm, 5, logs[5])?,
        bind_sources(&traces.program, 6, logs[6])?,
        bind_sources(&traces.memory, 7, logs[7])?,
        bind_sources(&traces.merkle, 8, logs[8])?,
        bind_sources(&traces.poseidon2, 9, logs[9])?,
    ])
}

fn output(output: crate::resident_interaction_aot_metal::ProgramOutput) -> InteractionTraceOutput {
    InteractionTraceOutput {
        trace: output.trace,
        claimed_sum: output.claimed_sum,
    }
}

fn install(outputs: ExactResidentOutputs) -> InteractionTraceOverrides {
    let [
        base_alu_imm,
        base_alu_reg,
        branch_eq,
        branch_lt,
        load_store,
        shifts_imm,
        program,
        memory,
        merkle,
        poseidon2,
    ] = outputs.programs;
    InteractionTraceOverrides {
        base_alu_imm: Some(output(base_alu_imm)),
        base_alu_reg: Some(output(base_alu_reg)),
        branch_eq: Some(output(branch_eq)),
        branch_lt: Some(output(branch_lt)),
        load_store: Some(output(load_store)),
        shifts_imm: Some(output(shifts_imm)),
        program: Some(output(program)),
        memory: Some(output(memory)),
        merkle: Some(output(merkle)),
        poseidon2: Some(output(poseidon2)),
        ..InteractionTraceOverrides::default()
    }
}

pub(super) fn try_generate(
    traces: &Traces,
    relations: &Relations,
) -> Result<Option<InteractionTraceOverrides>, PostSubmitError> {
    let Some(shape) = exact_shape(traces) else {
        return Ok(None);
    };
    let Some(sources) = bound_sources(traces, shape) else {
        return Ok(None);
    };
    let logs = shape.hot_trace_logs();
    let programs = std::array::from_fn(|index| ProgramInput {
        rows: 1usize << logs[index],
        sources: &sources[index],
    });
    crate::resident_interaction_aot_metal::try_generate(ExactResidentInputs {
        shape,
        programs,
        relations,
    })
    .map(|outputs| outputs.map(install))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_order_is_the_atomic_adapter_order() {
        assert_eq!(
            RESIDENT_PROGRAMS.map(|program| program.name),
            [
                "base_alu_imm",
                "base_alu_reg",
                "branch_eq",
                "branch_lt",
                "load_store",
                "shifts_imm",
                "program",
                "memory",
                "merkle",
                "poseidon2",
            ]
        );
    }
}
