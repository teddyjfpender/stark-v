//! Witness generation for auipc component.

use num_traits::{One, Zero};
use runner::decode::Opcode;
use stwo::core::ColumnVec;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::QM31;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::m31::PackedM31;
use stwo::prover::backend::simd::qm31::PackedQM31;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;
use stwo_constraint_framework::LogupTraceGenerator;

use super::columns::AuipcColumns;
use crate::{combine, write_pair};

/// Generate interaction trace for LogUp.
///
/// Takes the trace columns (already converted from Table via into_witness).
/// Mirrors the LogUp entries from the AIR in the same order.
pub fn gen_interaction_trace(
    trace: &[CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>],
    relations: &crate::relations::Relations,
) -> (
    ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
    QM31,
) {
    if trace.is_empty() {
        return (vec![], QM31::zero());
    }

    // Get named column access
    let cols = AuipcColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    let log_size = trace[0].domain.log_size();
    let mut logup_gen = LogupTraceGenerator::new(log_size);

    // Constants
    let opcode_auipc_id = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Auipc as u32));
    let zero = PackedM31::zero();
    let one = PackedM31::broadcast(BaseField::one());
    let four = PackedM31::broadcast(BaseField::from_u32_unchecked(4));

    // Constant columns
    let opcode_id_col: Vec<PackedM31> = vec![opcode_auipc_id; simd_size];
    let zero_col: Vec<PackedM31> = vec![zero; simd_size];

    // Derived columns
    let pc_plus_4: Vec<PackedM31> = (0..simd_size).map(|i| cols.pc[i] + four).collect();
    let clk_plus_1: Vec<PackedM31> = (0..simd_size).map(|i| cols.clk[i] + one).collect();
    let clk_minus_rd_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rd_clk_prev[i])
        .collect();

    // Numerators
    let neg_enabler: Vec<PackedQM31> = (0..simd_size)
        .map(|i| -PackedQM31::from(cols.enabler[i]))
        .collect();
    let pos_enabler: Vec<PackedQM31> = (0..simd_size)
        .map(|i| PackedQM31::from(cols.enabler[i]))
        .collect();

    // =====================================================================
    // LogUp entries (same order as AIR)
    // =====================================================================

    // 1. program_access: -enabler * (pc, inst_value_0, inst_value_1)
    // Pack instruction data into 2x16-bit: value_0 = rd_addr << 8 | opcode_id, value_1 = imm low 16 bits
    let pow2_8 = PackedM31::broadcast(BaseField::from_u32_unchecked(256));
    let inst_value_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| opcode_id_col[i] + pow2_8 * cols.rd_addr[i])
        .collect();
    // imm_felt is the 20-bit immediate shifted left by 12 (U-type), pack as 2x16-bit
    let inst_value_1: Vec<PackedM31> = cols.imm_felt.iter().copied().collect();
    let program_denom = combine!(
        relations.program_access,
        [cols.pc, &inst_value_0, &inst_value_1]
    );

    // 2. registers_state: -enabler * (pc, clk)
    let registers_read_denom = combine!(relations.registers_state, [cols.pc, cols.clk]);

    // Pair 1+2
    write_pair!(
        &neg_enabler,
        &program_denom,
        &neg_enabler,
        &registers_read_denom,
        logup_gen
    );

    // 3. registers_state: +enabler * (pc+4, clk+1)
    let registers_write_denom = combine!(relations.registers_state, [&pc_plus_4, &clk_plus_1]);

    // 4. range_check_16: -enabler * (rd_next_0)
    let rc_16_denom = combine!(relations.range_check_16, [cols.rd_next_0]);

    // Pair 3+4
    write_pair!(
        &pos_enabler,
        &registers_write_denom,
        &neg_enabler,
        &rc_16_denom,
        logup_gen
    );

    // 5. range_check_m31: -enabler * (rd_next_1) - checks high limb < 2^15 for M31 validity
    let rc_m31_denom = combine!(relations.range_check_m31, [cols.rd_next_1]);

    // 6. memory_access: -enabler * (0, rd_addr, rd_clk_prev, rd_prev_0, rd_prev_1)
    let mem_read_denom = combine!(
        relations.memory_access,
        [
            &zero_col,
            cols.rd_addr,
            cols.rd_clk_prev,
            cols.rd_prev_0,
            cols.rd_prev_1
        ]
    );

    // Pair 5+6: -enabler and -enabler
    write_pair!(
        &neg_enabler,
        &rc_m31_denom,
        &neg_enabler,
        &mem_read_denom,
        logup_gen
    );

    // 7. memory_access: +enabler * (0, rd_addr, clk, rd_next_0, rd_next_1)
    let mem_write_denom = combine!(
        relations.memory_access,
        [
            &zero_col,
            cols.rd_addr,
            cols.clk,
            cols.rd_next_0,
            cols.rd_next_1
        ]
    );

    // 8. range_check_20: -enabler * (clk - rd_clk_prev)
    let rc_20_denom = combine!(relations.range_check_20, [&clk_minus_rd_clk_prev]);

    // Pair 7+8
    write_pair!(
        &pos_enabler,
        &mem_write_denom,
        &neg_enabler,
        &rc_20_denom,
        logup_gen
    );

    logup_gen.finalize_last()
}

/// Register multiplicities for preprocessed lookups.
/// Uses the same column access pattern as gen_interaction_trace.
pub fn register_multiplicities(
    trace: &[CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>],
    counters: &mut crate::relations::Counters,
) {
    if trace.is_empty() {
        return;
    }

    let cols = AuipcColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    // Numerator: enabler (1 for valid rows, 0 for padding)
    let enabler: Vec<PackedM31> = cols.enabler.to_vec();

    // Derived columns (same as gen_interaction_trace)
    let clk_minus_rd_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rd_clk_prev[i])
        .collect();

    // Register range_check_16: (rd_next_0)
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rd_next_0]);

    // Register range_check_m31: (rd_next_1) - checks high limb < 2^15
    counters
        .range_check_m31
        .register_many(&enabler, &[cols.rd_next_1]);

    // Register range_check_20: (clk - rd_clk_prev)
    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rd_clk_prev]);
}
