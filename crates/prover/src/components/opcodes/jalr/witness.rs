//! Witness generation for jalr component.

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

use super::columns::JalrColumns;
use crate::{combine, write_col, write_pair};

/// Generate interaction trace for LogUp.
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

    let cols = JalrColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    let log_size = trace[0].domain.log_size();
    let mut logup_gen = LogupTraceGenerator::new(log_size);

    // Constants
    let opcode_jalr_id = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Jalr as u32));
    let zero = PackedM31::zero();
    let one = PackedM31::broadcast(BaseField::one());
    let two = PackedM31::broadcast(BaseField::from_u32_unchecked(2));

    let opcode_id_col: Vec<PackedM31> = vec![opcode_jalr_id; simd_size];
    let zero_col: Vec<PackedM31> = vec![zero; simd_size];

    // Derived columns
    let to_pc: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.to_pc_over_two[i] * two)
        .collect();
    let clk_plus_1: Vec<PackedM31> = (0..simd_size).map(|i| cols.clk[i] + one).collect();
    let clk_minus_rs1_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rs1_clk_prev[i])
        .collect();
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
    // Pack: value_0 = opcode_id + 256 * rd_addr + 8192 * rs1_addr, value_1 = imm_felt
    let pow2_8 = PackedM31::broadcast(BaseField::from_u32_unchecked(256));
    let pow2_13 = PackedM31::broadcast(BaseField::from_u32_unchecked(8192));
    let inst_value_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| opcode_jalr_id + pow2_8 * cols.rd_addr[i] + pow2_13 * cols.rs1_addr[i])
        .collect();
    let program_denom = combine!(
        relations.program_access,
        [cols.pc, &inst_value_0, cols.imm_felt]
    );

    // 2. memory_access: -enabler * (0, rs1_addr, rs1_clk_prev, rs1_prev_0..1)
    let rs1_read_denom = combine!(
        relations.memory_access,
        [
            &zero_col,
            cols.rs1_addr,
            cols.rs1_clk_prev,
            cols.rs1_prev_0,
            cols.rs1_prev_1
        ]
    );

    write_pair!(
        &neg_enabler,
        &program_denom,
        &neg_enabler,
        &rs1_read_denom,
        logup_gen
    );

    // 3. memory_access: +enabler * (0, rs1_addr, clk, rs1_next_0..1)
    let rs1_write_denom = combine!(
        relations.memory_access,
        [
            &zero_col,
            cols.rs1_addr,
            cols.clk,
            cols.rs1_next_0,
            cols.rs1_next_1
        ]
    );

    // 4. range_check_20: -1 * (clk - rs1_clk_prev)
    let rc_20_rs1_denom = combine!(relations.range_check_20, [&clk_minus_rs1_clk_prev]);

    write_pair!(
        &pos_enabler,
        &rs1_write_denom,
        &neg_enabler,
        &rc_20_rs1_denom,
        logup_gen
    );

    // 5. range_check_16: -1 * (rs1_next_0)
    let rc_16_rs1_0_denom = combine!(relations.range_check_16, [cols.rs1_next_0]);

    // 6. range_check_16: -1 * (rs1_next_1)
    let rc_16_rs1_1_denom = combine!(relations.range_check_16, [cols.rs1_next_1]);

    write_pair!(
        &neg_enabler,
        &rc_16_rs1_0_denom,
        &neg_enabler,
        &rc_16_rs1_1_denom,
        logup_gen
    );

    // 7. registers_state: -enabler * (pc, clk)
    let registers_read_denom = combine!(relations.registers_state, [cols.pc, cols.clk]);

    // 8. registers_state: +enabler * (2 * to_pc_over_two, clk + 1)
    let registers_write_denom = combine!(relations.registers_state, [&to_pc, &clk_plus_1]);

    write_pair!(
        &neg_enabler,
        &registers_read_denom,
        &pos_enabler,
        &registers_write_denom,
        logup_gen
    );

    // 9. range_check_16: -1 * (rd_next_0)
    let rc_16_rd_0_denom = combine!(relations.range_check_16, [cols.rd_next_0]);

    // 10. range_check_16: -1 * (rd_next_1)
    let rc_16_rd_1_denom = combine!(relations.range_check_16, [cols.rd_next_1]);

    write_pair!(
        &neg_enabler,
        &rc_16_rd_0_denom,
        &neg_enabler,
        &rc_16_rd_1_denom,
        logup_gen
    );

    // 11. memory_access: -enabler * (0, rd_addr, rd_clk_prev, rd_prev_0..1)
    let rd_read_denom = combine!(
        relations.memory_access,
        [
            &zero_col,
            cols.rd_addr,
            cols.rd_clk_prev,
            cols.rd_prev_0,
            cols.rd_prev_1
        ]
    );

    // 12. memory_access: +enabler * (0, rd_addr, clk, rd_next_0..1)
    let rd_write_denom = combine!(
        relations.memory_access,
        [
            &zero_col,
            cols.rd_addr,
            cols.clk,
            cols.rd_next_0,
            cols.rd_next_1
        ]
    );

    write_pair!(
        &neg_enabler,
        &rd_read_denom,
        &pos_enabler,
        &rd_write_denom,
        logup_gen
    );

    // 13. range_check_20: -1 * (clk - rd_clk_prev)
    let rc_20_rd_denom = combine!(relations.range_check_20, [&clk_minus_rd_clk_prev]);

    write_col!(&neg_enabler, &rc_20_rd_denom, logup_gen);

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

    let cols = JalrColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    // Numerator: enabler (1 for valid rows, 0 for padding)
    let enabler: Vec<PackedM31> = cols.enabler.to_vec();

    let clk_minus_rs1_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rs1_clk_prev[i])
        .collect();
    let clk_minus_rd_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rd_clk_prev[i])
        .collect();

    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rs1_clk_prev]);

    // Register range_check_16: (rs1_next_0)
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rs1_next_0]);

    // Register range_check_16: (rs1_next_1)
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rs1_next_1]);

    // Register range_check_16: (rd_next_0)
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rd_next_0]);

    // Register range_check_16: (rd_next_1)
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rd_next_1]);

    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rd_clk_prev]);
}
