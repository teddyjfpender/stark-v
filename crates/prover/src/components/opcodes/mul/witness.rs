//! Witness generation for mul component.
//!
//! 2x16-bit limb migration: uses 2 limbs instead of 4 for register values.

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

use super::columns::MulColumns;
use crate::{combine, write_pair};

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

    let cols = MulColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    let log_size = trace[0].domain.log_size();
    let mut logup_gen = LogupTraceGenerator::new(log_size);

    // Constants
    let zero = PackedM31::zero();
    let one = PackedM31::broadcast(BaseField::one());
    let four = PackedM31::broadcast(BaseField::from_u32_unchecked(4));
    let inv_two_pow_16 = PackedM31::broadcast(BaseField::from_u32_unchecked(1 << 16).inverse());

    let opcode_mul_id = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Mul as u32));

    let zero_col: Vec<PackedM31> = vec![zero; simd_size];
    let opcode_id_col: Vec<PackedM31> = vec![opcode_mul_id; simd_size];

    // Compute carries for 2x16-bit limb multiplication (same as AIR)
    let carry_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| (cols.rs1_next_0[i] * cols.rs2_next_0[i] - cols.rd_next_0[i]) * inv_two_pow_16)
        .collect();

    let carry_1: Vec<PackedM31> = (0..simd_size)
        .map(|i| {
            let limb_sum = carry_0[i]
                + cols.rs1_next_0[i] * cols.rs2_next_1[i]
                + cols.rs1_next_1[i] * cols.rs2_next_0[i];
            (limb_sum - cols.rd_next_1[i]) * inv_two_pow_16
        })
        .collect();

    let pc_plus_4: Vec<PackedM31> = (0..simd_size).map(|i| cols.pc[i] + four).collect();
    let clk_plus_1: Vec<PackedM31> = (0..simd_size).map(|i| cols.clk[i] + one).collect();
    let clk_minus_rs1_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rs1_clk_prev[i])
        .collect();
    let clk_minus_rs2_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rs2_clk_prev[i])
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
    // Pack: value_0 = opcode_id + 256 * rd_addr + 8192 * rs1_addr, value_1 = rs2_addr
    let pow2_8 = PackedM31::broadcast(BaseField::from_u32_unchecked(256));
    let pow2_13 = PackedM31::broadcast(BaseField::from_u32_unchecked(8192));
    let inst_value_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| opcode_mul_id + pow2_8 * cols.rd_addr[i] + pow2_13 * cols.rs1_addr[i])
        .collect();
    let program_denom = combine!(
        relations.program_access,
        [cols.pc, &inst_value_0, cols.rs2_addr]
    );

    // 2. registers_state: -enabler * (pc, clk)
    let registers_read_denom = combine!(relations.registers_state, [cols.pc, cols.clk]);

    write_pair!(
        &neg_enabler,
        &program_denom,
        &neg_enabler,
        &registers_read_denom,
        logup_gen
    );

    // 3. registers_state: +enabler * (pc + 4, clk + 1)
    let registers_write_denom = combine!(relations.registers_state, [&pc_plus_4, &clk_plus_1]);

    // 4. memory_access: -enabler * (0, rs1_addr, rs1_clk_prev, rs1_prev_0, rs1_prev_1)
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
        &pos_enabler,
        &registers_write_denom,
        &neg_enabler,
        &rs1_read_denom,
        logup_gen
    );

    // 5. memory_access: +enabler * (0, rs1_addr, clk, rs1_next_0, rs1_next_1)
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

    // 6. range_check_20: -1 * (clk - rs1_clk_prev)
    let rc_20_rs1_denom = combine!(relations.range_check_20, [&clk_minus_rs1_clk_prev]);

    write_pair!(
        &pos_enabler,
        &rs1_write_denom,
        &neg_enabler,
        &rc_20_rs1_denom,
        logup_gen
    );

    // 7. memory_access: -enabler * (0, rs2_addr, rs2_clk_prev, rs2_prev_0, rs2_prev_1)
    let rs2_read_denom = combine!(
        relations.memory_access,
        [
            &zero_col,
            cols.rs2_addr,
            cols.rs2_clk_prev,
            cols.rs2_prev_0,
            cols.rs2_prev_1
        ]
    );

    // 8. memory_access: +enabler * (0, rs2_addr, clk, rs2_next_0, rs2_next_1)
    let rs2_write_denom = combine!(
        relations.memory_access,
        [
            &zero_col,
            cols.rs2_addr,
            cols.clk,
            cols.rs2_next_0,
            cols.rs2_next_1
        ]
    );

    write_pair!(
        &neg_enabler,
        &rs2_read_denom,
        &pos_enabler,
        &rs2_write_denom,
        logup_gen
    );

    // 9. range_check_20: -1 * (clk - rs2_clk_prev)
    let rc_20_rs2_denom = combine!(relations.range_check_20, [&clk_minus_rs2_clk_prev]);

    // 10. range_check_16: -1 * carry[0]
    let rc_16_carry_0_denom = combine!(relations.range_check_16, [&carry_0]);

    write_pair!(
        &neg_enabler,
        &rc_20_rs2_denom,
        &neg_enabler,
        &rc_16_carry_0_denom,
        logup_gen
    );

    // 11. range_check_16: -1 * carry[1]
    let rc_16_carry_1_denom = combine!(relations.range_check_16, [&carry_1]);

    // 12. range_check_16: -1 * rd[0]
    let rc_16_rd_0_denom = combine!(relations.range_check_16, [cols.rd_next_0]);

    write_pair!(
        &neg_enabler,
        &rc_16_carry_1_denom,
        &neg_enabler,
        &rc_16_rd_0_denom,
        logup_gen
    );

    // 13. range_check_16: -1 * rd[1]
    let rc_16_rd_1_denom = combine!(relations.range_check_16, [cols.rd_next_1]);

    // 14. memory_access: -enabler * (0, rd_addr, rd_clk_prev, rd_prev_0, rd_prev_1)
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

    write_pair!(
        &neg_enabler,
        &rc_16_rd_1_denom,
        &neg_enabler,
        &rd_read_denom,
        logup_gen
    );

    // 15. memory_access: +enabler * (0, rd_addr, clk, rd_next_0, rd_next_1)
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

    // 16. range_check_20: -1 * (clk - rd_clk_prev)
    let rc_20_rd_denom = combine!(relations.range_check_20, [&clk_minus_rd_clk_prev]);

    write_pair!(
        &pos_enabler,
        &rd_write_denom,
        &neg_enabler,
        &rc_20_rd_denom,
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

    let cols = MulColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    let inv_two_pow_16 = PackedM31::broadcast(BaseField::from_u32_unchecked(1 << 16).inverse());

    // Numerator: enabler (from column)
    let enabler: Vec<PackedM31> = cols.enabler.to_vec();

    // Clock differences
    let clk_minus_rs1_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rs1_clk_prev[i])
        .collect();
    let clk_minus_rs2_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rs2_clk_prev[i])
        .collect();
    let clk_minus_rd_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rd_clk_prev[i])
        .collect();

    // Compute carries (same as gen_interaction_trace)
    let carry_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| (cols.rs1_next_0[i] * cols.rs2_next_0[i] - cols.rd_next_0[i]) * inv_two_pow_16)
        .collect();

    let carry_1: Vec<PackedM31> = (0..simd_size)
        .map(|i| {
            let limb_sum = carry_0[i]
                + cols.rs1_next_0[i] * cols.rs2_next_1[i]
                + cols.rs1_next_1[i] * cols.rs2_next_0[i];
            (limb_sum - cols.rd_next_1[i]) * inv_two_pow_16
        })
        .collect();

    // Register range_check_20 for clock diffs
    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rs1_clk_prev]);
    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rs2_clk_prev]);

    // Register range_check_16 for carries
    counters
        .range_check_16
        .register_many(&enabler, &[&carry_0]);
    counters
        .range_check_16
        .register_many(&enabler, &[&carry_1]);

    // Register range_check_16 for rd limbs
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rd_next_0]);
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rd_next_1]);

    // Register range_check_20 for rd clock diff
    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rd_clk_prev]);
}
