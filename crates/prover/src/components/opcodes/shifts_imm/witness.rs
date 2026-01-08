//! Witness generation for shifts_imm component.
//!
//! Updated for 2x16-bit limb representation.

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

use super::columns::ShiftsImmColumns;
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

    let cols = ShiftsImmColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    let log_size = trace[0].domain.log_size();
    let mut logup_gen = LogupTraceGenerator::new(log_size);

    // Constants
    let zero = PackedM31::zero();
    let one = PackedM31::broadcast(BaseField::one());
    let four = PackedM31::broadcast(BaseField::from_u32_unchecked(4));

    let opcode_slli = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Slli as u32));
    let opcode_srli = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Srli as u32));
    let opcode_srai = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Srai as u32));

    let zero_col: Vec<PackedM31> = vec![zero; simd_size];

    // Compute derived columns
    let enabler: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.opcode_sll_flag[i] + cols.opcode_srl_flag[i] + cols.opcode_sra_flag[i])
        .collect();

    let expected_opcode_id: Vec<PackedM31> = (0..simd_size)
        .map(|i| {
            cols.opcode_sll_flag[i] * opcode_slli
                + cols.opcode_srl_flag[i] * opcode_srli
                + cols.opcode_sra_flag[i] * opcode_srai
        })
        .collect();

    let pc_plus_4: Vec<PackedM31> = (0..simd_size).map(|i| cols.pc[i] + four).collect();
    let clk_plus_1: Vec<PackedM31> = (0..simd_size).map(|i| cols.clk[i] + one).collect();
    let clk_minus_rs1_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rs1_clk_prev[i])
        .collect();
    let clk_minus_rd_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rd_clk_prev[i])
        .collect();

    // Numerators
    let neg_enabler: Vec<PackedQM31> = enabler.iter().map(|&e| -PackedQM31::from(e)).collect();
    let pos_enabler: Vec<PackedQM31> = enabler.iter().map(|&e| PackedQM31::from(e)).collect();

    // =====================================================================
    // LogUp entries (same order as AIR)
    // =====================================================================

    // 1. program_access: -enabler * (pc, inst_value_0, inst_value_1)
    // Pack: value_0 = opcode_id + 256 * rd_addr + 8192 * rs1_addr, value_1 = imm_truncated
    let pow2_8 = PackedM31::broadcast(BaseField::from_u32_unchecked(256));
    let pow2_13 = PackedM31::broadcast(BaseField::from_u32_unchecked(8192));
    let inst_value_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| expected_opcode_id[i] + pow2_8 * cols.rd_addr[i] + pow2_13 * cols.rs1_addr[i])
        .collect();
    let program_denom = combine!(
        relations.program_access,
        [cols.pc, &inst_value_0, cols.imm_truncated]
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

    // 7. range_check_16: -1 * rd[0]
    let rc_16_0_denom = combine!(relations.range_check_16, [cols.rd_next_0]);

    // 8. range_check_16: -1 * rd[1]
    let rc_16_1_denom = combine!(relations.range_check_16, [cols.rd_next_1]);

    write_pair!(
        &neg_enabler,
        &rc_16_0_denom,
        &neg_enabler,
        &rc_16_1_denom,
        logup_gen
    );

    // 9. range_check_16: -1 * limb_carry_0
    let rc_16_carry0_denom = combine!(relations.range_check_16, [cols.limb_carry_0]);

    // 10. range_check_16: -1 * limb_carry_1
    let rc_16_carry1_denom = combine!(relations.range_check_16, [cols.limb_carry_1]);

    write_pair!(
        &neg_enabler,
        &rc_16_carry0_denom,
        &neg_enabler,
        &rc_16_carry1_denom,
        logup_gen
    );

    // 11. memory_access: -enabler * (0, rd_addr, rd_clk_prev, rd_prev_0, rd_prev_1)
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

    // 10. memory_access: +enabler * (0, rd_addr, clk, rd_next_0, rd_next_1)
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

    // 11. range_check_20: -1 * (clk - rd_clk_prev)
    let rc_20_rd_denom = combine!(relations.range_check_20, [&clk_minus_rd_clk_prev]);

    crate::write_col!(&neg_enabler, &rc_20_rd_denom, logup_gen);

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

    let cols = ShiftsImmColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    // Numerator: enabler (sum of opcode flags)
    let enabler: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.opcode_sll_flag[i] + cols.opcode_srl_flag[i] + cols.opcode_sra_flag[i])
        .collect();

    let clk_minus_rs1_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rs1_clk_prev[i])
        .collect();
    let clk_minus_rd_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rd_clk_prev[i])
        .collect();

    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rs1_clk_prev]);

    // Register range_check_16 for rd limbs (2x16-bit)
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rd_next_0]);
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rd_next_1]);

    // Register range_check_16 for limb carries
    counters
        .range_check_16
        .register_many(&enabler, &[cols.limb_carry_0]);
    counters
        .range_check_16
        .register_many(&enabler, &[cols.limb_carry_1]);

    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rd_clk_prev]);
}
