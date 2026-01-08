//! Witness generation for base_alu_reg component.
//!
//! Updated for 2x16-bit limb representation (instead of 4x8-bit).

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

use super::columns::BaseAluRegColumns;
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

    let cols = BaseAluRegColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    let log_size = trace[0].domain.log_size();
    let mut logup_gen = LogupTraceGenerator::new(log_size);

    // Constants
    let zero = PackedM31::zero();
    let one = PackedM31::broadcast(BaseField::one());
    let two = PackedM31::broadcast(BaseField::from_u32_unchecked(2));
    let four = PackedM31::broadcast(BaseField::from_u32_unchecked(4));

    let opcode_add = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Add as u32));
    let opcode_sub = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Sub as u32));
    let opcode_xor = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Xor as u32));
    let opcode_or = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Or as u32));
    let opcode_and = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::And as u32));

    let zero_col: Vec<PackedM31> = vec![zero; simd_size];

    // Compute derived columns
    let enabler: Vec<PackedM31> = (0..simd_size)
        .map(|i| {
            cols.opcode_add_flag[i]
                + cols.opcode_sub_flag[i]
                + cols.opcode_xor_flag[i]
                + cols.opcode_or_flag[i]
                + cols.opcode_and_flag[i]
        })
        .collect();

    let expected_opcode_id: Vec<PackedM31> = (0..simd_size)
        .map(|i| {
            cols.opcode_add_flag[i] * opcode_add
                + cols.opcode_sub_flag[i] * opcode_sub
                + cols.opcode_xor_flag[i] * opcode_xor
                + cols.opcode_or_flag[i] * opcode_or
                + cols.opcode_and_flag[i] * opcode_and
        })
        .collect();

    let is_bitwise: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.opcode_xor_flag[i] + cols.opcode_or_flag[i] + cols.opcode_and_flag[i])
        .collect();

    // Match preprocessed bitwise table: and=0, or=1, xor=2
    let bitwise_id: Vec<PackedM31> = (0..simd_size)
        .map(|i| two * cols.opcode_xor_flag[i] + cols.opcode_or_flag[i])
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
    let neg_enabler: Vec<PackedQM31> = enabler.iter().map(|&e| -PackedQM31::from(e)).collect();
    let pos_enabler: Vec<PackedQM31> = enabler.iter().map(|&e| PackedQM31::from(e)).collect();
    let neg_is_bitwise: Vec<PackedQM31> =
        is_bitwise.iter().map(|&b| -PackedQM31::from(b)).collect();

    // =====================================================================
    // LogUp entries (same order as AIR)
    // =====================================================================

    // 1. program_access: -enabler * (pc, inst_value_0, inst_value_1)
    // For R-type: inst_value_0 = opcode_id + 256*rd + 8192*rs1, inst_value_1 = rs2
    let pow2_8 = PackedM31::broadcast(BaseField::from_u32_unchecked(256));
    let pow2_13 = PackedM31::broadcast(BaseField::from_u32_unchecked(8192));
    let inst_value_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| expected_opcode_id[i] + pow2_8 * cols.rd_addr[i] + pow2_13 * cols.rs1_addr[i])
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

    // 10-13. bitwise: 4 lookups using 8-bit bytes
    // bitwise_0: -is_bitwise * (rs1_next_0_lo, rs2_next_0_lo, rd_next_0_lo, bitwise_id)
    let bitwise_0_denom = combine!(
        relations.bitwise,
        [
            cols.rs1_next_0_lo,
            cols.rs2_next_0_lo,
            cols.rd_next_0_lo,
            &bitwise_id
        ]
    );

    write_pair!(
        &neg_enabler,
        &rc_20_rs2_denom,
        &neg_is_bitwise,
        &bitwise_0_denom,
        logup_gen
    );

    // bitwise_1: -is_bitwise * (rs1_next_0_hi, rs2_next_0_hi, rd_next_0_hi, bitwise_id)
    let bitwise_1_denom = combine!(
        relations.bitwise,
        [
            cols.rs1_next_0_hi,
            cols.rs2_next_0_hi,
            cols.rd_next_0_hi,
            &bitwise_id
        ]
    );

    // bitwise_2: -is_bitwise * (rs1_next_1_lo, rs2_next_1_lo, rd_next_1_lo, bitwise_id)
    let bitwise_2_denom = combine!(
        relations.bitwise,
        [
            cols.rs1_next_1_lo,
            cols.rs2_next_1_lo,
            cols.rd_next_1_lo,
            &bitwise_id
        ]
    );

    write_pair!(
        &neg_is_bitwise,
        &bitwise_1_denom,
        &neg_is_bitwise,
        &bitwise_2_denom,
        logup_gen
    );

    // bitwise_3: -is_bitwise * (rs1_next_1_hi, rs2_next_1_hi, rd_next_1_hi, bitwise_id)
    let bitwise_3_denom = combine!(
        relations.bitwise,
        [
            cols.rs1_next_1_hi,
            cols.rs2_next_1_hi,
            cols.rd_next_1_hi,
            &bitwise_id
        ]
    );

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
        &neg_is_bitwise,
        &bitwise_3_denom,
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

    let cols = BaseAluRegColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    // Constants (same as gen_interaction_trace)
    let two = PackedM31::broadcast(BaseField::from_u32_unchecked(2));

    // Numerators (same as gen_interaction_trace)
    let enabler: Vec<PackedM31> = (0..simd_size)
        .map(|i| {
            cols.opcode_add_flag[i]
                + cols.opcode_sub_flag[i]
                + cols.opcode_xor_flag[i]
                + cols.opcode_or_flag[i]
                + cols.opcode_and_flag[i]
        })
        .collect();
    let is_bitwise: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.opcode_xor_flag[i] + cols.opcode_or_flag[i] + cols.opcode_and_flag[i])
        .collect();

    // Derived columns (same as gen_interaction_trace)
    let clk_minus_rs1_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rs1_clk_prev[i])
        .collect();
    let clk_minus_rs2_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rs2_clk_prev[i])
        .collect();
    let clk_minus_rd_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rd_clk_prev[i])
        .collect();

    // Match preprocessed bitwise table: and=0, or=1, xor=2
    let bitwise_id: Vec<PackedM31> = (0..simd_size)
        .map(|i| two * cols.opcode_xor_flag[i] + cols.opcode_or_flag[i])
        .collect();

    // Register range_check_20: (clk - rs1_clk_prev)
    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rs1_clk_prev]);

    // Register range_check_20: (clk - rs2_clk_prev)
    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rs2_clk_prev]);

    // Register bitwise: use byte columns from trace directly
    // The bitwise table only handles 8-bit values, so we need 4 lookups

    // Register 4 bitwise lookups using byte columns from trace
    counters
        .bitwise
        .register_many(&is_bitwise, &[cols.rs1_next_0_lo, cols.rs2_next_0_lo, cols.rd_next_0_lo, &bitwise_id]);
    counters
        .bitwise
        .register_many(&is_bitwise, &[cols.rs1_next_0_hi, cols.rs2_next_0_hi, cols.rd_next_0_hi, &bitwise_id]);
    counters
        .bitwise
        .register_many(&is_bitwise, &[cols.rs1_next_1_lo, cols.rs2_next_1_lo, cols.rd_next_1_lo, &bitwise_id]);
    counters
        .bitwise
        .register_many(&is_bitwise, &[cols.rs1_next_1_hi, cols.rs2_next_1_hi, cols.rd_next_1_hi, &bitwise_id]);

    // Register range_check_20: (clk - rd_clk_prev)
    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rd_clk_prev]);
}
