//! Witness generation for base_alu_imm component.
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

use super::columns::BaseAluImmColumns;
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

    let cols = BaseAluImmColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    let log_size = trace[0].domain.log_size();
    let mut logup_gen = LogupTraceGenerator::new(log_size);

    // Constants
    let zero = PackedM31::zero();
    let one = PackedM31::broadcast(BaseField::one());
    let two = PackedM31::broadcast(BaseField::from_u32_unchecked(2));
    let four = PackedM31::broadcast(BaseField::from_u32_unchecked(4));
    let pow2_8 = PackedM31::broadcast(BaseField::from_u32_unchecked(256));
    let pow2_11 = PackedM31::broadcast(BaseField::from_u32_unchecked(2048));

    let opcode_addi = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Addi as u32));
    let opcode_xori = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Xori as u32));
    let opcode_ori = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Ori as u32));
    let opcode_andi = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Andi as u32));

    // Sign extension masks for 2x16-bit limbs
    let sext_mask_0 = PackedM31::broadcast(BaseField::from_u32_unchecked((1 << 5) - 1)); // 0x1F for bits 11-15
    let sext_mask_1 = PackedM31::broadcast(BaseField::from_u32_unchecked((1 << 16) - 1)); // 0xFFFF

    let zero_col: Vec<PackedM31> = vec![zero; simd_size];

    // Compute derived columns
    let enabler: Vec<PackedM31> = (0..simd_size)
        .map(|i| {
            cols.opcode_add_flag[i]
                + cols.opcode_xor_flag[i]
                + cols.opcode_or_flag[i]
                + cols.opcode_and_flag[i]
        })
        .collect();

    let expected_opcode_id: Vec<PackedM31> = (0..simd_size)
        .map(|i| {
            cols.opcode_add_flag[i] * opcode_addi
                + cols.opcode_xor_flag[i] * opcode_xori
                + cols.opcode_or_flag[i] * opcode_ori
                + cols.opcode_and_flag[i] * opcode_andi
        })
        .collect();

    let imm: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.imm_0[i] + pow2_8 * cols.imm_1[i] + pow2_11 * cols.imm_msb[i])
        .collect();

    // Sign-extended immediate as 2x16-bit limbs
    let sext_imm_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.imm_0[i] + pow2_8 * cols.imm_1[i] + pow2_11 * sext_mask_0 * cols.imm_msb[i])
        .collect();
    let sext_imm_1: Vec<PackedM31> = (0..simd_size)
        .map(|i| sext_mask_1 * cols.imm_msb[i])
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
    // For I-type: inst_value_0 = opcode_id + 256*rd + 8192*rs1, inst_value_1 = imm
    let pow2_13 = PackedM31::broadcast(BaseField::from_u32_unchecked(8192));
    let inst_value_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| expected_opcode_id[i] + pow2_8 * cols.rd_addr[i] + pow2_13 * cols.rs1_addr[i])
        .collect();
    let program_denom = combine!(
        relations.program_access,
        [cols.pc, &inst_value_0, &imm]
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

    // Compute sign-extended immediate bytes for bitwise lookups
    // sext_imm_0_lo = imm_0 (8 bits)
    // sext_imm_0_hi = imm_1 + imm_msb * 248
    // sext_imm_1_lo = imm_msb * 255
    // sext_imm_1_hi = imm_msb * 255
    let imm_msb_248 = PackedM31::broadcast(BaseField::from_u32_unchecked(248));
    let imm_msb_255 = PackedM31::broadcast(BaseField::from_u32_unchecked(255));
    let sext_imm_0_lo: Vec<PackedM31> = cols.imm_0.to_vec();
    let sext_imm_0_hi: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.imm_1[i] + imm_msb_248 * cols.imm_msb[i])
        .collect();
    let sext_imm_1_lo: Vec<PackedM31> = (0..simd_size)
        .map(|i| imm_msb_255 * cols.imm_msb[i])
        .collect();
    let sext_imm_1_hi: Vec<PackedM31> = (0..simd_size)
        .map(|i| imm_msb_255 * cols.imm_msb[i])
        .collect();

    // 7-10. bitwise: 4 lookups using 8-bit bytes
    // bitwise_0: -is_bitwise * (rs1_next_0_lo, sext_imm_0_lo, rd_next_0_lo, bitwise_id)
    let bitwise_0_denom = combine!(
        relations.bitwise,
        [cols.rs1_next_0_lo, &sext_imm_0_lo, cols.rd_next_0_lo, &bitwise_id]
    );

    // bitwise_1: -is_bitwise * (rs1_next_0_hi, sext_imm_0_hi, rd_next_0_hi, bitwise_id)
    let bitwise_1_denom = combine!(
        relations.bitwise,
        [cols.rs1_next_0_hi, &sext_imm_0_hi, cols.rd_next_0_hi, &bitwise_id]
    );

    write_pair!(
        &neg_is_bitwise,
        &bitwise_0_denom,
        &neg_is_bitwise,
        &bitwise_1_denom,
        logup_gen
    );

    // bitwise_2: -is_bitwise * (rs1_next_1_lo, sext_imm_1_lo, rd_next_1_lo, bitwise_id)
    let bitwise_2_denom = combine!(
        relations.bitwise,
        [cols.rs1_next_1_lo, &sext_imm_1_lo, cols.rd_next_1_lo, &bitwise_id]
    );

    // bitwise_3: -is_bitwise * (rs1_next_1_hi, sext_imm_1_hi, rd_next_1_hi, bitwise_id)
    let bitwise_3_denom = combine!(
        relations.bitwise,
        [cols.rs1_next_1_hi, &sext_imm_1_hi, cols.rd_next_1_hi, &bitwise_id]
    );

    write_pair!(
        &neg_is_bitwise,
        &bitwise_2_denom,
        &neg_is_bitwise,
        &bitwise_3_denom,
        logup_gen
    );

    // 9. range_check_16: -enabler * rd_next_0
    let rc_16_0_denom = combine!(relations.range_check_16, [cols.rd_next_0]);

    // 10. range_check_16: -enabler * rd_next_1
    let rc_16_1_denom = combine!(relations.range_check_16, [cols.rd_next_1]);

    write_pair!(
        &neg_enabler,
        &rc_16_0_denom,
        &neg_enabler,
        &rc_16_1_denom,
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

    // 12. memory_access: +enabler * (0, rd_addr, clk, rd_next_0, rd_next_1)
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

    // Write single entry (use write_col! or handle specially)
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

    let cols = BaseAluImmColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    // Constants (same as gen_interaction_trace)
    let pow2_8 = PackedM31::broadcast(BaseField::from_u32_unchecked(256));
    let pow2_11 = PackedM31::broadcast(BaseField::from_u32_unchecked(2048));
    let two = PackedM31::broadcast(BaseField::from_u32_unchecked(2));
    let sext_mask_0 = PackedM31::broadcast(BaseField::from_u32_unchecked((1 << 5) - 1));
    let sext_mask_1 = PackedM31::broadcast(BaseField::from_u32_unchecked((1 << 16) - 1));

    // Numerators (same as gen_interaction_trace)
    let enabler: Vec<PackedM31> = (0..simd_size)
        .map(|i| {
            cols.opcode_add_flag[i]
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
    let clk_minus_rd_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rd_clk_prev[i])
        .collect();

    // Sign-extended immediate as 2x16-bit limbs
    let sext_imm_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.imm_0[i] + pow2_8 * cols.imm_1[i] + pow2_11 * sext_mask_0 * cols.imm_msb[i])
        .collect();
    let sext_imm_1: Vec<PackedM31> = (0..simd_size)
        .map(|i| sext_mask_1 * cols.imm_msb[i])
        .collect();

    // Match preprocessed bitwise table: and=0, or=1, xor=2
    let bitwise_id: Vec<PackedM31> = (0..simd_size)
        .map(|i| two * cols.opcode_xor_flag[i] + cols.opcode_or_flag[i])
        .collect();

    // Register range_check_20: (clk - rs1_clk_prev)
    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rs1_clk_prev]);

    // Register bitwise: use byte columns from trace directly
    // The bitwise table only handles 8-bit values, so we need 4 lookups

    // Helper to extract bytes from PackedM31 for immediate (not in trace)
    let extract_lo = |v: &PackedM31| {
        let arr = v.to_array();
        PackedM31::from_array(std::array::from_fn(|i| {
            BaseField::from_u32_unchecked(arr[i].0 & 0xFF)
        }))
    };
    let extract_hi = |v: &PackedM31| {
        let arr = v.to_array();
        PackedM31::from_array(std::array::from_fn(|i| {
            BaseField::from_u32_unchecked((arr[i].0 >> 8) & 0xFF)
        }))
    };

    // Decompose sign-extended immediate (not from trace)
    let imm_0_lo: Vec<PackedM31> = sext_imm_0.iter().map(|v| extract_lo(v)).collect();
    let imm_0_hi: Vec<PackedM31> = sext_imm_0.iter().map(|v| extract_hi(v)).collect();
    let imm_1_lo: Vec<PackedM31> = sext_imm_1.iter().map(|v| extract_lo(v)).collect();
    let imm_1_hi: Vec<PackedM31> = sext_imm_1.iter().map(|v| extract_hi(v)).collect();

    // Register 4 bitwise lookups using byte columns from trace
    counters
        .bitwise
        .register_many(&is_bitwise, &[cols.rs1_next_0_lo, &imm_0_lo, cols.rd_next_0_lo, &bitwise_id]);
    counters
        .bitwise
        .register_many(&is_bitwise, &[cols.rs1_next_0_hi, &imm_0_hi, cols.rd_next_0_hi, &bitwise_id]);
    counters
        .bitwise
        .register_many(&is_bitwise, &[cols.rs1_next_1_lo, &imm_1_lo, cols.rd_next_1_lo, &bitwise_id]);
    counters
        .bitwise
        .register_many(&is_bitwise, &[cols.rs1_next_1_hi, &imm_1_hi, cols.rd_next_1_hi, &bitwise_id]);

    // Register range_check_16: rd_next_0 and rd_next_1
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rd_next_0]);
    counters
        .range_check_16
        .register_many(&enabler, &[cols.rd_next_1]);

    // Register range_check_20: (clk - rd_clk_prev)
    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rd_clk_prev]);
}
