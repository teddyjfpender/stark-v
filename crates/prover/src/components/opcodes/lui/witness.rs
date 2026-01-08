//! Witness generation for lui component.

use num_traits::One;
use num_traits::Zero;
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

use super::columns::LuiColumns;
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

    // Get named column access - use .data to access the underlying Vec<PackedM31>
    let cols = LuiColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    let log_size = trace[0].domain.log_size();
    let mut logup_gen = LogupTraceGenerator::new(log_size);

    // Constants as column vectors
    let opcode_lui_id = PackedM31::broadcast(BaseField::from_u32_unchecked(Opcode::Lui as u32));
    let zero = PackedM31::zero();
    let one = PackedM31::one();
    let four = PackedM31::broadcast(BaseField::from_u32_unchecked(4));
    let pow2_4 = PackedM31::broadcast(BaseField::from_u32_unchecked(16));
    let pow2_8 = PackedM31::broadcast(BaseField::from_u32_unchecked(256));
    let pow2_12 = PackedM31::broadcast(BaseField::from_u32_unchecked(4096));

    // Create constant columns
    let opcode_lui_id_col: Vec<PackedM31> = vec![opcode_lui_id; simd_size];
    let zero_col: Vec<PackedM31> = vec![zero; simd_size];

    // Compute derived columns
    // imm = imm_0 + 2^4 * imm_1 + 2^12 * imm_2
    let imm: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.imm_0[i] + cols.imm_1[i] * pow2_4 + cols.imm_2[i] * pow2_12)
        .collect();

    // pc + 4
    let pc_plus_4: Vec<PackedM31> = (0..simd_size).map(|i| cols.pc[i] + four).collect();

    // clk + 1
    let clk_plus_1: Vec<PackedM31> = (0..simd_size).map(|i| cols.clk[i] + one).collect();

    // rd value in 2x16-bit limbs:
    // LUI writes imm << 12 to rd
    // limb_0 (bits 0-15) = imm_0 << 12
    // limb_1 (bits 16-31) = imm_1 + imm_2 << 8
    let rd_limb_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.imm_0[i] * pow2_12)
        .collect();
    let rd_limb_1: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.imm_1[i] + cols.imm_2[i] * pow2_8)
        .collect();

    // clk - rd_clk_prev (for range check)
    let clk_minus_rd_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rd_clk_prev[i])
        .collect();

    // Compute numerators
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
    // Pack: value_0 = opcode_id + 256 * rd_addr, value_1 = imm
    let inst_value_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| opcode_lui_id + pow2_8 * cols.rd_addr[i])
        .collect();
    let program_denom = combine!(
        relations.program_access,
        [cols.pc, &inst_value_0, &imm]
    );

    // 2. registers_state: -enabler * (pc, clk)
    let registers_read_denom = combine!(relations.registers_state, [cols.pc, cols.clk]);

    // Pair 1+2: both have -enabler numerator
    write_pair!(
        &neg_enabler,
        &program_denom,
        &neg_enabler,
        &registers_read_denom,
        logup_gen
    );

    // 3. registers_state: +enabler * (pc+4, clk+1)
    let registers_write_denom = combine!(relations.registers_state, [&pc_plus_4, &clk_plus_1]);

    // 4. range_check_16: -enabler * (rd_limb_0)
    let rc_16_limb_0_denom = combine!(relations.range_check_16, [&rd_limb_0]);

    // Pair 3+4: +enabler and -enabler
    write_pair!(
        &pos_enabler,
        &registers_write_denom,
        &neg_enabler,
        &rc_16_limb_0_denom,
        logup_gen
    );

    // 5. range_check_16: -enabler * (rd_limb_1)
    let rc_16_limb_1_denom = combine!(relations.range_check_16, [&rd_limb_1]);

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
        &rc_16_limb_1_denom,
        &neg_enabler,
        &mem_read_denom,
        logup_gen
    );

    // 7. memory_access: +enabler * (0, rd_addr, clk, rd_limb_0, rd_limb_1)
    let mem_write_denom = combine!(
        relations.memory_access,
        [
            &zero_col,
            cols.rd_addr,
            cols.clk,
            &rd_limb_0,
            &rd_limb_1
        ]
    );

    // 8. range_check_20: -enabler * (clk - rd_clk_prev)
    let rc_20_denom = combine!(relations.range_check_20, [&clk_minus_rd_clk_prev]);

    // Pair 7+8: +enabler and -enabler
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

    let cols = LuiColumns::from_iter(trace.iter().map(|eval| &eval.values.data));
    let simd_size = cols.clk.len();

    // Numerator: enabler (1 for valid rows, 0 for padding)
    let enabler: Vec<PackedM31> = cols.enabler.to_vec();

    // Derived columns (same as gen_interaction_trace)
    let pow2_8 = PackedM31::broadcast(BaseField::from_u32_unchecked(256));
    let pow2_12 = PackedM31::broadcast(BaseField::from_u32_unchecked(4096));

    // rd value in 2x16-bit limbs
    let rd_limb_0: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.imm_0[i] * pow2_12)
        .collect();
    let rd_limb_1: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.imm_1[i] + cols.imm_2[i] * pow2_8)
        .collect();

    let clk_minus_rd_clk_prev: Vec<PackedM31> = (0..simd_size)
        .map(|i| cols.clk[i] - cols.rd_clk_prev[i])
        .collect();

    // Register range_check_16: (rd_limb_0)
    counters
        .range_check_16
        .register_many(&enabler, &[&rd_limb_0]);

    // Register range_check_16: (rd_limb_1)
    counters
        .range_check_16
        .register_many(&enabler, &[&rd_limb_1]);

    // Register range_check_20: (clk - rd_clk_prev)
    counters
        .range_check_20
        .register_many(&enabler, &[&clk_minus_rd_clk_prev]);
}
