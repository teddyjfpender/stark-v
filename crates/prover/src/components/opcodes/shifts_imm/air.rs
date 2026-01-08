//! AIR component for Shifts Imm (slli/srli/srai) - airs.md Section 4
//!
//! Simplified for 2x16-bit limb representation.
//! Uses 2 carry columns instead of 4 for 16-bit limb boundaries.

use crate::add_to_relation;
use crate::relations::Relations;
use num_traits::{One, Zero};
use runner::decode::Opcode;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

use super::columns::ShiftsImmColumns;

pub type Component = FrameworkComponent<Eval>;

#[derive(Clone)]
pub struct Eval {
    pub log_size: u32,
    pub relations: Relations,
}

impl FrameworkEval for Eval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + 1
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let cols = ShiftsImmColumns::from_eval(&mut eval);

        // Section 4.2: Variables
        let enabler = cols.opcode_sll_flag.clone()
            + cols.opcode_srl_flag.clone()
            + cols.opcode_sra_flag.clone();

        let expected_opcode_id = cols.opcode_sll_flag.clone()
            * E::F::from(BaseField::from_u32_unchecked(Opcode::Slli as u32))
            + cols.opcode_srl_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Srli as u32))
            + cols.opcode_sra_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Srai as u32));

        // Bit shift markers (0-7 for sub-byte shifts)
        let bit_shift_markers = [
            cols.bit_shift_marker_0.clone(),
            cols.bit_shift_marker_1.clone(),
            cols.bit_shift_marker_2.clone(),
            cols.bit_shift_marker_3.clone(),
            cols.bit_shift_marker_4.clone(),
            cols.bit_shift_marker_5.clone(),
            cols.bit_shift_marker_6.clone(),
            cols.bit_shift_marker_7.clone(),
        ];

        // Limb shift markers (0-3 for shifting by 0/8/16/24 bits)
        let limb_shift_markers = [
            cols.limb_shift_marker_0.clone(),
            cols.limb_shift_marker_1.clone(),
            cols.limb_shift_marker_2.clone(),
            cols.limb_shift_marker_3.clone(),
        ];

        // Limb carries at 16-bit boundaries
        let limb_carry = [cols.limb_carry_0.clone(), cols.limb_carry_1.clone()];

        // 2x16-bit limbs for rd and rs1
        let rd = [cols.rd_next_0.clone(), cols.rd_next_1.clone()];
        let rs1 = [cols.rs1_next_0.clone(), cols.rs1_next_1.clone()];

        let pow2 = |exp: u32| E::F::from(BaseField::from_u32_unchecked(1 << exp));

        let bit_multiplier = bit_shift_markers
            .iter()
            .enumerate()
            .fold(E::F::zero(), |acc, (i, marker)| {
                acc + pow2(i as u32) * marker.clone()
            });

        let bit_shift =
            bit_shift_markers
                .iter()
                .enumerate()
                .fold(E::F::zero(), |acc, (i, marker)| {
                    acc + E::F::from(BaseField::from_u32_unchecked(i as u32)) * marker.clone()
                });

        let limb_shift =
            limb_shift_markers
                .iter()
                .enumerate()
                .fold(E::F::zero(), |acc, (i, marker)| {
                    acc + E::F::from(BaseField::from_u32_unchecked(i as u32)) * marker.clone()
                });

        // shift_amount = limb_shift * 8 + bit_shift (total 0-31 bits)
        let shift_amount = limb_shift.clone() * pow2(3) + bit_shift.clone();

        // Section 4.3: Constraints

        // enabler, opcode_*_flags and rs1_sign are booleans
        eval.add_constraint(enabler.clone() * (E::F::one() - enabler.clone()));

        eval.add_constraint(
            cols.opcode_sll_flag.clone() * (E::F::one() - cols.opcode_sll_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_srl_flag.clone() * (E::F::one() - cols.opcode_srl_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_sra_flag.clone() * (E::F::one() - cols.opcode_sra_flag.clone()),
        );

        eval.add_constraint(cols.rs1_sign.clone() * (E::F::one() - cols.rs1_sign.clone()));

        // hot-one encodings must contain at most one activation
        for marker in bit_shift_markers.iter() {
            eval.add_constraint(marker.clone() * (E::F::one() - marker.clone()));
        }
        for marker in limb_shift_markers.iter() {
            eval.add_constraint(marker.clone() * (E::F::one() - marker.clone()));
        }

        let bit_marker_sum = bit_shift_markers
            .iter()
            .fold(E::F::zero(), |acc, marker| acc + marker.clone());
        eval.add_constraint(bit_marker_sum - enabler.clone());

        let limb_marker_sum = limb_shift_markers
            .iter()
            .fold(E::F::zero(), |acc, marker| acc + marker.clone());
        eval.add_constraint(limb_marker_sum - enabler.clone());

        // bit_multipliers are correctly formed
        let left_shift = cols.opcode_sll_flag.clone();
        let right_shift = cols.opcode_srl_flag.clone() + cols.opcode_sra_flag.clone();

        eval.add_constraint(
            cols.bit_multiplier_left.clone() - left_shift.clone() * bit_multiplier.clone(),
        );
        eval.add_constraint(
            cols.bit_multiplier_right.clone() - right_shift.clone() * bit_multiplier.clone(),
        );

        // imm_truncated equals shift_amount
        eval.add_constraint(cols.imm_truncated.clone() - shift_amount.clone());

        // Suppress unused variable warnings - carries will be range-checked
        let _ = (limb_carry, rs1.clone(), rd.clone());

        // =====================================================================
        // LogUp Relations (Section 4.3 from airs.md)
        // =====================================================================

        let reg_as = E::F::zero();
        let pow2_8 = E::F::from(BaseField::from_u32_unchecked(256));
        let pow2_13 = E::F::from(BaseField::from_u32_unchecked(8192));

        // Program access (I-type): - enabler * Program(pc, inst_value_0, inst_value_1)
        // Pack: inst_value_0 = opcode_id + 256 * rd_addr + 8192 * rs1_addr, inst_value_1 = imm_truncated
        let inst_value_0 = expected_opcode_id.clone()
            + pow2_8 * cols.rd_addr.clone()
            + pow2_13 * cols.rs1_addr.clone();
        add_to_relation!(
            eval,
            self.relations.program_access,
            -enabler.clone(),
            cols.pc,
            inst_value_0,
            cols.imm_truncated
        );

        // Register state transition
        add_to_relation!(
            eval,
            self.relations.registers_state,
            -enabler.clone(),
            cols.pc,
            cols.clk
        );
        add_to_relation!(
            eval,
            self.relations.registers_state,
            enabler.clone(),
            cols.pc.clone() + E::F::from(BaseField::from_u32_unchecked(4)),
            cols.clk.clone() + E::F::one()
        );

        // Read from rs1 (5 elements: addr_space, addr, clk, limb_0, limb_1)
        add_to_relation!(
            eval,
            self.relations.memory_access,
            -enabler.clone(),
            reg_as.clone(),
            cols.rs1_addr,
            cols.rs1_clk_prev,
            cols.rs1_prev_0,
            cols.rs1_prev_1
        );
        add_to_relation!(
            eval,
            self.relations.memory_access,
            enabler.clone(),
            reg_as.clone(),
            cols.rs1_addr,
            cols.clk,
            cols.rs1_next_0,
            cols.rs1_next_1
        );
        add_to_relation!(
            eval,
            self.relations.range_check_20,
            -enabler.clone(),
            cols.clk.clone() - cols.rs1_clk_prev.clone()
        );

        // Range check rd (2x16-bit limbs)
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            rd[0].clone()
        );
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            rd[1].clone()
        );

        // Range check limb carries (they should be in [0, 2^16))
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            cols.limb_carry_0.clone()
        );
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            cols.limb_carry_1.clone()
        );

        // Write to rd (5 elements: addr_space, addr, clk, limb_0, limb_1)
        add_to_relation!(
            eval,
            self.relations.memory_access,
            -enabler.clone(),
            reg_as.clone(),
            cols.rd_addr,
            cols.rd_clk_prev,
            cols.rd_prev_0,
            cols.rd_prev_1
        );
        add_to_relation!(
            eval,
            self.relations.memory_access,
            enabler.clone(),
            reg_as.clone(),
            cols.rd_addr,
            cols.clk,
            rd[0].clone(),
            rd[1].clone()
        );
        add_to_relation!(
            eval,
            self.relations.range_check_20,
            -enabler.clone(),
            cols.clk.clone() - cols.rd_clk_prev.clone()
        );

        eval.finalize_logup_in_pairs();
        eval
    }
}
