//! AIR component for MULH (mulh/mulhsu/mulhu) - airs.md Section 15
//!
//! 2x16-bit limb migration: register values use 2 limbs (_0, _1) instead of 4.
//! For MULH, we compute a 64-bit product and return the high 32 bits.
//! Sign extension is used for signed variants (mulh uses signed*signed,
//! mulhsu uses signed*unsigned, mulhu uses unsigned*unsigned).

use crate::add_to_relation;
use num_traits::{One, Zero};
use runner::decode::Opcode;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

use super::columns::MulhColumns;
use crate::relations::Relations;

pub type Component = FrameworkComponent<Eval>;

/// Helper: 2^n as field element
fn pow2<E: EvalAtRow>(n: u32) -> E::F {
    E::F::from(BaseField::from_u32_unchecked(1 << n))
}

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
        let cols = MulhColumns::from_eval(&mut eval);

        // Section 15.2: Variables
        let enabler = cols.opcode_mulh_flag.clone()
            + cols.opcode_mulhsu_flag.clone()
            + cols.opcode_mulhu_flag.clone();

        let expected_opcode_id = cols.opcode_mulh_flag.clone()
            * E::F::from(BaseField::from_u32_unchecked(Opcode::Mulh as u32))
            + cols.opcode_mulhsu_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Mulhsu as u32))
            + cols.opcode_mulhu_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Mulhu as u32));

        // rd_high (rd_high_0, rd_high_1) are the low 32 bits of the 64-bit product
        // rd_next (rd_next_0, rd_next_1) are the high 32 bits (the actual result written)
        let rd_low = [cols.rd_high_0.clone(), cols.rd_high_1.clone()];
        let rd_high = [cols.rd_next_0.clone(), cols.rd_next_1.clone()];

        // Sign-extended rs1 and rs2 (only the high bit of limb 1 matters for sign)
        // For 2x16-bit limbs, sign bit is bit 15 of limb 1
        let rs1_with_sign = [
            cols.rs1_next_0.clone(),
            cols.rs1_next_1.clone() + cols.rs1_sign.clone() * pow2::<E>(15),
        ];
        let rs2_with_sign = [
            cols.rs2_next_0.clone(),
            cols.rs2_next_1.clone() + cols.rs2_sign.clone() * pow2::<E>(15),
        ];

        // Compute carries for 4x16-bit multiplication (64-bit product)
        // Extended operands: 4 limbs each (rs1 and rs2 sign-extended to 64 bits)
        let inv_two_pow_16 = BaseField::from_u32_unchecked(1 << 16).inverse();
        let sign_ext = pow2::<E>(16) - E::F::one(); // 0xFFFF for sign extension

        // Build extended operands (4 limbs for 64-bit representation)
        let rs1_ext: [E::F; 4] = [
            rs1_with_sign[0].clone(),
            rs1_with_sign[1].clone(),
            cols.rs1_sign.clone() * sign_ext.clone(),
            cols.rs1_sign.clone() * sign_ext.clone(),
        ];
        let rs2_ext: [E::F; 4] = [
            rs2_with_sign[0].clone(),
            rs2_with_sign[1].clone(),
            cols.rs2_sign.clone() * sign_ext.clone(),
            cols.rs2_sign.clone() * sign_ext.clone(),
        ];
        // Full 64-bit result: low 32 bits in rd_low, high 32 bits in rd_high
        let rd_full: [E::F; 4] = [
            rd_low[0].clone(),
            rd_low[1].clone(),
            rd_high[0].clone(),
            rd_high[1].clone(),
        ];

        // Compute carries for schoolbook multiplication
        let mut carry: [E::F; 4] = std::array::from_fn(|_| E::F::zero());
        for i in 0..4 {
            let prev_carry = if i == 0 {
                E::F::zero()
            } else {
                carry[i - 1].clone()
            };
            let mut limb_sum = prev_carry;
            for k in 0..=i.min(3) {
                if i - k < 4 {
                    limb_sum += rs1_ext[k].clone() * rs2_ext[i - k].clone();
                }
            }
            carry[i] = (limb_sum - rd_full[i].clone()) * inv_two_pow_16;
        }

        // REG_AS = 0 for register address space
        let reg_as = E::F::zero();

        // Section 15.3: Constraints

        // enabler, opcode_i_flag and rs_signs are booleans
        eval.add_constraint(enabler.clone() * (E::F::one() - enabler.clone()));
        eval.add_constraint(
            cols.opcode_mulh_flag.clone() * (E::F::one() - cols.opcode_mulh_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_mulhsu_flag.clone() * (E::F::one() - cols.opcode_mulhsu_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_mulhu_flag.clone() * (E::F::one() - cols.opcode_mulhu_flag.clone()),
        );
        eval.add_constraint(cols.rs1_sign.clone() * (E::F::one() - cols.rs1_sign.clone()));
        eval.add_constraint(cols.rs2_sign.clone() * (E::F::one() - cols.rs2_sign.clone()));

        // check the signs of the operand extensions
        eval.add_constraint(
            (cols.opcode_mulhsu_flag.clone() + cols.opcode_mulhu_flag.clone())
                * cols.rs2_sign.clone(),
        );
        eval.add_constraint(cols.opcode_mulhu_flag.clone() * cols.rs1_sign.clone());

        // =====================================================================
        // LogUp Relations (Section 15.3 from airs.md)
        // =====================================================================

        // Program access (R-type): - enabler * Program(pc, inst_value_0, inst_value_1)
        // inst_value_0 = expected_opcode_id + 2^8 * rd_addr + 2^13 * rs1_addr
        // inst_value_1 = rs2_addr
        let inst_value_0 = expected_opcode_id.clone()
            + pow2::<E>(8) * cols.rd_addr.clone()
            + pow2::<E>(13) * cols.rs1_addr.clone();
        let inst_value_1 = cols.rs2_addr.clone();
        add_to_relation!(
            eval,
            self.relations.program_access,
            -enabler.clone(),
            cols.pc,
            inst_value_0,
            inst_value_1
        );

        // Register state transition
        // - enabler * Registers(pc, clk)
        add_to_relation!(
            eval,
            self.relations.registers_state,
            -enabler.clone(),
            cols.pc,
            cols.clk
        );
        // + enabler * Registers(pc + 4, clk + 1)
        add_to_relation!(
            eval,
            self.relations.registers_state,
            enabler.clone(),
            cols.pc.clone() + E::F::from(BaseField::from_u32_unchecked(4)),
            cols.clk.clone() + E::F::one()
        );

        // Read from rs1
        // - enabler * Memory(REG_AS, rs1_idx, rs1_prev_clk, rs1_prev[0..1])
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
        // + enabler * Memory(REG_AS, rs1_idx, clk, rs1[0..1])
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
        // - RC_20(clk - rs1_prev_clk)
        add_to_relation!(
            eval,
            self.relations.range_check_20,
            -enabler.clone(),
            cols.clk.clone() - cols.rs1_clk_prev.clone()
        );

        // Read from rs2
        // - enabler * Memory(REG_AS, rs2_idx, rs2_prev_clk, rs2_prev[0..1])
        add_to_relation!(
            eval,
            self.relations.memory_access,
            -enabler.clone(),
            reg_as.clone(),
            cols.rs2_addr,
            cols.rs2_clk_prev,
            cols.rs2_prev_0,
            cols.rs2_prev_1
        );
        // + enabler * Memory(REG_AS, rs2_idx, clk, rs2[0..1])
        add_to_relation!(
            eval,
            self.relations.memory_access,
            enabler.clone(),
            reg_as.clone(),
            cols.rs2_addr,
            cols.clk,
            cols.rs2_next_0,
            cols.rs2_next_1
        );
        // - RC_20(clk - rs2_prev_clk)
        add_to_relation!(
            eval,
            self.relations.range_check_20,
            -enabler.clone(),
            cols.clk.clone() - cols.rs2_clk_prev.clone()
        );

        // Check carries: - RC_16(carry[i]) for i in 0..4
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            carry[0].clone()
        );
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            carry[1].clone()
        );
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            carry[2].clone()
        );
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            carry[3].clone()
        );

        // Range check rd (low and high parts)
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            rd_low[0].clone()
        );
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            rd_low[1].clone()
        );
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            rd_high[0].clone()
        );
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            rd_high[1].clone()
        );

        // Write to rd (only high 32 bits, rd_high)
        // - enabler * Memory(REG_AS, rd_idx, rd_prev_clk, rd_prev[0..1])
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
        // + enabler * Memory(REG_AS, rd_idx, clk, rd_high[0..1])
        add_to_relation!(
            eval,
            self.relations.memory_access,
            enabler.clone(),
            reg_as.clone(),
            cols.rd_addr,
            cols.clk,
            rd_high[0].clone(),
            rd_high[1].clone()
        );
        // - RC_20(clk - rd_prev_clk)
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
