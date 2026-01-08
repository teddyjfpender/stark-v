//! AIR component for MUL - airs.md Section 14
//!
//! 2x16-bit limb migration: register values use 2 limbs (_0, _1) instead of 4.
//! Multiplication arithmetic uses 16-bit limb schoolbook multiplication with
//! 2 carries for the 32-bit result.

use crate::add_to_relation;
use num_traits::{One, Zero};
use runner::decode::Opcode;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

use super::columns::MulColumns;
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
        let cols = MulColumns::from_eval(&mut eval);

        // Section 14.2: Variables (2x16-bit limbs)
        let rd = [cols.rd_next_0.clone(), cols.rd_next_1.clone()];
        let rs1 = [cols.rs1_next_0.clone(), cols.rs1_next_1.clone()];
        let rs2 = [cols.rs2_next_0.clone(), cols.rs2_next_1.clone()];

        // Schoolbook multiplication for 2x16-bit limbs:
        // rs1 = rs1[0] + rs1[1] * 2^16
        // rs2 = rs2[0] + rs2[1] * 2^16
        // product = rs1[0]*rs2[0] + (rs1[0]*rs2[1] + rs1[1]*rs2[0]) * 2^16 + rs1[1]*rs2[1] * 2^32
        // We only keep the low 32 bits: rd[0] + rd[1] * 2^16
        //
        // carry[0] = (rs1[0]*rs2[0] - rd[0]) / 2^16
        // carry[1] = (carry[0] + rs1[0]*rs2[1] + rs1[1]*rs2[0] - rd[1]) / 2^16
        let inv_two_pow_16 = BaseField::from_u32_unchecked(1 << 16).inverse();
        let mut carry: [E::F; 2] = std::array::from_fn(|_| E::F::zero());
        carry[0] = (rs1[0].clone() * rs2[0].clone() - rd[0].clone()) * inv_two_pow_16;
        carry[1] = (carry[0].clone()
            + rs1[0].clone() * rs2[1].clone()
            + rs1[1].clone() * rs2[0].clone()
            - rd[1].clone())
            * inv_two_pow_16;

        let opcode_mul_id = E::F::from(BaseField::from_u32_unchecked(Opcode::Mul as u32));

        // REG_AS = 0 for register address space
        let reg_as = E::F::zero();

        // enabler is boolean
        eval.add_constraint(cols.enabler.clone() * (E::F::one() - cols.enabler.clone()));

        // =====================================================================
        // LogUp Relations (Section 14.3 from airs.md)
        // =====================================================================

        // Program access (R-type): - enabler * Program(pc, inst_value_0, inst_value_1)
        // Pack: inst_value_0 = opcode_id + 256 * rd_addr + 8192 * rs1_addr, inst_value_1 = rs2_addr
        let inst_value_0 = opcode_mul_id.clone()
            + pow2::<E>(8) * cols.rd_addr.clone()
            + pow2::<E>(13) * cols.rs1_addr.clone();
        add_to_relation!(
            eval,
            self.relations.program_access,
            -cols.enabler.clone(),
            cols.pc,
            inst_value_0,
            cols.rs2_addr
        );

        // Register state transition
        // - enabler * Registers(pc, clk)
        add_to_relation!(
            eval,
            self.relations.registers_state,
            -cols.enabler.clone(),
            cols.pc,
            cols.clk
        );
        // + enabler * Registers(pc + 4, clk + 1)
        add_to_relation!(
            eval,
            self.relations.registers_state,
            cols.enabler.clone(),
            cols.pc.clone() + E::F::from(BaseField::from_u32_unchecked(4)),
            cols.clk.clone() + E::F::one()
        );

        // Read from rs1
        // - enabler * Memory(REG_AS, rs1_idx, rs1_prev_clk, rs1_prev[0..1])
        add_to_relation!(
            eval,
            self.relations.memory_access,
            -cols.enabler.clone(),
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
            cols.enabler.clone(),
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
            -cols.enabler.clone(),
            cols.clk.clone() - cols.rs1_clk_prev.clone()
        );

        // Read from rs2
        // - enabler * Memory(REG_AS, rs2_idx, rs2_prev_clk, rs2_prev[0..1])
        add_to_relation!(
            eval,
            self.relations.memory_access,
            -cols.enabler.clone(),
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
            cols.enabler.clone(),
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
            -cols.enabler.clone(),
            cols.clk.clone() - cols.rs2_clk_prev.clone()
        );

        // Check carries with RC_16
        // - RC_16(carry[0])
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -cols.enabler.clone(),
            carry[0].clone()
        );
        // - RC_16(carry[1])
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -cols.enabler.clone(),
            carry[1].clone()
        );

        // Range check rd with RC_16
        // - RC_16(rd[0])
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -cols.enabler.clone(),
            rd[0].clone()
        );
        // - RC_16(rd[1])
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -cols.enabler.clone(),
            rd[1].clone()
        );

        // Write to rd
        // - enabler * Memory(REG_AS, rd_idx, rd_prev_clk, rd_prev[0..1])
        add_to_relation!(
            eval,
            self.relations.memory_access,
            -cols.enabler.clone(),
            reg_as.clone(),
            cols.rd_addr,
            cols.rd_clk_prev,
            cols.rd_prev_0,
            cols.rd_prev_1
        );
        // + enabler * Memory(REG_AS, rd_idx, clk, rd[0..1])
        add_to_relation!(
            eval,
            self.relations.memory_access,
            cols.enabler.clone(),
            reg_as.clone(),
            cols.rd_addr,
            cols.clk,
            rd[0].clone(),
            rd[1].clone()
        );
        // - RC_20(clk - rd_prev_clk)
        add_to_relation!(
            eval,
            self.relations.range_check_20,
            -cols.enabler.clone(),
            cols.clk.clone() - cols.rd_clk_prev.clone()
        );

        eval.finalize_logup_in_pairs();
        eval
    }
}
