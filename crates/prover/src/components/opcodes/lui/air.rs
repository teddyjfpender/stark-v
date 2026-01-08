//! AIR component for LUI - airs.md Section 9

use crate::add_to_relation;
use num_traits::{One, Zero};
use runner::decode::Opcode;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

use super::columns::LuiColumns;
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
        let cols = LuiColumns::from_eval(&mut eval);

        // Section 9.2: Variables
        // LUI immediate encoding: imm = imm_0 + imm_1 * 2^4 + imm_2 * 2^12
        // where imm_0 is 4 bits, imm_1 is 8 bits, imm_2 is 8 bits (total 20 bits)
        let imm = cols.imm_0.clone()
            + pow2::<E>(4) * cols.imm_1.clone()
            + pow2::<E>(12) * cols.imm_2.clone();
        let opcode_lui_id = E::F::from(BaseField::from_u32_unchecked(Opcode::Lui as u32));

        // REG_AS = 0 for register address space
        let reg_as = E::F::zero();

        // enabler is boolean (single opcode family)
        eval.add_constraint(cols.enabler.clone() * (E::F::one() - cols.enabler.clone()));

        // =====================================================================
        // LogUp Relations (Section 9.3 from airs.md)
        // =====================================================================

        // Program access (U-type): - enabler * Program(pc, inst_value_0, inst_value_1)
        // Pack opcode_id and rd_addr into inst_value_0, imm into inst_value_1
        let inst_value_0 = opcode_lui_id.clone() + pow2::<E>(8) * cols.rd_addr.clone();
        add_to_relation!(
            eval,
            self.relations.program_access,
            -cols.enabler.clone(),
            cols.pc,
            inst_value_0,
            imm.clone()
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

        // Range check imm limbs using range_check_16
        // imm_0 is 4 bits, imm_1 is 8 bits, imm_2 is 8 bits
        // For the rd value: limb_0 = imm_0 << 12, limb_1 = imm_1 + imm_2 << 8
        // We need to range check the computed limbs
        let rd_limb_0 = cols.imm_0.clone() * pow2::<E>(12);
        let rd_limb_1 = cols.imm_1.clone() + cols.imm_2.clone() * pow2::<E>(8);

        // - RC_16(rd_limb_0) - range check lower 16-bit limb
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -cols.enabler.clone(),
            rd_limb_0.clone()
        );
        // - RC_16(rd_limb_1) - range check upper 16-bit limb
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -cols.enabler.clone(),
            rd_limb_1.clone()
        );

        // Write to rd
        // LUI writes imm << 12 to rd
        // In 2x16-bit limbs:
        // - limb_0 (bits 0-15) = imm_0 << 12 (imm_0 is 4 bits, shifted to bits 12-15)
        // - limb_1 (bits 16-31) = imm_1 + imm_2 << 8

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
        // + enabler * Memory(REG_AS, rd_idx, clk, rd_limb_0, rd_limb_1)
        add_to_relation!(
            eval,
            self.relations.memory_access,
            cols.enabler.clone(),
            reg_as.clone(),
            cols.rd_addr,
            cols.clk,
            rd_limb_0,
            rd_limb_1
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
