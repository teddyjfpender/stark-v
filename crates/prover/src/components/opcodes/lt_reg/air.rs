//! AIR component for Less Than Reg (slt/sltu) - airs.md Section 5
//!
//! Updated for 2x16-bit limb migration.

use crate::add_to_relation;
use num_traits::{One, Zero};
use runner::decode::Opcode;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

use super::columns::LtRegColumns;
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
        let cols = LtRegColumns::from_eval(&mut eval);

        // Section 5.2: Variables
        let enabler = cols.opcode_slt_flag.clone() + cols.opcode_sltu_flag.clone();
        let expected_opcode_id = cols.opcode_slt_flag.clone()
            * E::F::from(BaseField::from_u32_unchecked(Opcode::Slt as u32))
            + cols.opcode_sltu_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Sltu as u32));

        // Diff markers for 2 limbs
        let diff_markers = [cols.diff_marker_0.clone(), cols.diff_marker_1.clone()];
        let prefix_sum_final = diff_markers[0].clone() + diff_markers[1].clone();

        // rs1 and rs2 values as 2x16-bit limbs
        let rs1 = [cols.rs1_next_0.clone(), cols.rs1_next_1.clone()];
        let rs2 = [cols.rs2_next_0.clone(), cols.rs2_next_1.clone()];

        let two_pow_16 = pow2::<E>(16);
        let two = E::F::one() + E::F::one();

        // REG_AS = 0 for register address space
        let reg_as = E::F::zero();

        // Section 5.3: Constraints

        // enabler, opcode_*_flags, cmp_result and diff_markers are booleans
        eval.add_constraint(enabler.clone() * (E::F::one() - enabler.clone()));
        eval.add_constraint(
            cols.opcode_slt_flag.clone() * (E::F::one() - cols.opcode_slt_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_sltu_flag.clone() * (E::F::one() - cols.opcode_sltu_flag.clone()),
        );
        eval.add_constraint(cols.cmp_result.clone() * (E::F::one() - cols.cmp_result.clone()));

        for marker in diff_markers.iter() {
            eval.add_constraint(marker.clone() * (E::F::one() - marker.clone()));
        }

        // msl are the most significant limbs as felts (16-bit limbs now)
        let rs1_msl_gap = rs1[1].clone() - cols.rs1_msl_felt.clone();
        eval.add_constraint(rs1_msl_gap.clone() * (two_pow_16.clone() - rs1_msl_gap));

        let rs2_msl_gap = rs2[1].clone() - cols.rs2_msl_felt.clone();
        eval.add_constraint(rs2_msl_gap.clone() * (two_pow_16.clone() - rs2_msl_gap));

        // comparison logic: iterate from MSL (index 1) to LSL (index 0)
        let mut prefix_sum = E::F::zero();
        for (i, marker) in diff_markers.iter().enumerate().rev() {
            let limb_diff = if i == 1 {
                // MSL comparison uses felt values for sign handling
                cols.rs2_msl_felt.clone() - cols.rs1_msl_felt.clone()
            } else {
                rs2[i].clone() - rs1[i].clone()
            };
            let diff = (two.clone() * cols.cmp_result.clone() - E::F::one()) * limb_diff;

            prefix_sum += marker.clone();
            eval.add_constraint((E::F::one() - prefix_sum.clone()) * diff.clone());
            eval.add_constraint(marker.clone() * (cols.diff_val.clone() - diff));
        }

        // prefix_sum contains at most one activation
        eval.add_constraint(prefix_sum.clone() * (E::F::one() - prefix_sum.clone()));

        // if equal, result is 0
        eval.add_constraint((E::F::one() - prefix_sum) * cols.cmp_result.clone());

        // =====================================================================
        // LogUp Relations (Section 5.3 from airs.md)
        // =====================================================================

        // Program access (R-type): - enabler * Program(pc, inst_value_0, inst_value_1)
        // Pack: inst_value_0 = opcode_id + 256 * rd_addr + 8192 * rs1_addr, inst_value_1 = rs2_addr
        let inst_value_0 = expected_opcode_id.clone()
            + pow2::<E>(8) * cols.rd_addr.clone()
            + pow2::<E>(13) * cols.rs1_addr.clone();
        add_to_relation!(
            eval,
            self.relations.program_access,
            -enabler.clone(),
            cols.pc,
            inst_value_0,
            cols.rs2_addr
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

        // Read from rs1: Memory(REG_AS, rs1_idx, clk_prev, limb_0, limb_1)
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
        // Write to rs1 (read-back): Memory(REG_AS, rs1_idx, clk, limb_0, limb_1)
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

        // Read from rs2: Memory(REG_AS, rs2_idx, clk_prev, limb_0, limb_1)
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
        // Write to rs2 (read-back): Memory(REG_AS, rs2_idx, clk, limb_0, limb_1)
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

        // Range check msl felts with sign consideration using range_check_16
        // For signed comparison, add 2^15 to convert signed to unsigned range
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            cols.rs1_msl_felt.clone() + cols.opcode_slt_flag.clone() * pow2::<E>(15)
        );
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            cols.rs2_msl_felt.clone() + cols.opcode_slt_flag.clone() * pow2::<E>(15)
        );

        // diff_val is > 0 (when prefix_sum = 1)
        // - prefix_sum * RC_20(diff_val - 1)
        add_to_relation!(
            eval,
            self.relations.range_check_20,
            -prefix_sum_final.clone(),
            cols.diff_val.clone() - E::F::one()
        );

        // Read from rd: Memory(REG_AS, rd_idx, rd_clk_prev, limb_0, limb_1)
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
        // Write to rd: Memory(REG_AS, rd_idx, clk, cmp_result, 0)
        add_to_relation!(
            eval,
            self.relations.memory_access,
            enabler.clone(),
            reg_as.clone(),
            cols.rd_addr,
            cols.clk,
            cols.cmp_result,
            E::F::zero()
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
