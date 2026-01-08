//! AIR component for Less Than Imm (slti/sltiu) - airs.md Section 6
//!
//! Updated for 2x16-bit limb migration.

use crate::add_to_relation;
use num_traits::{One, Zero};
use runner::decode::Opcode;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

use super::columns::LtImmColumns;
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
        let cols = LtImmColumns::from_eval(&mut eval);

        // Section 6.2: Variables
        let enabler = cols.opcode_slti_flag.clone() + cols.opcode_sltiu_flag.clone();
        let expected_opcode_id = cols.opcode_slti_flag.clone()
            * E::F::from(BaseField::from_u32_unchecked(Opcode::Slti as u32))
            + cols.opcode_sltiu_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Sltiu as u32));

        // Immediate value: 12-bit field split as imm_0 (8 bits) + imm_1 (3 bits) + imm_msb (1 bit sign)
        let imm = cols.imm_0.clone()
            + pow2::<E>(8) * cols.imm_1.clone()
            + pow2::<E>(11) * cols.imm_msb.clone();

        // Sign-extend immediate to 32-bit (2x16-bit limbs)
        // sext_imm_0 = lower 16 bits: imm_0 (8 bits) + imm_1 (3 bits) + sign extension (5 bits)
        // sext_imm_1 = upper 16 bits: all sign bits
        let sext_imm_0 = cols.imm_0.clone()
            + pow2::<E>(8) * cols.imm_1.clone()
            + pow2::<E>(11) * (pow2::<E>(5) - E::F::one()) * cols.imm_msb.clone();
        let sext_imm_1 = (pow2::<E>(16) - E::F::one()) * cols.imm_msb.clone();
        let sext_imm = [sext_imm_0.clone(), sext_imm_1.clone()];

        // For signed comparison, the MSL felt needs sign adjustment
        // sext_imm_msl_felt: for sltiu (unsigned), use sext_imm_1 as-is (0 or 0xFFFF)
        //                    for slti (signed), use -imm_msb (0 or M31_P-1 = -1 in field)
        // When imm_msb=1: sext_imm_1=0xFFFF, and limb16_to_signed_felt(0xFFFF) = M31_P - 1 = -1
        let sext_imm_msl_felt = cols.opcode_sltiu_flag.clone() * sext_imm_1.clone()
            - cols.opcode_slti_flag.clone() * cols.imm_msb.clone();

        // rs1 value as 2x16-bit limbs
        let rs1 = [cols.rs1_next_0.clone(), cols.rs1_next_1.clone()];

        // Diff markers for 2 limbs
        let diff_markers = [cols.diff_marker_0.clone(), cols.diff_marker_1.clone()];
        let prefix_sum_final = diff_markers[0].clone() + diff_markers[1].clone();

        let two = E::F::one() + E::F::one();

        // REG_AS = 0 for register address space
        let reg_as = E::F::zero();

        // Section 6.3: Constraints

        // enabler and opcode flags are booleans
        eval.add_constraint(enabler.clone() * (E::F::one() - enabler.clone()));
        eval.add_constraint(
            cols.opcode_slti_flag.clone() * (E::F::one() - cols.opcode_slti_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_sltiu_flag.clone() * (E::F::one() - cols.opcode_sltiu_flag.clone()),
        );

        // imm_msb is boolean
        eval.add_constraint(cols.imm_msb.clone() * (E::F::one() - cols.imm_msb.clone()));

        // rs1_msl_felt must match the actual MSL (upper 16-bit limb)
        let rs1_msl_gap = rs1[1].clone() - cols.rs1_msl_felt.clone();
        eval.add_constraint(rs1_msl_gap.clone() * (pow2::<E>(16) - rs1_msl_gap));

        // diff markers are boolean
        for marker in diff_markers.iter() {
            eval.add_constraint(marker.clone() * (E::F::one() - marker.clone()));
        }

        // Comparison logic: iterate from MSL (index 1) to LSL (index 0)
        let mut prefix_sum = E::F::zero();
        for (i, marker) in diff_markers.iter().enumerate().rev() {
            let limb_diff = if i == 1 {
                // MSL comparison uses felt values for sign handling
                sext_imm_msl_felt.clone() - cols.rs1_msl_felt.clone()
            } else {
                sext_imm[i].clone() - rs1[i].clone()
            };
            let diff = (two.clone() * cols.cmp_result.clone() - E::F::one()) * limb_diff;

            prefix_sum += marker.clone();
            eval.add_constraint((E::F::one() - prefix_sum.clone()) * diff.clone());
            eval.add_constraint(marker.clone() * (cols.diff_val.clone() - diff));
        }

        // prefix_sum contains at most one activation
        eval.add_constraint(prefix_sum.clone() * (E::F::one() - prefix_sum.clone()));

        // if equal, result is 0
        eval.add_constraint((E::F::one() - prefix_sum.clone()) * cols.cmp_result.clone());

        // result is boolean
        eval.add_constraint(cols.cmp_result.clone() * (E::F::one() - cols.cmp_result.clone()));

        // =====================================================================
        // LogUp Relations (Section 6.3 from airs.md)
        // =====================================================================

        // Program access (I-type): - enabler * Program(pc, inst_value_0, inst_value_1)
        // Pack: inst_value_0 = opcode_id + 256 * rd_addr + 8192 * rs1_addr, inst_value_1 = imm
        let inst_value_0 = expected_opcode_id.clone()
            + pow2::<E>(8) * cols.rd_addr.clone()
            + pow2::<E>(13) * cols.rs1_addr.clone();
        add_to_relation!(
            eval,
            self.relations.program_access,
            -enabler.clone(),
            cols.pc,
            inst_value_0,
            imm.clone()
        );

        // Range check rs1_msl_felt with sign consideration using range_check_16
        // For signed comparison, add 2^15 to convert signed to unsigned range
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            cols.rs1_msl_felt.clone() + cols.opcode_slti_flag.clone() * pow2::<E>(15)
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

        // Range check diff_val is non-zero when prefix_sum = 1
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
