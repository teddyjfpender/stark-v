//! AIR component for Load/Store (lb/lbu/lh/lhu/lw/sb/sh/sw) - airs.md Section 13

use crate::add_to_relation;
use num_traits::{One, Zero};
use runner::decode::Opcode;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

use super::columns::LoadStoreColumns;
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
        let cols = LoadStoreColumns::from_eval(&mut eval);

        // Section 13.2: Variables
        let enabler = cols.opcode_lb_flag.clone()
            + cols.opcode_lh_flag.clone()
            + cols.opcode_lbu_flag.clone()
            + cols.opcode_lhu_flag.clone()
            + cols.opcode_lw_flag.clone()
            + cols.opcode_sb_flag.clone()
            + cols.opcode_sh_flag.clone()
            + cols.opcode_sw_flag.clone();

        let expected_opcode_id = cols.opcode_lb_flag.clone()
            * E::F::from(BaseField::from_u32_unchecked(Opcode::Lb as u32))
            + cols.opcode_lh_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Lh as u32))
            + cols.opcode_lbu_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Lbu as u32))
            + cols.opcode_lhu_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Lhu as u32))
            + cols.opcode_lw_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Lw as u32))
            + cols.opcode_sb_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Sb as u32))
            + cols.opcode_sh_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Sh as u32))
            + cols.opcode_sw_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Sw as u32));

        let markers = [
            cols.marker_0.clone(),
            cols.marker_1.clone(),
            cols.marker_2.clone(),
            cols.marker_3.clone(),
        ];

        // 2x16-bit limbs for register values
        let dst = [cols.dst_next_0.clone(), cols.dst_next_1.clone()];
        let base = [cols.rs1_next_0.clone(), cols.rs1_next_1.clone()];
        let src = [cols.src_next_0.clone(), cols.src_next_1.clone()];

        let mem_addr =
            base[0].clone() + pow2::<E>(16) * base[1].clone() + cols.imm_felt.clone();

        let sum_markers = markers
            .iter()
            .fold(E::F::zero(), |acc, marker| acc + marker.clone());
        let shift_id = markers
            .iter()
            .enumerate()
            .fold(E::F::zero(), |acc, (i, marker)| {
                acc + E::F::from(BaseField::from_u32_unchecked(i as u32)) * marker.clone()
            });

        let opcode_b_flag = cols.opcode_lbu_flag.clone()
            + cols.opcode_lb_flag.clone()
            + cols.opcode_sb_flag.clone();
        let opcode_h_flag = cols.opcode_lhu_flag.clone()
            + cols.opcode_lh_flag.clone()
            + cols.opcode_sh_flag.clone();
        let opcode_w_flag = cols.opcode_lw_flag.clone() + cols.opcode_sw_flag.clone();
        let is_signed = cols.opcode_lb_flag.clone() + cols.opcode_lh_flag.clone();
        // Load-only flags for sign extension constraints (stores don't sign-extend)
        let load_b_flag = cols.opcode_lb_flag.clone() + cols.opcode_lbu_flag.clone();
        let load_h_flag = cols.opcode_lh_flag.clone() + cols.opcode_lhu_flag.clone();
        let is_store =
            cols.opcode_sb_flag.clone() + cols.opcode_sh_flag.clone() + cols.opcode_sw_flag.clone();
        let is_load = enabler.clone() - is_store.clone();

        let reg_as = E::F::zero();
        let rw_as = E::F::one();
        let src_as = reg_as.clone() * is_store.clone() + rw_as.clone() * is_load.clone();
        let dst_as = reg_as * is_load.clone() + rw_as * is_store.clone();

        let _ = mem_addr;

        // Section 13.3: Constraints

        // enabler, opcode flags and markers are booleans
        eval.add_constraint(enabler.clone() * (E::F::one() - enabler.clone()));
        eval.add_constraint(
            cols.opcode_lb_flag.clone() * (E::F::one() - cols.opcode_lb_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_lh_flag.clone() * (E::F::one() - cols.opcode_lh_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_lbu_flag.clone() * (E::F::one() - cols.opcode_lbu_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_lhu_flag.clone() * (E::F::one() - cols.opcode_lhu_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_lw_flag.clone() * (E::F::one() - cols.opcode_lw_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_sb_flag.clone() * (E::F::one() - cols.opcode_sb_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_sh_flag.clone() * (E::F::one() - cols.opcode_sh_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_sw_flag.clone() * (E::F::one() - cols.opcode_sw_flag.clone()),
        );

        for marker in markers.iter() {
            eval.add_constraint(marker.clone() * (E::F::one() - marker.clone()));
        }

        // check shift amount
        // For bytes: shift_amount = shift_id (0-3)
        // For half-words: shift_id is 1 ([1,1,0,0]) or 5 ([0,0,1,1])
        //   shift_amount = (shift_id - 1) / 2, so 0 or 2
        let half_inv = BaseField::from_u32_unchecked(2).inverse();
        eval.add_constraint(
            cols.shift_amount.clone()
                - (opcode_b_flag.clone() * shift_id.clone()
                    + opcode_h_flag.clone() * (shift_id.clone() - E::F::one()) * half_inv),
        );

        // check src/dst addresses (load/store dependent)
        eval.add_constraint(
            cols.src_addr_selector.clone()
                - (is_load.clone() * (mem_addr.clone() - cols.shift_amount.clone())
                    + is_store.clone() * cols.r2_idx.clone()),
        );
        eval.add_constraint(
            cols.dst_addr_selector.clone()
                - (is_load.clone() * cols.r2_idx.clone()
                    + is_store.clone() * (mem_addr - cols.shift_amount.clone())),
        );

        // for lbu/sb markers contains a single one when row is enabled
        eval.add_constraint(opcode_b_flag.clone() * (E::F::one() - sum_markers.clone()));

        // for lhu/sh markers is either [1,1,0,0] or [0,0,1,1]
        eval.add_constraint(
            opcode_h_flag.clone()
                * (E::F::from(BaseField::from_u32_unchecked(2)) - sum_markers.clone()),
        );
        eval.add_constraint(
            opcode_h_flag.clone()
                * (E::F::one() - shift_id.clone())
                * (E::F::from(BaseField::from_u32_unchecked(5)) - shift_id.clone()),
        );

        // For 2x16-bit limbs, sign extension works on the high limb
        // signed_mask fills high limb with 0xFFFF when sign bit is set
        let signed_mask = is_signed.clone() * cols.src_msb.clone() * (pow2::<E>(16) - E::F::one());

        // For byte/halfword loads with sign extension, dst[1] gets the sign-extended value
        eval.add_constraint(load_b_flag.clone() * (signed_mask.clone() - dst[1].clone()));
        eval.add_constraint(load_h_flag.clone() * (signed_mask.clone() - dst[1].clone()));

        // For word loads/stores, both limbs must match
        for i in 0..2 {
            eval.add_constraint(opcode_w_flag.clone() * (dst[i].clone() - src[i].clone()));
        }

        // =====================================================================
        // LogUp Relations (Section 13.3 from airs.md)
        // =====================================================================

        let four = E::F::from(BaseField::from_u32_unchecked(4));

        // Program access (I-type for loads, S-type for stores)
        // - enabler * Program(pc, inst_value_0, inst_value_1)
        // Pack: inst_value_0 = opcode_id + 256 * r2_idx + 8192 * rs1_addr, inst_value_1 = imm_felt
        let inst_value_0 = expected_opcode_id.clone()
            + pow2::<E>(8) * cols.r2_idx.clone()
            + pow2::<E>(13) * cols.rs1_addr.clone();
        let inst_value_1 = cols.imm_felt.clone();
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
            cols.pc.clone() + four.clone(),
            cols.clk.clone() + E::F::one()
        );

        // Read from rs1 (base address) - 2x16-bit limbs
        // - enabler * Memory(REG_AS, rs1_idx, rs1_prev_clk, limb_0, limb_1)
        let reg_as = E::F::zero();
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
        // + enabler * Memory(REG_AS, rs1_idx, clk, limb_0, limb_1)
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

        // Range check base limbs with range_check_16
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            base[0].clone()
        );
        add_to_relation!(
            eval,
            self.relations.range_check_16,
            -enabler.clone(),
            base[1].clone()
        );

        // Read src - 2x16-bit limbs
        // - enabler * Memory(src_as, src_addr, src_prev_clk, limb_0, limb_1)
        add_to_relation!(
            eval,
            self.relations.memory_access,
            -enabler.clone(),
            src_as.clone(),
            cols.src_addr_selector,
            cols.src_clk_prev,
            cols.src_prev_0,
            cols.src_prev_1
        );
        // + enabler * Memory(src_as, src_addr, clk, limb_0, limb_1)
        add_to_relation!(
            eval,
            self.relations.memory_access,
            enabler.clone(),
            src_as.clone(),
            cols.src_addr_selector,
            cols.clk,
            cols.src_next_0,
            src[1].clone()
        );
        // - RC_20(clk - src_prev_clk)
        add_to_relation!(
            eval,
            self.relations.range_check_20,
            -enabler.clone(),
            cols.clk.clone() - cols.src_clk_prev.clone()
        );

        // Write into dst - 2x16-bit limbs
        // - enabler * Memory(dst_as, dst_addr, dst_prev_clk, limb_0, limb_1)
        add_to_relation!(
            eval,
            self.relations.memory_access,
            -enabler.clone(),
            dst_as.clone(),
            cols.dst_addr_selector,
            cols.dst_clk_prev,
            cols.dst_prev_0,
            cols.dst_prev_1
        );
        // + enabler * Memory(dst_as, dst_addr, clk, limb_0, limb_1)
        add_to_relation!(
            eval,
            self.relations.memory_access,
            enabler.clone(),
            dst_as.clone(),
            cols.dst_addr_selector,
            cols.clk,
            dst[0].clone(),
            dst[1].clone()
        );
        // - RC_20(clk - dst_prev_clk)
        add_to_relation!(
            eval,
            self.relations.range_check_20,
            -enabler.clone(),
            cols.clk.clone() - cols.dst_clk_prev.clone()
        );

        eval.finalize_logup_in_pairs();
        eval
    }
}
