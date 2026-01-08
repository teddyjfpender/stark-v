//! AIR component for Base ALU Reg (add/sub/xor/or/and) - airs.md Section 1
//!
//! Updated for 2x16-bit limb representation (instead of 4x8-bit).

use crate::add_to_relation;
use crate::relations::Relations;
use num_traits::{One, Zero};
use runner::decode::Opcode;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

use super::columns::BaseAluRegColumns;

fn pow2<E: EvalAtRow>(n: u32) -> E::F {
    E::F::from(BaseField::from_u32_unchecked(1 << n))
}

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
        let cols = BaseAluRegColumns::from_eval(&mut eval);

        // Section 1.2: Variables
        let enabler = cols.opcode_add_flag.clone()
            + cols.opcode_sub_flag.clone()
            + cols.opcode_xor_flag.clone()
            + cols.opcode_or_flag.clone()
            + cols.opcode_and_flag.clone();

        let expected_opcode_id = cols.opcode_add_flag.clone()
            * E::F::from(BaseField::from_u32_unchecked(Opcode::Add as u32))
            + cols.opcode_sub_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Sub as u32))
            + cols.opcode_xor_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Xor as u32))
            + cols.opcode_or_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Or as u32))
            + cols.opcode_and_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::And as u32));

        // 2x16-bit limbs for rd, rs1, rs2
        let rd = [cols.rd_next_0.clone(), cols.rd_next_1.clone()];
        let rs1 = [cols.rs1_next_0.clone(), cols.rs1_next_1.clone()];
        let rs2 = [cols.rs2_next_0.clone(), cols.rs2_next_1.clone()];

        // Byte decomposition for bitwise lookups
        let rs1_bytes = [
            cols.rs1_next_0_lo.clone(),
            cols.rs1_next_0_hi.clone(),
            cols.rs1_next_1_lo.clone(),
            cols.rs1_next_1_hi.clone(),
        ];
        let rs2_bytes = [
            cols.rs2_next_0_lo.clone(),
            cols.rs2_next_0_hi.clone(),
            cols.rs2_next_1_lo.clone(),
            cols.rs2_next_1_hi.clone(),
        ];
        let rd_bytes = [
            cols.rd_next_0_lo.clone(),
            cols.rd_next_0_hi.clone(),
            cols.rd_next_1_lo.clone(),
            cols.rd_next_1_hi.clone(),
        ];

        // Carry calculation for 16-bit boundaries
        let inv_two_pow_16 = BaseField::from_u32_unchecked(1 << 16).inverse();
        let mut carry_add: [E::F; 2] = std::array::from_fn(|_| E::F::zero());
        let mut carry_sub: [E::F; 2] = std::array::from_fn(|_| E::F::zero());

        carry_add[0] = (rs1[0].clone() + rs2[0].clone() - rd[0].clone()) * inv_two_pow_16;
        carry_sub[0] = (rd[0].clone() + rs2[0].clone() - rs1[0].clone()) * inv_two_pow_16;

        carry_add[1] = (rs1[1].clone() + rs2[1].clone() + carry_add[0].clone()
            - rd[1].clone())
            * inv_two_pow_16;
        carry_sub[1] = (rd[1].clone() + rs2[1].clone() - rs1[1].clone()
            + carry_sub[0].clone())
            * inv_two_pow_16;

        let is_bitwise = cols.opcode_xor_flag.clone()
            + cols.opcode_or_flag.clone()
            + cols.opcode_and_flag.clone();
        let two = E::F::one() + E::F::one();
        // Match preprocessed bitwise table: and=0, or=1, xor=2
        let bitwise_id = two.clone() * cols.opcode_xor_flag.clone() + cols.opcode_or_flag.clone();

        // Section 1.3: Constraints

        // enabler is boolean
        eval.add_constraint(enabler.clone() * (E::F::one() - enabler.clone()));

        // opcode flags are booleans
        eval.add_constraint(
            cols.opcode_add_flag.clone() * (E::F::one() - cols.opcode_add_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_sub_flag.clone() * (E::F::one() - cols.opcode_sub_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_xor_flag.clone() * (E::F::one() - cols.opcode_xor_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_or_flag.clone() * (E::F::one() - cols.opcode_or_flag.clone()),
        );
        eval.add_constraint(
            cols.opcode_and_flag.clone() * (E::F::one() - cols.opcode_and_flag.clone()),
        );

        // check carries (for add)
        for carry in carry_add {
            eval.add_constraint(
                cols.opcode_add_flag.clone() * carry.clone() * (E::F::one() - carry),
            );
        }

        // check carries (for sub)
        for carry in carry_sub {
            eval.add_constraint(
                cols.opcode_sub_flag.clone() * carry.clone() * (E::F::one() - carry),
            );
        }

        // =====================================================================
        // LogUp Relations (Section 1.3 from airs.md)
        // =====================================================================

        // REG_AS = 0 for register address space
        let reg_as = E::F::zero();

        // Program access (consume): read instruction from Program segment (R-type)
        // - enabler * Program(pc, inst_value_0, inst_value_1)
        // For R-type: inst_value_0 = opcode_id + 256*rd + 8192*rs1, inst_value_1 = rs2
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

        // Read from rs1 (2x16-bit limbs, 5 elements total)
        // - enabler * Memory(REG_AS, rs1_idx, rs1_prev_clk, rs1_prev_0, rs1_prev_1)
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
        // + enabler * Memory(REG_AS, rs1_idx, clk, rs1_next_0, rs1_next_1)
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

        // Read from rs2 (2x16-bit limbs, 5 elements total)
        // - enabler * Memory(REG_AS, rs2_idx, rs2_prev_clk, rs2_prev_0, rs2_prev_1)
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
        // + enabler * Memory(REG_AS, rs2_idx, clk, rs2_next_0, rs2_next_1)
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

        // Byte decomposition constraints (limb = lo + 256 * hi)
        // Only need to verify for bitwise ops since add/sub don't use bitwise lookups
        let pow2_8 = E::F::from(BaseField::from_u32_unchecked(256));
        eval.add_constraint(
            is_bitwise.clone()
                * (rs1[0].clone()
                    - rs1_bytes[0].clone()
                    - pow2_8.clone() * rs1_bytes[1].clone()),
        );
        eval.add_constraint(
            is_bitwise.clone()
                * (rs1[1].clone()
                    - rs1_bytes[2].clone()
                    - pow2_8.clone() * rs1_bytes[3].clone()),
        );
        eval.add_constraint(
            is_bitwise.clone()
                * (rs2[0].clone()
                    - rs2_bytes[0].clone()
                    - pow2_8.clone() * rs2_bytes[1].clone()),
        );
        eval.add_constraint(
            is_bitwise.clone()
                * (rs2[1].clone()
                    - rs2_bytes[2].clone()
                    - pow2_8.clone() * rs2_bytes[3].clone()),
        );
        eval.add_constraint(
            is_bitwise.clone()
                * (rd[0].clone()
                    - rd_bytes[0].clone()
                    - pow2_8.clone() * rd_bytes[1].clone()),
        );
        eval.add_constraint(
            is_bitwise.clone()
                * (rd[1].clone()
                    - rd_bytes[2].clone()
                    - pow2_8.clone() * rd_bytes[3].clone()),
        );

        // Bitwise operations (for xor/or/and)
        // Use 8-bit bytes for 4 bitwise lookups (one per byte position)
        // - is_bitwise * Bitwise(rs1_byte[i], rs2_byte[i], rd_byte[i], bitwise_id)
        for i in 0..4 {
            add_to_relation!(
                eval,
                self.relations.bitwise,
                -is_bitwise.clone(),
                rs1_bytes[i].clone(),
                rs2_bytes[i].clone(),
                rd_bytes[i].clone(),
                bitwise_id.clone()
            );
        }

        // Write to rd (2x16-bit limbs, 5 elements total)
        // - enabler * Memory(REG_AS, rd_idx, rd_prev_clk, rd_prev_0, rd_prev_1)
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
        // + enabler * Memory(REG_AS, rd_idx, clk, rd_next_0, rd_next_1)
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
