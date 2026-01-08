//! AIR component for Base ALU Imm (addi/xori/ori/andi) - airs.md Section 2
//!
//! Updated for 2x16-bit limb representation (instead of 4x8-bit).

use crate::add_to_relation;
use crate::relations::Relations;
use num_traits::{One, Zero};
use runner::decode::Opcode;
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

use super::columns::BaseAluImmColumns;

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
        let cols = BaseAluImmColumns::from_eval(&mut eval);

        // Section 2.2: Variables
        let enabler = cols.opcode_add_flag.clone()
            + cols.opcode_xor_flag.clone()
            + cols.opcode_or_flag.clone()
            + cols.opcode_and_flag.clone();

        let expected_opcode_id = cols.opcode_add_flag.clone()
            * E::F::from(BaseField::from_u32_unchecked(Opcode::Addi as u32))
            + cols.opcode_xor_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Xori as u32))
            + cols.opcode_or_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Ori as u32))
            + cols.opcode_and_flag.clone()
                * E::F::from(BaseField::from_u32_unchecked(Opcode::Andi as u32));

        let pow2 = |exp: u32| E::F::from(BaseField::from_u32_unchecked(1 << exp));

        // Immediate encoding: imm_0 is 8 bits, imm_1 is 3 bits, imm_msb is 1 bit (sign)
        let imm =
            cols.imm_0.clone() + pow2(8) * cols.imm_1.clone() + pow2(11) * cols.imm_msb.clone();

        // Sign-extend to 32 bits (2x16-bit limbs)
        // sext_imm_0: lower 16 bits = imm_0 + imm_1 << 8 + (imm_msb ? fill high 5 bits of imm_1 position)
        // For I-type, sign bit extends from bit 11 upwards
        // limb_0 = imm_0 + (imm_1 << 8) + (imm_msb ? 0xF800 : 0) = imm[7:0] + (imm[10:8] + sign_fill[15:11]) << 8
        let sext_imm_0 = cols.imm_0.clone()
            + pow2(8) * cols.imm_1.clone()
            + pow2(11) * E::F::from(BaseField::from_u32_unchecked((1 << 5) - 1)) * cols.imm_msb.clone();
        // limb_1 = sign-extended high 16 bits = 0xFFFF if negative, 0 otherwise
        let sext_imm_1 =
            E::F::from(BaseField::from_u32_unchecked((1 << 16) - 1)) * cols.imm_msb.clone();

        // 2x16-bit limbs for rs1 and rd
        let rs1 = [cols.rs1_next_0.clone(), cols.rs1_next_1.clone()];
        let rd = [cols.rd_next_0.clone(), cols.rd_next_1.clone()];
        let sext_imm = [sext_imm_0.clone(), sext_imm_1.clone()];

        // Byte decomposition for bitwise lookups (from trace columns)
        let rs1_bytes = [
            cols.rs1_next_0_lo.clone(),
            cols.rs1_next_0_hi.clone(),
            cols.rs1_next_1_lo.clone(),
            cols.rs1_next_1_hi.clone(),
        ];
        let rd_bytes = [
            cols.rd_next_0_lo.clone(),
            cols.rd_next_0_hi.clone(),
            cols.rd_next_1_lo.clone(),
            cols.rd_next_1_hi.clone(),
        ];

        // Compute immediate bytes from imm_0, imm_1, imm_msb
        // sext_imm_0_lo = imm_0 (8 bits)
        // sext_imm_0_hi = imm_1 + imm_msb * 248 (imm_1 is 3 bits, sign extends to fill 8 bits)
        // sext_imm_1_lo = imm_msb * 255
        // sext_imm_1_hi = imm_msb * 255
        let sext_imm_bytes = [
            cols.imm_0.clone(),
            cols.imm_1.clone() + E::F::from(BaseField::from_u32_unchecked(248)) * cols.imm_msb.clone(),
            E::F::from(BaseField::from_u32_unchecked(255)) * cols.imm_msb.clone(),
            E::F::from(BaseField::from_u32_unchecked(255)) * cols.imm_msb.clone(),
        ];

        // Carry calculation for 16-bit boundaries
        let inv_two_pow_16 = BaseField::from_u32_unchecked(1 << 16).inverse();
        let mut carry_add: [E::F; 2] = std::array::from_fn(|_| E::F::zero());
        carry_add[0] = (rs1[0].clone() + sext_imm[0].clone() - rd[0].clone()) * inv_two_pow_16;
        carry_add[1] = (rs1[1].clone() + sext_imm[1].clone() + carry_add[0].clone()
            - rd[1].clone())
            * inv_two_pow_16;

        let is_bitwise = cols.opcode_xor_flag.clone()
            + cols.opcode_or_flag.clone()
            + cols.opcode_and_flag.clone();
        let two = E::F::one() + E::F::one();
        // Match preprocessed bitwise table: and=0, or=1, xor=2
        let bitwise_id = two.clone() * cols.opcode_xor_flag.clone() + cols.opcode_or_flag.clone();

        // Section 2.3: Constraints

        // enabler is boolean
        eval.add_constraint(enabler.clone() * (E::F::one() - enabler.clone()));

        // opcode flags are booleans
        eval.add_constraint(
            cols.opcode_add_flag.clone() * (E::F::one() - cols.opcode_add_flag.clone()),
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

        // imm_msb is boolean
        eval.add_constraint(cols.imm_msb.clone() * (E::F::one() - cols.imm_msb.clone()));

        // check carries (only for add operations)
        for carry in carry_add {
            eval.add_constraint(
                cols.opcode_add_flag.clone() * carry.clone() * (E::F::one() - carry),
            );
        }

        // =====================================================================
        // LogUp Relations (Section 2.3 from airs.md)
        // =====================================================================

        // REG_AS = 0 for register address space
        let reg_as = E::F::zero();

        // Program access (consume): read instruction from Program segment (I-type)
        // - enabler * Program(pc, inst_value_0, inst_value_1)
        // inst_value_0 = expected_opcode_id + pow2(8) * rd_addr + pow2(13) * rs1_addr
        // inst_value_1 = imm
        let inst_value_0 = expected_opcode_id
            + pow2(8) * cols.rd_addr.clone()
            + pow2(13) * cols.rs1_addr.clone();
        let inst_value_1 = imm;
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

        // Byte decomposition constraints (limb = lo + 256 * hi)
        // Only need to verify for bitwise ops since addi doesn't use bitwise lookups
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
        // - is_bitwise * Bitwise(rs1_byte[i], imm_byte[i], rd_byte[i], bitwise_id)
        for i in 0..4 {
            add_to_relation!(
                eval,
                self.relations.bitwise,
                -is_bitwise.clone(),
                rs1_bytes[i].clone(),
                sext_imm_bytes[i].clone(),
                rd_bytes[i].clone(),
                bitwise_id.clone()
            );
        }

        // Range check rd using range_check_16 (one lookup per 16-bit limb)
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
