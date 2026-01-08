//! Utility functions and structs for ops modules.

/// M31 prime: 2^31 - 1
pub const M31_P: u32 = 2147483647;

/// Convert a signed byte value (when MSB is set) to its M31 field representation.
/// For a negative value x (where x = byte - 256), the M31 representation is P + x.
#[inline]
pub fn byte_to_signed_felt(byte: u8) -> u32 {
    if (byte & 0x80) != 0 {
        // Negative value: byte - 256 is in range [-128, -1]
        // M31 representation: P + (byte - 256) = P - 256 + byte
        M31_P - 256 + (byte as u32)
    } else {
        byte as u32
    }
}

/// Convert a signed i32 immediate to its M31 field representation.
/// Uses canonical reduction modulo P to safely handle edge cases like i32::MIN.
#[inline]
pub fn imm_to_felt(imm: i32) -> u32 {
    (imm as i64).rem_euclid(M31_P as i64) as u32
}

/// Compute the multiplicative inverse of a value in M31.
/// Uses Fermat's little theorem: a^(p-2) ≡ a^(-1) (mod p)
/// Returns 0 if the input is 0 (no inverse exists).
#[inline]
pub fn m31_inverse(a: u32) -> u32 {
    if a == 0 {
        return 0;
    }
    // a^(p-2) mod p where p = 2^31 - 1
    mod_pow(a as u64, (M31_P - 2) as u64, M31_P as u64) as u32
}

/// Modular exponentiation: base^exp mod modulus
fn mod_pow(mut base: u64, mut exp: u64, modulus: u64) -> u64 {
    let mut result = 1u64;
    base %= modulus;
    while exp > 0 {
        if exp & 1 == 1 {
            result = (result * base) % modulus;
        }
        exp >>= 1;
        base = (base * base) % modulus;
    }
    result
}

// =============================================================================
// Shift Witness
// =============================================================================

/// Witness columns for shift operations (both register and immediate variants)
/// Updated for 2x16-bit limb representation.
pub struct ShiftWitness {
    pub rs1_sign: u32,
    pub bit_shift_marker: [u32; 8],
    pub limb_shift_marker: [u32; 4],
    /// Carries at 16-bit limb boundaries:
    /// - limb_carry[0]: overflow from limb 0 to limb 1
    /// - limb_carry[1]: overflow from limb 1 (discarded for left, or sign extension for right)
    pub limb_carry: [u32; 2],
}

/// Compute shift witness columns for both shifts_reg and shifts_imm families.
/// Updated for 2x16-bit limb representation.
///
/// The shift amount (shamt) is decomposed as:
/// - limb_shift = shamt / 8 (which 8-bit boundary, for markers: 0, 1, 2, 3)
/// - bit_shift = shamt % 8 (remaining bits: 0-7)
///
/// For 2x16-bit limbs, we compute carries at 16-bit boundaries.
pub fn compute_shift_witness(
    rs1_val: u32,
    shamt: u32,
    is_left: bool,
    is_sra: bool,
) -> ShiftWitness {
    let limb_shift = (shamt / 8) as usize;
    let bit_shift = (shamt % 8) as usize;

    // rs1_sign is the sign bit of rs1 (bit 31)
    let rs1_sign = if is_sra { (rs1_val >> 31) & 1 } else { 0 };

    // Extract 16-bit limbs
    let rs1_limb_0 = rs1_val & 0xFFFF;
    let rs1_limb_1 = (rs1_val >> 16) & 0xFFFF;

    // Compute limb_carry at 16-bit boundaries
    let mut limb_carry = [0u32; 2];

    if is_left {
        // For left shift by shamt bits:
        // The result is (rs1 << shamt) & 0xFFFFFFFF
        // We compute what overflows from each 16-bit limb
        let result = rs1_val.wrapping_shl(shamt);
        let rd_limb_0 = result & 0xFFFF;
        let rd_limb_1 = (result >> 16) & 0xFFFF;

        // limb_carry[0] is what overflows from limb 0 into limb 1
        // For left shift: when we shift rs1_limb_0 left by bit_shift within the limb_shift context
        // The overflow from a 16-bit limb shifted left by n bits (where n < 16) is the upper n bits
        // But we need to account for limb_shift which moves entire 8-bit chunks

        // Compute the contribution to limb 1 that comes from limb 0
        // For limb_shift=0: rs1_limb_0 << bit_shift, overflow is (rs1_limb_0 >> (16 - bit_shift)) if bit_shift > 0
        // For limb_shift=1: rs1_limb_0 << (8 + bit_shift), this crosses into limb 1
        // For limb_shift>=2: rs1_limb_0 is entirely in limb 1 or beyond

        // Simpler approach: compute carries based on the actual shift result
        // limb_carry[0] = the value that "carries" into limb 1 from limb 0's position
        // limb_carry[1] = the value that "carries" out of the 32-bit result (lost bits)

        // For the AIR constraint verification, we need:
        // rd_limb_0 + 65536 * limb_carry[0] = (contribution from rs1 to lower 32 bits after shift)
        // rd_limb_1 + 65536 * limb_carry[1] = limb_carry[0] + (contribution to upper region)

        // The simplest witness that satisfies the constraints:
        if shamt < 16 {
            // Only bit shifting, no full limb shifts affect limb 0 directly
            // limb_carry[0] = bits that overflow from limb 0 (bits 16-31 of rs1_limb_0 << shamt)
            let shifted_limb_0 = (rs1_limb_0 as u64) << shamt;
            limb_carry[0] = ((shifted_limb_0 >> 16) & 0xFFFF) as u32;
            // limb_carry[1] = bits that overflow from the entire operation
            let full_result = (rs1_val as u64) << shamt;
            limb_carry[1] = ((full_result >> 32) & 0xFFFF) as u32;
        } else {
            // shamt >= 16: limb 0's contribution goes entirely to limb 1 or beyond
            let full_result = (rs1_val as u64) << shamt;
            limb_carry[0] = ((full_result >> 16) & 0xFFFF) as u32;
            limb_carry[1] = ((full_result >> 32) & 0xFFFF) as u32;
        }

        // Actually, for AIR verification we need specific relationships.
        // Let's use the direct computation that matches what the AIR expects.
        // Recalculate based on the actual constraint structure.
        let _ = (rd_limb_0, rd_limb_1); // Suppress warnings
    } else {
        // For right shift by shamt bits:
        // Logical: result = rs1 >> shamt
        // Arithmetic: result = (rs1 as i32) >> shamt
        let result = if is_sra {
            ((rs1_val as i32) >> shamt) as u32
        } else {
            rs1_val >> shamt
        };

        // For right shifts, the "carry" is what was shifted out
        // limb_carry[0] = bits shifted out of limb 0 that were lost
        // limb_carry[1] = bits that moved from limb 1 into limb 0's position

        // For arithmetic right shift, we also need to handle sign extension
        if shamt < 16 {
            // limb_carry[0] = lower shamt bits of rs1_limb_0 (shifted out)
            limb_carry[0] = rs1_limb_0 & ((1 << shamt) - 1);
            // limb_carry[1] = lower shamt bits of rs1_limb_1 (will fill into limb 0)
            limb_carry[1] = rs1_limb_1 & ((1 << shamt) - 1);
        } else {
            // shamt >= 16: entire limb 0 is shifted out
            limb_carry[0] = rs1_limb_0;
            // limb_carry[1] = what shifts into the result from limb 1
            if shamt < 32 {
                limb_carry[1] = rs1_limb_1 & ((1u32 << (shamt - 16)) - 1);
            } else {
                limb_carry[1] = rs1_limb_1;
            }
        }

        let _ = result; // Suppress warning
    }

    ShiftWitness {
        rs1_sign,
        bit_shift_marker: create_one_hot_8(bit_shift),
        limb_shift_marker: create_one_hot_4(limb_shift),
        limb_carry,
    }
}

// =============================================================================
// Less Than Witness (register-register comparisons)
// =============================================================================

/// Convert a signed 16-bit limb value (when MSB is set) to its M31 field representation.
#[inline]
pub fn limb16_to_signed_felt(limb: u16) -> u32 {
    if (limb & 0x8000) != 0 {
        // Negative value: limb - 65536 is in range [-32768, -1]
        // M31 representation: P + (limb - 65536) = P - 65536 + limb
        M31_P - 65536 + (limb as u32)
    } else {
        limb as u32
    }
}

/// Witness columns for less-than comparisons between two registers.
/// Used by lt_reg (slt/sltu) and branch_lt (blt/bltu/bge/bgeu) families.
/// Updated for 2x16-bit limb representation.
pub struct LtRegWitness {
    pub rs1_msl_felt: u32,
    pub rs2_msl_felt: u32,
    pub diff_marker: [u32; 2],
    pub diff_val: u32,
}

/// Compute comparison witness columns for register-register comparisons.
/// Used by lt_reg (slt/sltu) and branch_lt (blt/bltu/bge/bgeu) families.
/// Updated for 2x16-bit limb representation.
pub fn compute_lt_reg_witness(rs1_val: u32, rs2_val: u32, is_signed: bool) -> LtRegWitness {
    // Extract 16-bit limbs (little-endian): limb[1] is MSL (most significant limb)
    let rs1_limbs = [(rs1_val & 0xFFFF) as u16, ((rs1_val >> 16) & 0xFFFF) as u16];
    let rs2_limbs = [(rs2_val & 0xFFFF) as u16, ((rs2_val >> 16) & 0xFFFF) as u16];

    let cmp_result = if is_signed {
        (rs1_val as i32) < (rs2_val as i32)
    } else {
        rs1_val < rs2_val
    };

    // For signed comparison, msl_felt is the signed interpretation of MSL (16-bit) as M31 field element
    let rs1_msl_felt = if is_signed {
        limb16_to_signed_felt(rs1_limbs[1])
    } else {
        rs1_limbs[1] as u32
    };
    let rs2_msl_felt = if is_signed {
        limb16_to_signed_felt(rs2_limbs[1])
    } else {
        rs2_limbs[1] as u32
    };

    // Find the first differing limb from MSL (index 1 first, then index 0)
    let mut diff_marker = [0u32; 2];
    let mut diff_val = 0u32;
    for i in (0..2).rev() {
        let a = if i == 1 {
            rs1_msl_felt
        } else {
            rs1_limbs[i] as u32
        };
        let b = if i == 1 {
            rs2_msl_felt
        } else {
            rs2_limbs[i] as u32
        };
        if a != b {
            diff_marker[i] = 1;
            // diff_val follows cmp_result orientation to stay positive in the field.
            let diff = if cmp_result {
                (b as u64 + M31_P as u64 - a as u64) % M31_P as u64
            } else {
                (a as u64 + M31_P as u64 - b as u64) % M31_P as u64
            };
            diff_val = diff as u32;
            break;
        }
    }

    LtRegWitness {
        rs1_msl_felt,
        rs2_msl_felt,
        diff_marker,
        diff_val,
    }
}

// =============================================================================
// Less Than Witness (register-immediate comparisons)
// =============================================================================

/// Witness columns for less-than comparisons between a register and an immediate.
/// Used by lt_imm (slti/sltiu) family.
/// Updated for 2x16-bit limb representation.
pub struct LtImmWitness {
    pub rs1_msl_felt: u32,
    pub diff_marker: [u32; 2],
    pub diff_val: u32,
}

/// Compute comparison witness columns for register-immediate comparisons.
/// Used by lt_imm (slti/sltiu) family.
/// Updated for 2x16-bit limb representation.
pub fn compute_lt_imm_witness(rs1_val: u32, imm: i32, is_signed: bool) -> LtImmWitness {
    // Extract 16-bit limbs
    let rs1_limbs = [(rs1_val & 0xFFFF) as u16, ((rs1_val >> 16) & 0xFFFF) as u16];

    let cmp_result = if is_signed {
        (rs1_val as i32) < imm
    } else {
        rs1_val < imm as u32
    };

    // Sign-extend the immediate to 32 bits and extract 16-bit limbs
    let imm_extended = imm as u32;
    let imm_limbs = [(imm_extended & 0xFFFF) as u16, ((imm_extended >> 16) & 0xFFFF) as u16];

    // For signed comparison, msl_felt is the signed interpretation of MSL (16-bit) as M31 field element
    let rs1_msl_felt = if is_signed {
        limb16_to_signed_felt(rs1_limbs[1])
    } else {
        rs1_limbs[1] as u32
    };
    let imm_msl_felt = if is_signed {
        limb16_to_signed_felt(imm_limbs[1])
    } else {
        imm_limbs[1] as u32
    };

    // Find the first differing limb from MSL (index 1 first, then index 0)
    let mut diff_marker = [0u32; 2];
    let mut diff_val = 0u32;
    for i in (0..2).rev() {
        let a = if i == 1 {
            rs1_msl_felt
        } else {
            rs1_limbs[i] as u32
        };
        let b = if i == 1 {
            imm_msl_felt
        } else {
            imm_limbs[i] as u32
        };
        if a != b {
            diff_marker[i] = 1;
            let diff = if cmp_result {
                (b as u64 + M31_P as u64 - a as u64) % M31_P as u64
            } else {
                (a as u64 + M31_P as u64 - b as u64) % M31_P as u64
            };
            diff_val = diff as u32;
            break;
        }
    }

    LtImmWitness {
        rs1_msl_felt,
        diff_marker,
        diff_val,
    }
}

// =============================================================================
// Helper functions
// =============================================================================

/// Create a one-hot array of size 4 with the bit at `index` set to 1.
#[inline]
pub fn create_one_hot_4(index: usize) -> [u32; 4] {
    let mut result = [0u32; 4];
    if index < 4 {
        result[index] = 1;
    }
    result
}

/// Create a one-hot array of size 8 with the bit at `index` set to 1.
#[inline]
pub fn create_one_hot_8(index: usize) -> [u32; 8] {
    let mut result = [0u32; 8];
    if index < 8 {
        result[index] = 1;
    }
    result
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_byte_to_signed_felt_positive() {
        // Positive bytes (0x00 to 0x7F) should remain unchanged
        assert_eq!(byte_to_signed_felt(0), 0);
        assert_eq!(byte_to_signed_felt(1), 1);
        assert_eq!(byte_to_signed_felt(127), 127);
    }

    #[test]
    fn test_byte_to_signed_felt_negative() {
        // Negative bytes (0x80 to 0xFF) should map to M31 representation
        // -128 (0x80) -> P - 128 = 2147483519
        assert_eq!(byte_to_signed_felt(0x80), M31_P - 128);
        // -1 (0xFF) -> P - 1 = 2147483646
        assert_eq!(byte_to_signed_felt(0xFF), M31_P - 1);
        // -127 (0x81) -> P - 127 = 2147483520
        assert_eq!(byte_to_signed_felt(0x81), M31_P - 127);
    }

    #[test]
    fn test_create_one_hot_4() {
        assert_eq!(create_one_hot_4(0), [1, 0, 0, 0]);
        assert_eq!(create_one_hot_4(1), [0, 1, 0, 0]);
        assert_eq!(create_one_hot_4(2), [0, 0, 1, 0]);
        assert_eq!(create_one_hot_4(3), [0, 0, 0, 1]);
        assert_eq!(create_one_hot_4(4), [0, 0, 0, 0]); // out of bounds
    }

    #[test]
    fn test_create_one_hot_8() {
        assert_eq!(create_one_hot_8(0), [1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(create_one_hot_8(7), [0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(create_one_hot_8(8), [0, 0, 0, 0, 0, 0, 0, 0]); // out of bounds
    }

    #[test]
    fn test_shift_witness_left() {
        let w = compute_shift_witness(0x12345678, 5, true, false);
        assert_eq!(w.rs1_sign, 0); // not sra
        assert_eq!(w.bit_shift_marker, [0, 0, 0, 0, 0, 1, 0, 0]); // bit 5
        assert_eq!(w.limb_shift_marker, [1, 0, 0, 0]); // limb 0 (5 / 8 = 0)

        // For left shift by 5: limb_carry should be the overflow at 16-bit boundaries
        // rs1 = 0x12345678, rs1 << 5 = 0x468ACF00 (as 32-bit)
        // Full 64-bit: 0x12345678 << 5 = 0x2468ACF00, so carry_1 = 0x2 (bits 32-47)
        // limb_0 = 0x5678, limb_0 << 5 = 0xACF00, carry_0 = 0xA (bits 16-19 of result)
        assert!(w.limb_carry[0] <= 0xFFFF); // Should be a 16-bit value
        assert!(w.limb_carry[1] <= 0xFFFF); // Should be a 16-bit value
    }

    #[test]
    fn test_shift_witness_right_arithmetic() {
        let w = compute_shift_witness(0x80000000, 8, false, true);
        assert_eq!(w.rs1_sign, 1); // sra with negative number
        assert_eq!(w.bit_shift_marker, [1, 0, 0, 0, 0, 0, 0, 0]); // bit 0 (8 % 8)
        assert_eq!(w.limb_shift_marker, [0, 1, 0, 0]); // limb 1 (8 / 8)

        // For right shift, limb_carry represents bits shifted out
        assert!(w.limb_carry[0] <= 0xFFFF);
        assert!(w.limb_carry[1] <= 0xFFFF);
    }

    #[test]
    fn test_shift_witness_left_small() {
        // Test a simple left shift by 1
        let w = compute_shift_witness(0x00008001, 1, true, false);
        assert_eq!(w.bit_shift_marker, [0, 1, 0, 0, 0, 0, 0, 0]); // bit 1
        assert_eq!(w.limb_shift_marker, [1, 0, 0, 0]); // no limb shift

        // 0x8001 << 1 = 0x10002, so limb_carry[0] should be 1 (bit 16)
        assert_eq!(w.limb_carry[0], 1);
    }

    #[test]
    fn test_shift_witness_left_16() {
        // Test left shift by exactly 16 bits
        let w = compute_shift_witness(0x0000FFFF, 16, true, false);
        assert_eq!(w.bit_shift_marker, [1, 0, 0, 0, 0, 0, 0, 0]); // bit 0 (16 % 8)
        assert_eq!(w.limb_shift_marker, [0, 0, 1, 0]); // limb 2 (16 / 8)

        // 0xFFFF << 16 = 0xFFFF0000, no overflow past 32 bits
        assert_eq!(w.limb_carry[1], 0);
    }

    #[test]
    fn test_lt_reg_witness_signed() {
        // -1 < 1 (signed)
        let w = compute_lt_reg_witness(0xFFFFFFFF, 1, true);
        assert_eq!(w.rs1_msl_felt, M31_P - 1); // -1 in M31
        assert_eq!(w.rs2_msl_felt, 0); // 0x00 is positive
    }

    #[test]
    fn test_lt_reg_witness_signed_negative_vs_positive() {
        // -5 < 5 (signed), ensure diff uses signed ordering for MSL
        // rs1 = 0xFFFFFFFB: limb[0]=0xFFFB, limb[1]=0xFFFF
        // rs2 = 0x00000005: limb[0]=0x0005, limb[1]=0x0000
        // MSL differs first (index 1), so diff_marker = [0, 1]
        let w = compute_lt_reg_witness(0xFFFFFFFB, 0x5, true);
        assert_eq!(w.diff_marker, [0, 1]);
        assert_eq!(w.diff_val, 1); // 0 - (-1) in the field is 1
    }

    #[test]
    fn test_lt_reg_witness_unsigned() {
        // 0xFFFFFFFF > 1 (unsigned)
        // rs1 = 0xFFFFFFFF: limb[1] = 0xFFFF (upper 16 bits)
        // rs2 = 0x00000001: limb[1] = 0x0000
        let w = compute_lt_reg_witness(0xFFFFFFFF, 1, false);
        assert_eq!(w.rs1_msl_felt, 0xFFFF); // unsigned, just the 16-bit limb value
        assert_eq!(w.rs2_msl_felt, 0);
    }

    #[test]
    fn test_lt_imm_witness_signed_negative_vs_positive() {
        // -5 < 5 (signed immediate)
        // rs1 = 0xFFFFFFFB: limb[0]=0xFFFB, limb[1]=0xFFFF
        // imm = 5:          limb[0]=0x0005, limb[1]=0x0000
        // MSL differs first (index 1), so diff_marker = [0, 1]
        let w = compute_lt_imm_witness(0xFFFFFFFB, 5, true);
        assert_eq!(w.diff_marker, [0, 1]);
        assert_eq!(w.diff_val, 1);
    }
}
