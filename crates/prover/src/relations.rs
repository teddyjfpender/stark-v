//! LogUp relations for prover components.
//!
//! This module generates all lookup relations and preprocessed table infrastructure.

// Use lower POW bits in debug builds to speed up tests.
#[cfg(debug_assertions)]
pub const INTERACTION_POW_BITS: u32 = 1;
#[cfg(not(debug_assertions))]
pub const INTERACTION_POW_BITS: u32 = 10;

crate::relations! {
    relations {
        registers_state: pc, clk;
        // 2x16-bit limbs instead of 4x8-bit (5 elements instead of 7)
        memory_access: addr_space, addr, clk, limb_0, limb_1;
        // 2x16-bit limbs instead of 4x8-bit (3 elements instead of 5)
        program_access: addr, value_0, value_1;
        merkle: index, depth, value, root;
        poseidon2: state0, state1, state2, state3, state4, state5, state6, state7,
            state8, state9, state10, state11, state12, state13, state14, state15;
    }
    preprocessed {
        // Keep 8-bit bitwise - 16-bit limbs decompose to 8-bit for bitwise ops
        bitwise: a, b, result, op_id;
        range_check_20: value;
        // New 16-bit range check (single limb)
        range_check_16: value;
        // Keep 8-bit range checks for bitwise sub-decomposition
        range_check_8_8: limb_0, limb_1;
        // 15-bit range check for M31 validity (checks high limb < 2^15)
        range_check_m31: value;
    }
}
