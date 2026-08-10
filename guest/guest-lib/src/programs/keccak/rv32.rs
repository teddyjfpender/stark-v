//! RV32-oriented Keccak-256 implementation.
//!
//! Keccak-f[1600] follows FIPS 202 section 3.2. Each round reads one state and
//! writes the next, fusing Theta, Rho, Pi, and Chi so the intermediate B state
//! is never materialized. Two rounds alternate between the caller state and a
//! single scratch state. Inside the permutation, lanes 1, 2, 8, 12, 17, and 20
//! use the lane-complement representation from section 2.2 of the Keccak Team's
//! _Keccak implementation overview_; the public input and output states remain
//! canonical. This keeps the ordinary RV32I instruction semantics; it is not a
//! hash opcode or proof-system precompile.

const RATE: usize = 136;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

macro_rules! complemented_chi_row {
    (0, $output:expr, $base:expr, $iota:expr; $b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr) => {{
        let b0 = $b0;
        let b1 = $b1;
        let b2 = $b2;
        let b3 = $b3;
        let b4 = $b4;
        $output[$base] = b0 ^ (b1 | b2) ^ $iota;
        $output[$base + 1] = b1 ^ ((!b2) | b3);
        $output[$base + 2] = b2 ^ (b3 & b4);
        $output[$base + 3] = b3 ^ (b4 | b0);
        $output[$base + 4] = b4 ^ (b0 & b1);
    }};
    (1, $output:expr, $base:expr; $b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr) => {{
        let b0 = $b0;
        let b1 = $b1;
        let b2 = $b2;
        let b3 = $b3;
        let b4 = $b4;
        $output[$base] = b0 ^ (b1 | b2);
        $output[$base + 1] = b1 ^ (b2 & b3);
        $output[$base + 2] = b2 ^ (b3 | !b4);
        $output[$base + 3] = b3 ^ (b4 | b0);
        $output[$base + 4] = b4 ^ (b0 & b1);
    }};
    (2, $output:expr, $base:expr; $b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr) => {{
        let b0 = $b0;
        let b1 = $b1;
        let b2 = $b2;
        let b3 = $b3;
        let b4 = $b4;
        $output[$base] = b0 ^ (b1 | b2);
        $output[$base + 1] = b1 ^ (b2 & b3);
        $output[$base + 2] = b2 ^ ((!b3) & b4);
        $output[$base + 3] = (!b3) ^ (b4 | b0);
        $output[$base + 4] = b4 ^ (b0 & b1);
    }};
    (3, $output:expr, $base:expr; $b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr) => {{
        let b0 = $b0;
        let b1 = $b1;
        let b2 = $b2;
        let b3 = $b3;
        let b4 = $b4;
        $output[$base] = b0 ^ (b1 & b2);
        $output[$base + 1] = b1 ^ (b2 | b3);
        $output[$base + 2] = b2 ^ ((!b3) | b4);
        $output[$base + 3] = (!b3) ^ (b4 & b0);
        $output[$base + 4] = b4 ^ (b0 | b1);
    }};
    (4, $output:expr, $base:expr; $b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr) => {{
        let b0 = $b0;
        let b1 = $b1;
        let b2 = $b2;
        let b3 = $b3;
        let b4 = $b4;
        $output[$base] = b0 ^ ((!b1) & b2);
        $output[$base + 1] = (!b1) ^ (b2 | b3);
        $output[$base + 2] = b2 ^ (b3 & b4);
        $output[$base + 3] = b3 ^ (b4 | b0);
        $output[$base + 4] = b4 ^ (b0 & b1);
    }};
}

#[inline(always)]
fn round(input: &[u64; 25], output: &mut [u64; 25], iota: u64) {
    let c0 = input[0] ^ input[5] ^ input[10] ^ input[15] ^ input[20];
    let c1 = input[1] ^ input[6] ^ input[11] ^ input[16] ^ input[21];
    let c2 = input[2] ^ input[7] ^ input[12] ^ input[17] ^ input[22];
    let c3 = input[3] ^ input[8] ^ input[13] ^ input[18] ^ input[23];
    let c4 = input[4] ^ input[9] ^ input[14] ^ input[19] ^ input[24];

    let d0 = c4 ^ c1.rotate_left(1);
    let d1 = c0 ^ c2.rotate_left(1);
    let d2 = c1 ^ c3.rotate_left(1);
    let d3 = c2 ^ c4.rotate_left(1);
    let d4 = c3 ^ c0.rotate_left(1);

    complemented_chi_row!(
        0, output, 0, iota;
        input[0] ^ d0,
        (input[6] ^ d1).rotate_left(44),
        (input[12] ^ d2).rotate_left(43),
        (input[18] ^ d3).rotate_left(21),
        (input[24] ^ d4).rotate_left(14)
    );
    complemented_chi_row!(
        1, output, 5;
        (input[3] ^ d3).rotate_left(28),
        (input[9] ^ d4).rotate_left(20),
        (input[10] ^ d0).rotate_left(3),
        (input[16] ^ d1).rotate_left(45),
        (input[22] ^ d2).rotate_left(61)
    );
    complemented_chi_row!(
        2, output, 10;
        (input[1] ^ d1).rotate_left(1),
        (input[7] ^ d2).rotate_left(6),
        (input[13] ^ d3).rotate_left(25),
        (input[19] ^ d4).rotate_left(8),
        (input[20] ^ d0).rotate_left(18)
    );
    complemented_chi_row!(
        3, output, 15;
        (input[4] ^ d4).rotate_left(27),
        (input[5] ^ d0).rotate_left(36),
        (input[11] ^ d1).rotate_left(10),
        (input[17] ^ d2).rotate_left(15),
        (input[23] ^ d3).rotate_left(56)
    );
    complemented_chi_row!(
        4, output, 20;
        (input[2] ^ d2).rotate_left(62),
        (input[8] ^ d3).rotate_left(55),
        (input[14] ^ d4).rotate_left(39),
        (input[15] ^ d0).rotate_left(41),
        (input[21] ^ d1).rotate_left(2)
    );
}

#[inline(always)]
fn toggle_complemented_lanes(state: &mut [u64; 25]) {
    state[1] = !state[1];
    state[2] = !state[2];
    state[8] = !state[8];
    state[12] = !state[12];
    state[17] = !state[17];
    state[20] = !state[20];
}

/// Apply Keccak-f[1600] in place.
#[inline(never)]
pub(crate) fn f1600(state: &mut [u64; 25]) {
    let mut scratch = [0u64; 25];
    toggle_complemented_lanes(state);
    for constants in ROUND_CONSTANTS.chunks_exact(2) {
        round(state, &mut scratch, constants[0]);
        round(&scratch, state, constants[1]);
    }
    toggle_complemented_lanes(state);
}

#[inline]
fn xor_rate_block(state: &mut [u64; 25], block: &[u8]) {
    debug_assert_eq!(block.len(), RATE);
    for (lane, bytes) in state[..RATE / 8].iter_mut().zip(block.chunks_exact(8)) {
        let bytes: [u8; 8] = bytes.try_into().expect("rate chunks are eight bytes");
        *lane ^= u64::from_le_bytes(bytes);
    }
}

#[inline]
fn xor_final_block(state: &mut [u64; 25], input: &[u8]) {
    debug_assert!(input.len() < RATE);

    let mut chunks = input.chunks_exact(8);
    for (lane, bytes) in state.iter_mut().zip(chunks.by_ref()) {
        let bytes: [u8; 8] = bytes.try_into().expect("input chunks are eight bytes");
        *lane ^= u64::from_le_bytes(bytes);
    }

    let tail = chunks.remainder();
    let mut final_lane = 0u64;
    for (index, &byte) in tail.iter().enumerate() {
        final_lane |= u64::from(byte) << (index * 8);
    }
    final_lane ^= 1u64 << (tail.len() * 8);
    state[input.len() / 8] ^= final_lane;
    state[RATE / 8 - 1] ^= 0x8000_0000_0000_0000;
}

/// Compute legacy Keccak-256 (`0x01` domain suffix, 136-byte rate).
pub(crate) fn keccak256(mut input: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];

    while input.len() >= RATE {
        let (block, rest) = input.split_at(RATE);
        xor_rate_block(&mut state, block);
        f1600(&mut state);
        input = rest;
    }

    xor_final_block(&mut state, input);
    f1600(&mut state);

    let mut digest = [0u8; 32];
    for (output, lane) in digest.chunks_exact_mut(8).zip(state.iter()) {
        output.copy_from_slice(&lane.to_le_bytes());
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Keccak256};

    fn next_random(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    fn assert_permutation(mut state: [u64; 25]) {
        let mut expected = state;
        keccak::f1600(&mut expected);
        f1600(&mut state);
        assert_eq!(state, expected);
    }

    fn assert_hash(input: &[u8]) {
        let expected: [u8; 32] = Keccak256::digest(input).into();
        assert_eq!(keccak256(input), expected, "length {}", input.len());
    }

    #[test]
    fn permutation_matches_rustcrypto_reference() {
        assert_permutation([0; 25]);
        assert_permutation([u64::MAX; 25]);

        let mut single_bit = [0; 25];
        single_bit[0] = 1;
        assert_permutation(single_bit);

        for lane in 0..25 {
            let mut state = [0; 25];
            state[lane] = 1u64 << ((lane * 13) & 63);
            assert_permutation(state);
        }

        let mut seed = 0x4b65_6363_616b_4651;
        for _ in 0..64 {
            let mut state = [0; 25];
            for lane in &mut state {
                *lane = next_random(&mut seed);
            }
            assert_permutation(state);
        }
    }

    #[test]
    fn hash_matches_rustcrypto_reference() {
        for len in [0, 1, 7, 8, 9, 134, 135, 136, 137, 272, 408, 2048, 4092] {
            let input: Vec<u8> = (0..len).map(|index| (index & 0xff) as u8).collect();
            assert_hash(&input);
        }

        let mut seed = 0x5370_6f6e_6765_4651;
        for _ in 0..32 {
            let len = (next_random(&mut seed) as usize) % 4093;
            let input: Vec<u8> = (0..len).map(|_| next_random(&mut seed) as u8).collect();
            assert_hash(&input);
        }
    }
}
