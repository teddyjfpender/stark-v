//! Tests for run_with_input.

use guest_lib::programs::fib::{fib, FibResult};
use guest_lib::programs::keccak::{keccak256, KeccakResult};
use guest_lib::programs::sha2::{sha256, Sha2Result};
use prover::e2e::{ensure_guest_built, guest_bin_dir};
use runner::run_with_input;

const HASH_INPUT_LENGTHS: &[usize] = &[
    0, 1, 63, 64, 65, 127, 128, 129, 135, 136, 137, 511, 512, 513, 2048, 4092,
];

fn patterned_message(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index & 0xff) as u8).collect()
}

fn length_prefixed(message: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(4 + message.len());
    input.extend_from_slice(&(message.len() as u32).to_le_bytes());
    input.extend_from_slice(message);
    input
}

#[test]
fn test_run_with_input_fib() {
    ensure_guest_built();

    let elf_path = guest_bin_dir().join("fib_input");
    let elf_bytes =
        std::fs::read(&elf_path).unwrap_or_else(|e| panic!("Failed to read {elf_path:?}: {e}"));

    for n in [5u32, 10u32] {
        let input = n.to_le_bytes();
        let result =
            run_with_input(&elf_bytes, &input, 10_000_000).expect("Failed to run fib_input");
        let output = result
            .output
            .unwrap_or_else(|| panic!("No output for fib_input({n})"));
        let decoded: FibResult = postcard::from_bytes(&output).expect("Failed to decode output");
        assert_eq!(decoded, fib(n));
    }
}

#[test]
fn variable_hash_guests_match_host_across_boundaries() {
    ensure_guest_built();

    let sha_elf_path = guest_bin_dir().join("sha2_input");
    let sha_elf = std::fs::read(&sha_elf_path)
        .unwrap_or_else(|error| panic!("Failed to read {sha_elf_path:?}: {error}"));
    let keccak_elf_path = guest_bin_dir().join("keccak_input");
    let keccak_elf = std::fs::read(&keccak_elf_path)
        .unwrap_or_else(|error| panic!("Failed to read {keccak_elf_path:?}: {error}"));

    for &len in HASH_INPUT_LENGTHS {
        let message = patterned_message(len);
        let input = length_prefixed(&message);

        let sha_run = run_with_input(&sha_elf, &input, 100_000_000)
            .unwrap_or_else(|error| panic!("Failed to run sha2_input({len}): {error}"));
        let sha_output: Sha2Result = postcard::from_bytes(
            sha_run
                .output
                .as_deref()
                .unwrap_or_else(|| panic!("No output for sha2_input({len})")),
        )
        .unwrap_or_else(|error| panic!("Failed to decode sha2_input({len}): {error}"));
        assert_eq!(sha_output, sha256(&message), "sha2_input({len}) mismatch");

        let keccak_run = run_with_input(&keccak_elf, &input, 100_000_000)
            .unwrap_or_else(|error| panic!("Failed to run keccak_input({len}): {error}"));
        let keccak_output: KeccakResult = postcard::from_bytes(
            keccak_run
                .output
                .as_deref()
                .unwrap_or_else(|| panic!("No output for keccak_input({len})")),
        )
        .unwrap_or_else(|error| panic!("Failed to decode keccak_input({len}): {error}"));
        assert_eq!(
            keccak_output,
            keccak256(&message),
            "keccak_input({len}) mismatch"
        );
    }
}

#[test]
fn variable_hash_guests_clamp_declared_length_to_input_capacity() {
    ensure_guest_built();

    let expected_message = vec![0; 4092];
    let mut input = Vec::with_capacity(4096);
    input.extend_from_slice(&u32::MAX.to_le_bytes());
    input.extend_from_slice(&expected_message);

    let sha_elf_path = guest_bin_dir().join("sha2_input");
    let sha_elf = std::fs::read(&sha_elf_path)
        .unwrap_or_else(|error| panic!("Failed to read {sha_elf_path:?}: {error}"));
    let sha_run = run_with_input(&sha_elf, &input, 100_000_000)
        .expect("Failed to run capacity-clamped sha2_input");
    let sha_output: Sha2Result = postcard::from_bytes(
        sha_run
            .output
            .as_deref()
            .expect("No output for capacity-clamped sha2_input"),
    )
    .expect("Failed to decode capacity-clamped sha2_input");
    assert_eq!(sha_output, sha256(&expected_message));

    let keccak_elf_path = guest_bin_dir().join("keccak_input");
    let keccak_elf = std::fs::read(&keccak_elf_path)
        .unwrap_or_else(|error| panic!("Failed to read {keccak_elf_path:?}: {error}"));
    let keccak_run = run_with_input(&keccak_elf, &input, 100_000_000)
        .expect("Failed to run capacity-clamped keccak_input");
    let keccak_output: KeccakResult = postcard::from_bytes(
        keccak_run
            .output
            .as_deref()
            .expect("No output for capacity-clamped keccak_input"),
    )
    .expect("Failed to decode capacity-clamped keccak_input");
    assert_eq!(keccak_output, keccak256(&expected_message));
}
