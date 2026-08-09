//! SHA256 with variable-length input - demonstrates using guest_lib::io for byte input.
//!
//! Input format: first 4 bytes are length (u32 little-endian), followed by the message bytes.

#![no_std]
#![no_main]

guest_bin::guest_main!({
    // Input format: [len: u32][data: u8...]
    // First read the length prefix (4 bytes).
    let len = unsafe { guest_lib::io::read_input_u32() } as usize;

    // Hash the committed input region directly. `input_bytes_at` clamps the
    // declared length to the linker-defined capacity after the prefix. A
    // proof-producing caller must supply all `min(len, 4092)` payload bytes.
    let data = unsafe { guest_lib::io::input_bytes_at(4, len) };

    guest_lib::programs::sha2::sha256(data)
});
