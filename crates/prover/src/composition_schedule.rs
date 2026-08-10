//! Canonical RV32IM component and constraint order used by composition stages.

pub(crate) const COMPONENT_COUNT: usize = 27;
pub(crate) const TOTAL_CONSTRAINTS: usize = 925;

pub(crate) const COMPONENT_NAMES: [&str; COMPONENT_COUNT] = [
    "auipc",
    "base_alu_imm",
    "base_alu_reg",
    "branch_eq",
    "branch_lt",
    "div",
    "jal",
    "jalr",
    "load_store",
    "lt_imm",
    "lt_reg",
    "lui",
    "mul",
    "mulh",
    "shifts_imm",
    "shifts_reg",
    "program",
    "memory",
    "merkle",
    "poseidon2",
    "clock_update",
    "bitwise",
    "range_check_20",
    "range_check_8_11",
    "range_check_8_8_4",
    "range_check_8_8",
    "range_check_m31",
];

pub(crate) const CONSTRAINT_COUNTS: [usize; COMPONENT_COUNT] = [
    6, 18, 23, 14, 30, 84, 6, 10, 51, 26, 27, 5, 17, 28, 61, 62, 4, 6, 7, 432, 2, 1, 1, 1, 1, 1, 1,
];
