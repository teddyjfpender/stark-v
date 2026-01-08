//! Range check table for M31 validity of 2×16-bit limb values.
//!
//! # Purpose
//!
//! Validates that the high 16-bit limb of a 32-bit value is < 2^15,
//! ensuring the full value is a valid M31 field element.
//!
//! # M31 Field Bounds
//!
//! - M31 modulus: p = 2³¹ - 1 = 0x7FFFFFFF
//! - Valid range: [0, 2³¹ - 2]
//!
//! # 2×16-bit Limb Decomposition
//!
//! A 32-bit value v is decomposed into 2 limbs:
//! ```text
//! v = limb_0 + limb_1 * 2^16
//!     [0,65535]  [0,65535]
//! ```
//!
//! For v to be a valid M31 (< 2^31 - 1):
//! - If limb_1 < 2^15 (32768), then v < 2^31, so valid
//! - If limb_1 >= 2^15, then v >= 2^31, so invalid
//!
//! # Table Contents
//!
//! Contains 2¹⁵ entries with values 0 to 32767.
//! This checks that limb_1 < 2^15.

use simd::aligned_vec;
use stwo::core::ColumnVec;
use stwo::core::fields::m31::BaseField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::backend::simd::m31::PackedM31;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use crate::preprocessed::PreprocessedTable;

/// Range check table for 15-bit values (0 to 32767).
///
/// Used to verify that the high limb of a 2×16-bit value is < 2^15,
/// ensuring the full 32-bit value is a valid M31 field element.
pub struct Table;

impl PreprocessedTable for Table {
    const LOG_SIZE: u32 = 15;

    #[inline]
    fn index(values: &[PackedM31]) -> [u32; 16] {
        let v0 = values[0].to_array();
        std::array::from_fn(|i| v0[i].0)
    }

    fn gen_columns() -> ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> {
        let domain = CanonicCoset::new(Self::LOG_SIZE).circle_domain();
        let size = 1 << Self::LOG_SIZE;

        let mut value = aligned_vec![0u32; size];
        for i in 0..size {
            value[i] = i as u32;
        }

        vec![CircleEvaluation::new(domain, BaseColumn::from(value))]
    }

    fn column_ids() -> Vec<PreProcessedColumnId> {
        vec![PreProcessedColumnId {
            id: "range_check_m31_value".into(),
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stwo::prover::backend::Column;

    /// Test that gen_columns[index(values)] == values for all valid indices.
    #[test]
    fn test_index_roundtrip() {
        let columns = Table::gen_columns();
        let col_value = columns[0].values.to_cpu();

        for index in 0..col_value.len() {
            let v0 = col_value[index];
            let packed_v0 = PackedM31::broadcast(v0);
            let values = [packed_v0];
            let computed_indices = Table::index(&values);

            assert_eq!(
                computed_indices[0], index as u32,
                "index mismatch at idx {index}"
            );
        }
    }

    #[test]
    fn test_covers_15_bit_range() {
        let columns = Table::gen_columns();
        let col_value = columns[0].values.to_cpu();

        // Should contain values 0 to 32767
        assert_eq!(col_value.len(), 1 << 15);
        for i in 0..col_value.len() {
            assert_eq!(col_value[i].0, i as u32);
        }
    }
}
