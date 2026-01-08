//! Range check table for 16-bit values.
//!
//! Single column covering all values in `[0, 2^16)`.
//!
//! Total size: `2^16`.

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

/// Range check 16-bit table.
///
/// The table enumerates all values in `[0, 2^16)`.
pub struct Table;

impl PreprocessedTable for Table {
    const LOG_SIZE: u32 = 16;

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
            id: "range_check_16_value".into(),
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
}
