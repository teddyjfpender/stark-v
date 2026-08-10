//! Preprocessed lookup tables for zkVM AIR constraints.
//!
//! Each table is constant across executions and is committed before the main
//! trace during proving. Multiplicity counters are driven from trace lookup
//! entries whose relation names appear in the `preprocessed` section of
//! [`crate::relations`].

pub mod bitwise;
pub mod range_check_20;
pub mod range_check_8_11;
pub mod range_check_8_8;
pub mod range_check_8_8_4;
pub mod range_check_m31;

pub use crate::relations::{Counter, Counters, PreProcessedTrace, PreprocessedTable};

#[cfg(test)]
mod counter_tests {
    use stwo::core::ColumnVec;
    use stwo::core::fields::m31::BaseField;
    use stwo::prover::backend::Column;
    use stwo::prover::backend::simd::SimdBackend;
    use stwo::prover::backend::simd::m31::PackedM31;
    use stwo::prover::poly::BitReversedOrder;
    use stwo::prover::poly::circle::CircleEvaluation;
    use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

    use super::{Counter, PreprocessedTable};

    const P: u32 = (1 << 31) - 1;

    struct TestTable;

    impl PreprocessedTable for TestTable {
        const LOG_SIZE: u32 = 4;

        fn index(values: &[PackedM31]) -> [u32; 16] {
            values[0].to_array().map(|value| value.0 & 0xf)
        }

        fn gen_columns() -> ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> {
            vec![]
        }

        fn column_ids() -> Vec<PreProcessedColumnId> {
            vec![]
        }
    }

    fn packed(raw: [u32; 16]) -> PackedM31 {
        PackedM31::from_array(raw.map(BaseField::from_u32_unchecked))
    }

    fn trace_words(counter: Counter<TestTable>) -> Vec<u32> {
        let trace = counter.into_trace();
        assert_eq!(trace.len(), 1);
        trace[0]
            .values
            .to_cpu()
            .iter()
            .map(|value| value.0)
            .collect()
    }

    #[test]
    fn counter_matches_reference_across_raw_words_collisions_and_merges() {
        let mut direct = Counter::<TestTable>::new();
        let mut partitions: [Counter<TestTable>; 9] = std::array::from_fn(|_| Counter::new());
        let mut expected = [0u32; 16];
        let mut state = 0x8d26_5f31_4a70_c9bdu64;

        for packed_row in 0..257usize {
            let mut numerators = [0u32; 16];
            let mut keys = [0u32; 16];
            for lane in 0..16 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                numerators[lane] = match (packed_row + lane) % 11 {
                    0 => 0,
                    1 => P,     // Raw P is the alternate representation of zero.
                    2 => P - 1, // -1 in M31.
                    _ => (state as u32) % P,
                };
                keys[lane] = match (packed_row + lane) % 13 {
                    0 => P,                          // Raw P canonicalizes to table index zero.
                    _ => ((state >> 32) as u32) & 3, // Deliberate repeated collisions.
                };

                let index = if keys[lane] == P {
                    0
                } else {
                    (keys[lane] & 0xf) as usize
                };
                let addend = numerators[lane] % P;
                expected[index] = (expected[index] + addend) % P;
            }

            let numerator = packed(numerators);
            let denominator = packed(keys);
            direct.register(numerator, &[denominator]);
            partitions[(packed_row * 5) % 7].register(numerator, &[denominator]);
        }

        let direct_words = trace_words(direct);
        let mut merged = Counter::<TestTable>::new();
        for partition in partitions {
            merged.merge(partition);
        }
        assert_eq!(direct_words, expected);
        assert_eq!(trace_words(merged), expected);
    }

    #[test]
    fn empty_and_raw_zero_counters_materialize_the_canonical_zero_trace() {
        let empty = trace_words(Counter::<TestTable>::new());
        assert_eq!(empty, vec![0; 1 << TestTable::LOG_SIZE]);

        let mut raw_zero = Counter::<TestTable>::new();
        raw_zero.register(packed([P; 16]), &[packed([7; 16])]);
        raw_zero.merge(Counter::new());
        assert_eq!(trace_words(raw_zero), empty);
    }
}
