use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::Ident;

use super::input::to_pascal_case;

struct ProceduralLookupSpec {
    log_size: u32,
    arity: usize,
    row_values: TokenStream2,
}

/// Canonical row formulas for the fixed preprocessed tables used by the
/// Stark-V relation registry. These deliberately do not call
/// `Table::gen_columns()`: exhaustive tests compare the procedural source to
/// that existing implementation before it may serve as a resident source.
fn procedural_lookup_spec(name: &Ident) -> Option<ProceduralLookupSpec> {
    let spec = match name.to_string().as_str() {
        "bitwise" => ProceduralLookupSpec {
            log_size: 18,
            arity: 4,
            row_values: quote! {{
                let lhs = index & 0xff;
                let rhs = (index >> 8) & 0xff;
                let op_id = (index >> 16) & 0x03;
                let result = match op_id {
                    0 => lhs & rhs,
                    1 => lhs | rhs,
                    2 => lhs ^ rhs,
                    3 => 0,
                    _ => unreachable!(),
                };
                [lhs, rhs, result, op_id]
            }},
        },
        "range_check_20" => ProceduralLookupSpec {
            log_size: 20,
            arity: 1,
            row_values: quote! { [index] },
        },
        "range_check_8_11" => ProceduralLookupSpec {
            log_size: 19,
            arity: 2,
            row_values: quote! { [index & 0xff, (index >> 8) & 0x7ff] },
        },
        "range_check_8_8_4" => ProceduralLookupSpec {
            log_size: 20,
            arity: 3,
            row_values: quote! {
                [index & 0xff, (index >> 8) & 0xff, (index >> 16) & 0x0f]
            },
        },
        "range_check_8_8" => ProceduralLookupSpec {
            log_size: 16,
            arity: 2,
            row_values: quote! { [index & 0xff, (index >> 8) & 0xff] },
        },
        "range_check_m31" => ProceduralLookupSpec {
            log_size: 15,
            arity: 2,
            row_values: quote! {{
                // The final row substitutes (0, 0) for the forbidden
                // representative (255, 127) == P's boundary limbs.
                if index == (1u32 << 15) - 1 {
                    [0, 0]
                } else {
                    [index & 0xff, (index >> 8) & 0x7f]
                }
            }},
        },
        _ => return None,
    };
    Some(spec)
}

pub(super) fn render_lookup_components(tables: &[Ident]) -> TokenStream2 {
    // Lookup components are generated beside trace components because they prove counter-backed multiplicities.
    let inner_modules = tables.iter().map(|table| {
        let Some(spec) = procedural_lookup_spec(table) else {
            let message = format!(
                "lookup component `{table}` needs an explicit procedural row specification"
            );
            return quote! { compile_error!(#message); };
        };
        let log_size = spec.log_size;
        let arity = spec.arity;
        let row_values = spec.row_values;
        let relation_variant = format_ident!("{}", to_pascal_case(&table.to_string()));
        let schema = format!(
            "stark-v-preprocessed-interaction-v1\0{}\0{}\0{}\0{}\0sum(alpha^i*value_i)-z\0cumulative-final-scan",
            table,
            log_size,
            arity,
            row_values
        );
        let digest = crate::trace_tables::schema_digest(schema.as_bytes());
        let digest_bytes = digest.iter();
        let boundary_assertion = match table.to_string().as_str() {
            "bitwise" => quote! {
                let row = super::witness::procedural_preprocessed_row((3usize << 16) >> 4);
                let result = row[2].to_array();
                let op_id = row[3].to_array();
                assert!(result.iter().all(|value| value.0 == 0));
                assert!(op_id.iter().all(|value| value.0 == 3));
            },
            "range_check_m31" => quote! {
                let row = super::witness::procedural_preprocessed_row(((1usize << 15) - 1) >> 4);
                let lane = (1usize << 15) - 1;
                let lane = lane & (stwo::prover::backend::simd::m31::N_LANES - 1);
                assert_eq!(row[0].to_array()[lane].0, 0);
                assert_eq!(row[1].to_array()[lane].0, 0);
            },
            _ => quote! {},
        };
        quote! {
            pub mod #table {
                //! Lookup multiplicity component for a preprocessed table.

                pub mod air {
                    use stwo_constraint_framework::{
                        EvalAtRow, FrameworkComponent, FrameworkEval, RelationEntry,
                    };
                    use crate::preprocessed::PreprocessedTable;
                    use crate::relations::Relations;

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
                            let multiplicity = eval.next_trace_mask();
                            let column_ids = crate::preprocessed::#table::Table::column_ids();
                            let preprocessed_cols: Vec<E::F> = column_ids
                                .iter()
                                .map(|id| eval.get_preprocessed_column(id.clone()))
                                .collect();

                            // The lookup component emits the stored multiplicity so trace-backed consumers balance it.
                            eval.add_to_relation(RelationEntry::new(
                                &self.relations.#table,
                                -E::EF::from(multiplicity),
                                &preprocessed_cols,
                            ));

                            eval.finalize_logup_in_pairs();
                            eval
                        }
                    }
                }

                pub mod witness {
                    use num_traits::Zero;
                    use stwo::core::ColumnVec;
                    use stwo::core::fields::m31::BaseField;
                    use stwo::core::fields::qm31::QM31;
                    use stwo::prover::backend::simd::SimdBackend;
                    use stwo::prover::backend::simd::m31::{LOG_N_LANES, N_LANES, PackedM31};
                    use stwo::prover::backend::simd::qm31::PackedQM31;
                    use stwo::prover::poly::BitReversedOrder;
                    use stwo::prover::poly::circle::CircleEvaluation;
                    use stwo_constraint_framework::LogupTraceGenerator;
                    use stwo_constraint_framework::Relation;
                    use crate::preprocessed::PreprocessedTable;
                    use crate::relations::Relations;

                    pub const INTERACTION_PROGRAM:
                        air::trace::interaction_program::InteractionProgram =
                        air::trace::interaction_program::InteractionProgram {
                            component: stringify!(#table),
                            batch_size: 2,
                            entries: &[air::trace::interaction_program::InteractionEntry {
                                relation: air::trace::interaction_program::RelationOrdinal::#relation_variant,
                                arity: #arity,
                            }],
                            batches: &[air::trace::interaction_program::InteractionBatch {
                                first_entry: 0,
                                entry_count: 1,
                            }],
                            output_columns: 1,
                            coordinate_columns: 4,
                            schema_digest: [#(#digest_bytes),*],
                        };

                    /// Generate one packed row of the preprocessed relation
                    /// directly from its canonical row index.
                    pub fn procedural_preprocessed_row(vec_row: usize) -> [PackedM31; #arity] {
                        let rows: [[BaseField; #arity]; N_LANES] = std::array::from_fn(|lane| {
                            let index = (vec_row * N_LANES + lane) as u32;
                            let raw: [u32; #arity] = #row_values;
                            raw.map(BaseField::from_u32_unchecked)
                        });
                        std::array::from_fn(|column| {
                            PackedM31::from_array(std::array::from_fn(|lane| rows[lane][column]))
                        })
                    }

                    pub fn gen_interaction_trace(
                        trace: &ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
                        relations: &Relations,
                    ) -> (
                        ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
                        QM31,
                    ) {
                        if trace.is_empty() {
                            return (vec![], QM31::zero());
                        }

                        let log_size = trace[0].domain.log_size();
                        let mut logup_gen = LogupTraceGenerator::new(log_size);
                        let preprocessed_cols = crate::preprocessed::#table::Table::gen_columns();
                        let multiplicity = &trace[0].values.data;

                        // The interaction trace uses the relation sign that balances trace-backed lookup consumers.
                        let multiplicity_qm31: Vec<PackedQM31> = multiplicity
                            .iter()
                            .map(|&m| -PackedQM31::from(m))
                            .collect();

                        let col_data: Vec<&[stwo::prover::backend::simd::m31::PackedM31]> =
                            preprocessed_cols.iter().map(|c| c.values.data.as_slice()).collect();

                        let simd_size = col_data[0].len();
                        let mut denom: Vec<PackedQM31> = Vec::with_capacity(simd_size);
                        for row in 0..simd_size {
                            let packed_m31_values: Vec<stwo::prover::backend::simd::m31::PackedM31> =
                                col_data.iter().map(|c| c[row]).collect();
                            denom.push(relations.#table.combine(&packed_m31_values));
                        }

                        // Write multiplicity / denom fraction
                        stwo_macros::write_col!(&multiplicity_qm31, &denom, logup_gen);

                        logup_gen.finalize_last()
                    }

                    /// Independent executable oracle using procedural table
                    /// rows and the legacy one-column LogUp schedule.
                    pub fn gen_interaction_trace_oracle(
                        trace: &ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
                        relations: &Relations,
                    ) -> (
                        ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
                        QM31,
                    ) {
                        if trace.is_empty() {
                            return (vec![], QM31::zero());
                        }

                        let log_size = trace[0].domain.log_size();
                        assert_eq!(log_size, #log_size, "lookup trace/table log-size mismatch");
                        let multiplicity = &trace[0].values.data;
                        let packed_len = 1usize << (log_size - LOG_N_LANES);
                        assert_eq!(multiplicity.len(), packed_len);

                        let mut logup_gen = LogupTraceGenerator::new(log_size);
                        let mut col = logup_gen.new_col();
                        for vec_row in 0..packed_len {
                            let values = procedural_preprocessed_row(vec_row);
                            let denominator: PackedQM31 = relations.#table.combine(&values);
                            let numerator = -PackedQM31::from(multiplicity[vec_row]);
                            col.write_frac(vec_row, numerator, denominator);
                        }
                        col.finalize_col();
                        logup_gen.finalize_last()
                    }
                }

                #[cfg(test)]
                mod interaction_program_tests {
                    use crate::preprocessed::PreprocessedTable;

                    /// Every procedural row must be raw-word identical to the
                    /// existing materialized table, including padding rows.
                    #[test]
                    fn procedural_preprocessed_rows_are_exhaustively_raw_identical() {
                        let expected = crate::preprocessed::#table::Table::gen_columns();
                        assert_eq!(expected.len(), #arity);
                        assert_eq!(expected[0].domain.log_size(), #log_size);
                        for vec_row in 0..expected[0].values.data.len() {
                            let actual = super::witness::procedural_preprocessed_row(vec_row);
                            for column in 0..#arity {
                                assert_eq!(
                                    actual[column].into_simd().to_array(),
                                    expected[column].values.data[vec_row].into_simd().to_array(),
                                    "{} raw mismatch at packed row {vec_row}, column {column}",
                                    stringify!(#table),
                                );
                            }
                        }
                        #boundary_assertion
                    }
                }
            }
        }
    });

    quote! {
        #(#inner_modules)*
    }
}
