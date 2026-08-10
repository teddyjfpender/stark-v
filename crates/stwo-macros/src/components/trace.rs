use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};

use super::input::{ComponentEntry, to_pascal_case};

/// Render the whole component module (air + witness) of every generated
/// trace component: the `Eval` shell around the table's `constraints()` and
/// the exported lookup macros — everything else about the component already
/// lives in its `define_trace_tables!` declaration.
pub(super) fn render_trace_components(entries: &[ComponentEntry]) -> TokenStream2 {
    let modules = entries.iter().filter(|entry| entry.generated).map(|entry| {
        let name = &entry.name;
        let columns_type = format_ident!("{}Columns", to_pascal_case(&name.to_string()));
        let lookups_macro = format_ident!("{}_lookups", name);
        let interaction_macro = format_ident!("{}_interaction", name);
        let interaction_oracle_macro = format_ident!("{}_interaction_oracle", name);
        let register_macro = format_ident!("{}_register_multiplicities", name);
        let program_const = format_ident!("{}_PROGRAM", name.to_string().to_ascii_uppercase());
        let doc = format!(
            "{name} component, generated from its `define_trace_tables!` declaration."
        );
        quote! {
            #[doc = #doc]
            pub mod #name {
                pub mod air {
                    use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

                    use crate::relations::Relations;
                    use air::trace::prover_columns::#columns_type;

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
                            let cols = #columns_type::from_eval(&mut eval);
                            for constraint in cols.constraints() {
                                eval.add_constraint(constraint);
                            }
                            air::#lookups_macro!(eval, cols, self.relations);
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
                    use stwo::prover::poly::BitReversedOrder;
                    use stwo::prover::poly::circle::CircleEvaluation;

                    #[allow(unused_imports)]
                    use air::trace::prover_columns::#columns_type;

                    /// Typed schema generated from this component's canonical
                    /// `OpcodeDef` lookup AST.
                    pub const INTERACTION_PROGRAM:
                        air::trace::interaction_program::InteractionProgram =
                        air::trace::interaction_program::#program_const;

                    /// LogUp interaction trace from the table's `lookups:`
                    /// declaration — the same entries the AIR consumes, so
                    /// order and pairing match by construction.
                    pub fn gen_interaction_trace(
                        trace: &[CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>],
                        relations: &crate::relations::Relations,
                    ) -> (
                        ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
                        QM31,
                    ) {
                        if trace.is_empty() {
                            return (vec![], QM31::zero());
                        }
                        air::#interaction_macro!(trace, relations)
                    }

                    /// Independent CPU oracle for the same generated program.
                    /// It preserves declaration order and batching but uses a
                    /// one-column-at-a-time schedule for raw-word parity tests.
                    pub fn gen_interaction_trace_oracle(
                        trace: &[CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>],
                        relations: &crate::relations::Relations,
                    ) -> (
                        ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
                        QM31,
                    ) {
                        if trace.is_empty() {
                            return (vec![], QM31::zero());
                        }
                        air::#interaction_oracle_macro!(trace, relations)
                    }

                    /// Preprocessed multiplicity registration for the
                    /// `preprocessed`-marked lookup entries.
                    pub fn register_multiplicities(
                        trace: &[CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>],
                        counters: &mut crate::relations::Counters,
                    ) {
                        if trace.is_empty() {
                            return;
                        }
                        air::#register_macro!(trace, counters);
                    }
                }

                #[cfg(test)]
                mod tests {
                    use num_traits::Zero;
                    use stwo::core::poly::circle::CanonicCoset;
                    use stwo::prover::backend::Column;
                    use stwo::prover::backend::simd::column::BaseColumn;
                    use stwo::prover::poly::circle::CircleEvaluation;

                    use air::trace::prover_columns::#columns_type;

                    /// Padding rows (enabler = 0) contribute nothing to the
                    /// LogUp sum.
                    #[test]
                    fn padding_only_trace_interaction_sum_is_zero() {
                        let log_size = 4u32;
                        let domain = CanonicCoset::new(log_size).circle_domain();
                        let trace: Vec<_> = (0..#columns_type::<()>::SIZE)
                            .map(|_| CircleEvaluation::new(domain, BaseColumn::zeros(1 << log_size)))
                            .collect();
                        let relations = crate::relations::Relations::dummy();
                        let (interaction, claimed_sum) =
                            super::witness::gen_interaction_trace(&trace, &relations);
                        assert!(!interaction.is_empty());
                        assert!(claimed_sum.is_zero());
                    }
                }
            }
        }
    });
    quote! { #(#modules)* }
}
