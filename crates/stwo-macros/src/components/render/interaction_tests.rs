use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::Ident;

use super::super::input::{ComponentEntry, to_pascal_case};

pub(super) fn render(opcodes: &[ComponentEntry], lookups: &[Ident]) -> TokenStream2 {
    let poseidon_override_tests = opcodes
        .iter()
        .any(|component| !component.generated && component.name == "poseidon2")
        .then(|| {
            quote! {
                fn poseidon_output(log_size: u32, coordinate_columns: usize) -> InteractionTraceOutput {
                    let domain = CanonicCoset::new(log_size).circle_domain();
                    InteractionTraceOutput {
                        trace: (0..coordinate_columns)
                            .map(|_| CircleEvaluation::new(
                                domain,
                                BaseColumn::zeros(1 << log_size),
                            ))
                            .collect(),
                        claimed_sum: QM31::zero(),
                    }
                }

                fn resolve_poseidon_override(output: InteractionTraceOutput) {
                    let domain = CanonicCoset::new(4).circle_domain();
                    let main_trace = vec![CircleEvaluation::new(
                        domain,
                        BaseColumn::zeros(1 << 4),
                    )];
                    let _ = resolve_interaction_trace_override(
                        "poseidon2",
                        &main_trace,
                        2usize * stwo::core::fields::qm31::SECURE_EXTENSION_DEGREE,
                        Some(output),
                        || panic!("validated Poseidon override must not call CPU fallback"),
                    );
                }

                #[test]
                fn poseidon_override_accepts_exactly_eight_coordinate_columns() {
                    let expected = 2 * stwo::core::fields::qm31::SECURE_EXTENSION_DEGREE;
                    assert_eq!(expected, 8);
                    resolve_poseidon_override(poseidon_output(4, expected));
                }

                #[test]
                #[should_panic(expected = "wrong coordinate column count")]
                fn poseidon_override_rejects_two_coordinate_columns() {
                    resolve_poseidon_override(poseidon_output(4, 2));
                }

                #[test]
                #[should_panic(expected = "wrong coordinate column count")]
                fn poseidon_override_rejects_seven_coordinate_columns() {
                    resolve_poseidon_override(poseidon_output(4, 7));
                }

                #[test]
                #[should_panic(expected = "wrong coordinate column count")]
                fn poseidon_override_rejects_nine_coordinate_columns() {
                    resolve_poseidon_override(poseidon_output(4, 9));
                }

                #[test]
                #[should_panic(expected = "wrong evaluation domain")]
                fn poseidon_override_rejects_wrong_domain() {
                    resolve_poseidon_override(poseidon_output(
                        5,
                        2 * stwo::core::fields::qm31::SECURE_EXTENSION_DEGREE,
                    ));
                }
            }
        });
    let empty_trace_inits = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { #op: vec![], }
    });
    let empty_lookup_trace_inits = lookups.iter().map(|lookup| quote! { #lookup: vec![], });
    let default_claimed_sum_assertions = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { assert_eq!(wrapped_claim.#op, explicit_claim.#op); }
    });
    let default_lookup_claimed_sum_assertions = lookups.iter().map(|lookup| {
        quote! { assert_eq!(wrapped_claim.#lookup, explicit_claim.#lookup); }
    });
    let generated_override_parity_tests = opcodes
        .iter()
        .filter(|component| component.generated)
        .map(|component| {
            let op = &component.name;
            let columns_type = format_ident!("{}Columns", to_pascal_case(&op.to_string()));
            let test_name = format_ident!("{}_override_matches_cpu", op);
            let selected_name = op.to_string();
            let wrapped_trace_inits: Vec<_> = opcodes
                .iter()
                .map(|other| {
                    let field = &other.name;
                    if field.to_string() == selected_name {
                        quote! { #field: selected_trace.clone(), }
                    } else {
                        quote! { #field: vec![], }
                    }
                })
                .collect();
            let explicit_trace_inits = wrapped_trace_inits.clone();
            let wrapped_lookup_inits: Vec<_> = lookups
                .iter()
                .map(|lookup| quote! { #lookup: vec![], })
                .collect();
            let explicit_lookup_inits = wrapped_lookup_inits.clone();
            let claimed_assertions: Vec<_> = opcodes
                .iter()
                .map(|other| {
                    let field = &other.name;
                    quote! { assert_eq!(wrapped_claim.#field, explicit_claim.#field); }
                })
                .chain(lookups.iter().map(|lookup| {
                    quote! { assert_eq!(wrapped_claim.#lookup, explicit_claim.#lookup); }
                }))
                .collect();
            quote! {
                #[test]
                fn #test_name() {
                    use air::trace::prover_columns::#columns_type;

                    let log_size = 4u32;
                    let domain = CanonicCoset::new(log_size).circle_domain();
                    let selected_trace: Vec<_> = (0..#columns_type::<()>::SIZE)
                        .map(|_| CircleEvaluation::new(
                            domain,
                            BaseColumn::zeros(1 << log_size),
                        ))
                        .collect();
                    let relations = crate::relations::Relations::dummy();
                    let wrapped_traces = Traces {
                        #(#wrapped_trace_inits)*
                        #(#wrapped_lookup_inits)*
                    };
                    let (wrapped_trace, wrapped_claim) =
                        gen_interaction_trace(&wrapped_traces, &relations);

                    let explicit_traces = Traces {
                        #(#explicit_trace_inits)*
                        #(#explicit_lookup_inits)*
                    };
                    let mut overrides = InteractionTraceOverrides::default();
                    overrides.#op = Some(InteractionTraceOutput {
                        trace: wrapped_trace.clone(),
                        claimed_sum: wrapped_claim.#op,
                    });
                    let (explicit_trace, explicit_claim) =
                        gen_interaction_trace_with_overrides(
                            &explicit_traces,
                            &relations,
                            overrides,
                        );

                    assert_eq!(explicit_trace.len(), wrapped_trace.len());
                    for (actual, expected) in explicit_trace.iter().zip(&wrapped_trace) {
                        assert_eq!(actual.domain, expected.domain);
                        assert_eq!(actual.values.as_slice(), expected.values.as_slice());
                    }
                    #(#claimed_assertions)*
                }
            }
        });

    quote! {
        #[cfg(test)]
        mod interaction_override_tests {
            use num_traits::Zero;
            use stwo::core::poly::circle::CanonicCoset;
            use stwo::prover::backend::Column;
            use stwo::prover::backend::simd::column::BaseColumn;
            use stwo::prover::poly::circle::CircleEvaluation;

            use super::*;

            #[test]
            fn default_wrapper_matches_explicit_default() {
                let traces = Traces {
                    #(#empty_trace_inits)*
                    #(#empty_lookup_trace_inits)*
                };
                let relations = crate::relations::Relations::dummy();
                let (wrapped_trace, wrapped_claim) =
                    gen_interaction_trace(&traces, &relations);
                let (explicit_trace, explicit_claim) = gen_interaction_trace_with_overrides(
                    &traces,
                    &relations,
                    InteractionTraceOverrides::default(),
                );
                assert!(wrapped_trace.is_empty());
                assert!(explicit_trace.is_empty());
                #(#default_claimed_sum_assertions)*
                #(#default_lookup_claimed_sum_assertions)*
            }

            #[test]
            #[should_panic(expected = "wrong coordinate column count")]
            fn malformed_override_shape_is_rejected_before_cpu_fallback() {
                let log_size = 4u32;
                let domain = CanonicCoset::new(log_size).circle_domain();
                let main_trace = vec![CircleEvaluation::new(
                    domain,
                    BaseColumn::zeros(1 << log_size),
                )];
                let _ = resolve_interaction_trace_override(
                    "malformed",
                    &main_trace,
                    1,
                    Some(InteractionTraceOutput {
                        trace: vec![],
                        claimed_sum: QM31::zero(),
                    }),
                    || panic!("shape rejection must precede CPU fallback"),
                );
            }

            #[test]
            #[should_panic(expected = "wrong evaluation domain")]
            fn malformed_override_domain_is_rejected_before_cpu_fallback() {
                let main_domain = CanonicCoset::new(4).circle_domain();
                let override_domain = CanonicCoset::new(5).circle_domain();
                let main_trace = vec![CircleEvaluation::new(
                    main_domain,
                    BaseColumn::zeros(1 << 4),
                )];
                let _ = resolve_interaction_trace_override(
                    "malformed",
                    &main_trace,
                    1,
                    Some(InteractionTraceOutput {
                        trace: vec![CircleEvaluation::new(
                            override_domain,
                            BaseColumn::zeros(1 << 5),
                        )],
                        claimed_sum: QM31::zero(),
                    }),
                    || panic!("domain rejection must precede CPU fallback"),
                );
            }

            #(#generated_override_parity_tests)*
            #poseidon_override_tests
        }
    }
}
