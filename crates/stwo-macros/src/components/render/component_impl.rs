use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::Ident;

use super::super::input::ComponentEntry;

pub(super) fn render(opcodes: &[ComponentEntry], lookups: &[Ident]) -> TokenStream2 {
    let components_new_body = opcodes.iter().map(|component| {
        let op = &component.name;
        let module = &component.module;
        quote! {
            #op: #module::air::Component::new(
                location_allocator,
                #module::air::Eval {
                    log_size: claim.#op,
                    relations: relations.clone(),
                },
                claimed_sum.#op,
            ),
        }
    });
    let lookup_components_new = lookups.iter().map(|lookup| {
        quote! {
            #lookup: lookups::#lookup::air::Component::new(
                location_allocator,
                lookups::#lookup::air::Eval {
                    log_size: claim.#lookup,
                    relations: relations.clone(),
                },
                claimed_sum.#lookup,
            ),
        }
    });
    let provers_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { &self.#op as &dyn stwo::prover::ComponentProver<SimdBackend>, }
    });
    let lookup_provers = lookups.iter().map(|lookup| {
        quote! { &self.#lookup as &dyn stwo::prover::ComponentProver<SimdBackend>, }
    });
    let cpu_provers_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! {
            &self.#op as &dyn stwo::prover::ComponentProver<stwo::prover::backend::CpuBackend>,
        }
    });
    let cpu_lookup_provers = lookups.iter().map(|lookup| {
        quote! {
            &self.#lookup as &dyn stwo::prover::ComponentProver<stwo::prover::backend::CpuBackend>,
        }
    });
    let verifiers_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { &self.#op as &dyn stwo::core::air::Component, }
    });
    // Visitor in the same order as verifiers(), so external consumers (the
    // recursion binding) iterate the composition exactly as the host does.
    let visit_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { visitor.visit(&self.#op, claimed_sum.#op); }
    });
    let lookup_visit_body = lookups.iter().map(|lookup| {
        quote! { visitor.visit(&self.#lookup, claimed_sum.#lookup); }
    });
    let lookup_verifiers = lookups.iter().map(|lookup| {
        quote! { &self.#lookup as &dyn stwo::core::air::Component, }
    });
    let relation_entries_body = if opcodes.is_empty() {
        quote! { std::iter::empty() }
    } else {
        let chain_items = opcodes.iter().map(|component| {
            let op = &component.name;
            quote! { add_to_relation_entries(&self.#op, trace) }
        });
        quote! { itertools::chain!(#(#chain_items),*) }
    };
    let lookup_relation_entries = lookups.iter().map(|lookup| {
        quote! { add_to_relation_entries(&self.#lookup, trace) }
    });
    let trace_log_degree_bounds_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { self.#op.trace_log_degree_bounds(), }
    });
    let lookup_trace_log_degree_bounds = lookups.iter().map(|lookup| {
        quote! { self.#lookup.trace_log_degree_bounds(), }
    });
    let assert_constraints_body = opcodes.iter().map(|component| {
        let op = &component.name;
        let module = &component.module;
        let op_str = op.to_string();
        quote! {
            if !traces.#op.is_empty() {
                let log_size = traces.#op.first()
                    .map(|t| t.domain.log_size())
                    .unwrap_or(0);
                if log_size > 0 {
                    let (interaction_trace, claimed_sum) =
                        #module::witness::gen_interaction_trace(&traces.#op, relations);
                    let trace_tree = TreeVec::new(vec![
                        vec![], // preprocessed
                        traces.#op.clone(),
                        interaction_trace,
                    ]);
                    let trace_polys = trace_tree.map_cols(|c| c.interpolate());
                    let eval = #module::air::Eval {
                        log_size,
                        relations: relations.clone(),
                    };
                    info!("Testing {} constraints (log_size={})", #op_str, log_size);
                    assert_constraints_on_polys(&trace_polys, CanonicCoset::new(log_size),
                        |assert_eval| { eval.evaluate(assert_eval); }, claimed_sum);
                    info!("{} constraints OK", #op_str);
                }
            }
        }
    });
    let lookup_assert_constraints = lookups.iter().map(|lookup| {
        let lookup_str = lookup.to_string();
        quote! {
            if !traces.#lookup.is_empty() {
                let log_size = traces.#lookup.first()
                    .map(|t| t.domain.log_size())
                    .unwrap_or(0);
                if log_size > 0 {
                    let (interaction_trace, claimed_sum) =
                        lookups::#lookup::witness::gen_interaction_trace(&traces.#lookup, relations);

                    let preprocessed_cols = crate::preprocessed::#lookup::Table::gen_columns();

                    let trace_tree = TreeVec::new(vec![
                        preprocessed_cols,
                        traces.#lookup.clone(),
                        interaction_trace,
                    ]);
                    let trace_polys = trace_tree.map_cols(|c| c.interpolate());
                    let eval = lookups::#lookup::air::Eval {
                        log_size,
                        relations: relations.clone(),
                    };
                    info!("Testing {} constraints (log_size={})", #lookup_str, log_size);
                    assert_constraints_on_polys(&trace_polys, CanonicCoset::new(log_size),
                        |assert_eval| { eval.evaluate(assert_eval); }, claimed_sum);
                    info!("{} constraints OK", #lookup_str);
                }
            }
        }
    });
    let track_relations_impl = quote! {
        pub fn track_relations(
            &self,
            preprocessed_trace: &ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
            traces: &Traces,
        ) -> stwo_constraint_framework::relation_tracker::RelationSummary {
            use stwo::core::pcs::TreeVec;
            use stwo::prover::backend::Column;

            let preprocessed_cpu: Vec<Vec<BaseField>> = preprocessed_trace
                .iter()
                .map(|col| col.values.to_cpu())
                .collect();
            let main_columns = traces.columns_cloned();
            let main_cpu: Vec<Vec<BaseField>> =
                main_columns.iter().map(|col| col.values.to_cpu()).collect();

            let cpu_trace = TreeVec::new(vec![preprocessed_cpu, main_cpu]);
            let trace_refs = TreeVec::new(
                cpu_trace.iter().map(|tree| tree.iter().collect()).collect(),
            );

            let entries = self.relation_entries(&trace_refs);
            stwo_constraint_framework::relation_tracker::RelationSummary::summarize_relations(
                &entries,
            )
            .cleaned()
        }
    };

    quote! {
        impl Components {
            pub fn new(
                claim: &Claim,
                location_allocator: &mut stwo_constraint_framework::TraceLocationAllocator,
                relations: crate::relations::Relations,
                claimed_sum: &ClaimedSum,
            ) -> Self {
                Self {
                    #(#components_new_body)*
                    #(#lookup_components_new)*
                }
            }

            pub fn provers(&self) -> Vec<&dyn stwo::prover::ComponentProver<SimdBackend>> {
                vec![ #(#provers_body)* #(#lookup_provers)* ]
            }

            pub fn cpu_provers(
                &self,
            ) -> Vec<&dyn stwo::prover::ComponentProver<stwo::prover::backend::CpuBackend>> {
                vec![ #(#cpu_provers_body)* #(#cpu_lookup_provers)* ]
            }

            pub fn verifiers(&self) -> Vec<&dyn stwo::core::air::Component> {
                vec![ #(#verifiers_body)* #(#lookup_verifiers)* ]
            }

            /// Visit every component in composition (verifiers) order with
            /// its claimed sum.
            pub fn visit_components<V: ComponentVisitor>(
                &self,
                claimed_sum: &ClaimedSum,
                visitor: &mut V,
            ) {
                #(#visit_body)*
                #(#lookup_visit_body)*
            }

            pub fn relation_entries(
                &self,
                trace: &stwo::core::pcs::TreeVec<Vec<&Vec<BaseField>>>,
            ) -> Vec<stwo_constraint_framework::relation_tracker::RelationTrackerEntry> {
                use stwo_constraint_framework::relation_tracker::add_to_relation_entries;
                let mut entries: Vec<_> = #relation_entries_body.collect();
                #(entries.extend(#lookup_relation_entries);)*
                entries
            }

            pub fn trace_log_degree_bounds(&self) -> Vec<stwo::core::pcs::TreeVec<ColumnVec<u32>>> {
                vec![
                    #(#trace_log_degree_bounds_body)*
                    #(#lookup_trace_log_degree_bounds)*
                ]
            }

            pub fn assert_constraints_on_polys(
                traces: &Traces,
                relations: &crate::relations::Relations,
            ) {
                use stwo::core::pcs::TreeVec;
                use stwo::core::poly::circle::CanonicCoset;
                use stwo_constraint_framework::{FrameworkEval, assert_constraints_on_polys};
                use tracing::info;
                use crate::preprocessed::PreprocessedTable;

                #(#assert_constraints_body)*
                #(#lookup_assert_constraints)*
            }

            #track_relations_impl
        }
    }
}
