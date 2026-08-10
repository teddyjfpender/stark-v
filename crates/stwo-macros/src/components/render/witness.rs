use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::Ident;

use super::super::input::ComponentEntry;

pub(super) fn render(opcodes: &[ComponentEntry], lookups: &[Ident]) -> TokenStream2 {
    let gen_trace_locals: Vec<_> = opcodes
        .iter()
        .map(|component| {
            let op = &component.name;
            let op_name = op.to_string();
            quote! {
                let witness_started = std::time::Instant::now();
                let #op = tracer.#op.into_witness();
                tracing::info!(
                    "Main witness {} in {:?}",
                    #op_name,
                    witness_started.elapsed()
                );
            }
        })
        .collect();
    let gen_trace_fields: Vec<_> = opcodes
        .iter()
        .map(|component| {
            let op = &component.name;
            quote! { #op, }
        })
        .collect();
    let gen_trace_counters_ref = quote! { &mut counters };
    let register_multiplicities_body: Vec<_> = opcodes
        .iter()
        .map(|component| {
            let op = &component.name;
            let module = &component.module;
            let op_name = op.to_string();
            quote! {
                let registration_started = std::time::Instant::now();
                #module::witness::register_multiplicities(#op.as_slice(), #gen_trace_counters_ref);
                tracing::info!(
                    "Multiplicity registration {} in {:?}",
                    #op_name,
                    registration_started.elapsed()
                );
            }
        })
        .collect();
    let lookup_gen_trace_fields: Vec<_> = lookups
        .iter()
        .map(|lookup| quote! { #lookup: counters.#lookup.into_trace(), })
        .collect();
    let parallel_table_locals = opcodes.iter().map(|component| {
        let op = &component.name;
        let table = format_ident!("{op}_table");
        quote! { let mut #table = Some(tracer.#op); }
    });
    let parallel_result_locals = opcodes.iter().map(|component| {
        let op = &component.name;
        let result = format_ident!("{op}_result");
        quote! { let #result = std::sync::OnceLock::new(); }
    });
    let parallel_spawns = opcodes.iter().map(|component| {
        let op = &component.name;
        let module = &component.module;
        let op_name = op.to_string();
        let table = format_ident!("{op}_table");
        let result = format_ident!("{op}_result");
        quote! {
            if #table
                .as_ref()
                .expect("component table must be present before scheduling")
                .len()
                >= PARALLEL_TRACE_MIN_ROWS
            {
                let table = #table.take().expect("scheduled component table");
                let result = &#result;
                scope.spawn(move |_| {
                    let witness_started = std::time::Instant::now();
                    let witness = table.into_witness();
                    let witness_elapsed = witness_started.elapsed();
                    let registration_started = std::time::Instant::now();
                    let mut component_counters = crate::relations::Counters::new();
                    #module::witness::register_multiplicities(
                        witness.as_slice(),
                        &mut component_counters,
                    );
                    tracing::info!("Main witness {} in {:?}", #op_name, witness_elapsed);
                    tracing::info!(
                        "Multiplicity registration {} in {:?}",
                        #op_name,
                        registration_started.elapsed()
                    );
                    assert!(
                        result.set((witness, component_counters)).is_ok(),
                        "component trace result initialized twice"
                    );
                });
            }
        }
    });
    let parallel_collect = opcodes.iter().map(|component| {
        let op = &component.name;
        let result = format_ident!("{op}_result");
        let local_counters = format_ident!("{op}_counters");
        let table = format_ident!("{op}_table");
        let module = &component.module;
        let op_name = op.to_string();
        quote! {
            let #op = if let Some(table) = #table {
                // Tiny tables do not amortize a dense component-local lookup
                // counter (some tables are 4 MiB each). Keep them on the
                // deterministic global accumulator after the large tasks end.
                let witness_started = std::time::Instant::now();
                let witness = table.into_witness();
                let witness_elapsed = witness_started.elapsed();
                let registration_started = std::time::Instant::now();
                #module::witness::register_multiplicities(
                    witness.as_slice(),
                    &mut counters,
                );
                tracing::info!("Main witness {} in {:?}", #op_name, witness_elapsed);
                tracing::info!(
                    "Multiplicity registration {} in {:?}",
                    #op_name,
                    registration_started.elapsed()
                );
                witness
            } else {
                let (witness, #local_counters) = #result
                    .into_inner()
                    .expect("parallel component trace task did not complete");
                counters.merge(#local_counters);
                witness
            };
        }
    });

    quote! {
        #[cfg(not(feature = "parallel"))]
        pub fn gen_trace(
            tracer: air::trace::Tracer,
        ) -> Traces {
            let mut counters = crate::relations::Counters::new();
            #(#gen_trace_locals)*
            #(#register_multiplicities_body)*

            Traces {
                #(#gen_trace_fields)*
                #(#lookup_gen_trace_fields)*
            }
        }

        #[cfg(feature = "parallel")]
        pub fn gen_trace(
            tracer: air::trace::Tracer,
        ) -> Traces {
            // Trace tables are ownership-disjoint. Build each witness and its
            // sparse component-local lookup counters together so registration
            // consumes newly written columns, while Rayon schedules the large
            // opcode tables across cores. Results are merged below in canonical
            // declaration order, preserving the exact multiplicity trace.
            const PARALLEL_TRACE_MIN_ROWS: usize = 1 << 14;
            #(#parallel_table_locals)*
            #(#parallel_result_locals)*
            rayon::scope(|scope| {
                #(#parallel_spawns)*
            });

            let mut counters = crate::relations::Counters::new();
            #(#parallel_collect)*

            Traces {
                #(#gen_trace_fields)*
                #(#lookup_gen_trace_fields)*
            }
        }
    }
}
