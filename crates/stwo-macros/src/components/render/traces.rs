use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::Ident;

use super::super::input::{ComponentEntry, to_pascal_case};

pub(super) fn render_header_and_struct(
    opcodes: &[ComponentEntry],
    lookups: &[Ident],
) -> TokenStream2 {
    let traces_fields = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! {
            pub #op: ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
        }
    });
    let lookup_traces_fields = lookups.iter().map(|lookup| {
        quote! {
            pub #lookup: ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>,
        }
    });
    let trace_table_coverage_fields = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { #op: _, }
    });

    quote! {
        use serde::{Serialize, Deserialize};
        use stwo::core::fields::qm31::QM31;
        use stwo::core::fields::m31::BaseField;
        use stwo::core::ColumnVec;
        use stwo::core::air::Component as AirComponent;
        use stwo::prover::backend::simd::SimdBackend;
        use stwo::prover::poly::circle::CircleEvaluation;
        use stwo::prover::poly::BitReversedOrder;

        #[allow(dead_code)]
        fn assert_trace_table_coverage(tracer: air::trace::Tracer) {
            // The pattern has no `..` so every runner trace table must have a prover component entry.
            let air::trace::Tracer {
                clock: _,
                max_clock_diff: _,
                reg_clock: _,
                mem_clock: _,
                mem_initial: _,
                program_reads: _,
                #(#trace_table_coverage_fields)*
            } = tracer;
        }

        /// Trace columns for all components.
        pub struct Traces {
            #(#traces_fields)*
            #(#lookup_traces_fields)*
        }
    }
}

pub(super) fn render_impl(opcodes: &[ComponentEntry], lookups: &[Ident]) -> TokenStream2 {
    let log_sizes_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! {
            if let Some(first) = self.#op.first() {
                sizes.push(first.domain.log_size());
            }
        }
    });
    let lookup_log_sizes_body = lookups.iter().map(|lookup| {
        quote! {
            if let Some(first) = self.#lookup.first() {
                sizes.push(first.domain.log_size());
            }
        }
    });
    let columns_cloned_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { columns.extend(self.#op.clone()); }
    });
    let lookup_columns_cloned_body = lookups.iter().map(|lookup| {
        quote! { columns.extend(self.#lookup.clone()); }
    });
    let into_columns_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { columns.extend(self.#op); }
    });
    let lookup_into_columns_body = lookups.iter().map(|lookup| {
        quote! { columns.extend(self.#lookup); }
    });
    let print_tables_body = opcodes.iter().map(|component| {
        let op = &component.name;
        let op_str = op.to_string();
        let columns_type = format_ident!("{}Columns", to_pascal_case(&op_str));
        quote! {
            if !self.#op.is_empty() {
                let table_name = #op_str;
                let names = air::trace::prover_columns::#columns_type::<()>::NAMES;
                let table = self.#op.to_table_named(names);
                println!("\n=== {} ({} rows) ===", table_name, self.#op.first().unwrap().values.to_cpu().len());
                println!("{}", table);
            }
        }
    });
    let lookup_print_tables_body = lookups.iter().map(|lookup| {
        let lookup_str = lookup.to_string();
        quote! {
            if !self.#lookup.is_empty() {
                let table_name = #lookup_str;
                let column_ids = crate::preprocessed::#lookup::Table::column_ids();
                let names: Vec<&str> = column_ids.iter().map(|id| id.id.as_str()).collect();
                let table = self.#lookup.to_table_named(&names);
                println!("\n=== {} ({} rows) ===", table_name, self.#lookup.first().unwrap().values.to_cpu().len());
                println!("{}", table);
            }
        }
    });

    quote! {
        impl Traces {
            pub fn max_log_size(&self) -> u32 {
                self.log_sizes().into_iter().max().unwrap_or(4)
            }

            pub fn log_sizes(&self) -> Vec<u32> {
                let mut sizes = vec![];
                #(#log_sizes_body)*
                #(#lookup_log_sizes_body)*
                sizes
            }

            pub fn columns_cloned(&self) -> ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> {
                let mut columns = vec![];
                #(#columns_cloned_body)*
                #(#lookup_columns_cloned_body)*
                columns
            }

            pub fn into_columns(self) -> ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> {
                let mut columns = vec![];
                #(#into_columns_body)*
                #(#lookup_into_columns_body)*
                columns
            }

            pub fn print_tables(&self, max_rows: Option<usize>, max_cols: Option<usize>) {
                use debug_utils::ToTable;
                use stwo::prover::backend::Column;
                use crate::preprocessed::PreprocessedTable;
                debug_utils::set_display_options(max_rows, max_cols);
                #(#print_tables_body)*
                #(#lookup_print_tables_body)*
            }
        }
    }
}
