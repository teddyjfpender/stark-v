use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::Ident;

use super::super::input::{ComponentEntry, to_pascal_case};

pub(super) fn render(opcodes: &[ComponentEntry], lookups: &[Ident]) -> TokenStream2 {
    let claim_fields = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { pub #op: u32, }
    });
    let lookup_claim_fields = lookups.iter().map(|lookup| quote! { pub #lookup: u32, });
    let claim_from_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! {
            #op: traces.#op
                .first()
                .map(|eval| eval.domain.log_size())
                .unwrap_or(0),
        }
    });
    let lookup_claim_from_body = lookups.iter().map(|lookup| {
        quote! {
            #lookup: traces.#lookup
                .first()
                .map(|eval| eval.domain.log_size())
                .unwrap_or(0),
        }
    });
    let claim_mix_into_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { channel.mix_u64(self.#op as u64); }
    });
    let lookup_claim_mix_into_body = lookups.iter().map(|lookup| {
        quote! { channel.mix_u64(self.#lookup as u64); }
    });
    let claim_log_sizes_body = opcodes.iter().map(|component| {
        let op = &component.name;
        let columns_type = format_ident!("{}Columns", to_pascal_case(&op.to_string()));
        quote! {
            let count = air::trace::prover_columns::#columns_type::<()>::SIZE;
            sizes.extend(std::iter::repeat(self.#op).take(count));
        }
    });
    let lookup_claim_log_sizes_body = lookups.iter().map(|lookup| {
        quote! { sizes.push(self.#lookup); }
    });
    let claimed_sum_fields = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { pub #op: QM31, }
    });
    let lookup_claimed_sum_fields = lookups.iter().map(|lookup| quote! { pub #lookup: QM31, });
    let claimed_sum_body = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { total += self.#op; }
    });
    let lookup_claimed_sum_body = lookups
        .iter()
        .map(|lookup| quote! { total += self.#lookup; });
    let claimed_sum_mix_into = opcodes.iter().map(|component| {
        let op = &component.name;
        quote! { channel.mix_felts(&[self.#op]); }
    });
    let lookup_claimed_sum_mix_into = lookups.iter().map(|lookup| {
        quote! { channel.mix_felts(&[self.#lookup]); }
    });
    let components_fields = opcodes.iter().map(|component| {
        let op = &component.name;
        let module = &component.module;
        quote! { pub #op: #module::air::Component, }
    });
    let lookup_components_fields = lookups.iter().map(|lookup| {
        quote! { pub #lookup: lookups::#lookup::air::Component, }
    });

    quote! {
        #[derive(Debug, Clone, Serialize, Deserialize)]
        pub struct Claim {
            #(#claim_fields)*
            #(#lookup_claim_fields)*
        }

        impl From<&Traces> for Claim {
            fn from(traces: &Traces) -> Self {
                Self {
                    #(#claim_from_body)*
                    #(#lookup_claim_from_body)*
                }
            }
        }

        impl Claim {
            pub fn mix_into(&self, channel: &mut impl stwo::core::channel::Channel) {
                #(#claim_mix_into_body)*
                #(#lookup_claim_mix_into_body)*
            }

            pub fn log_sizes(&self) -> Vec<u32> {
                let mut sizes = vec![];
                #(#claim_log_sizes_body)*
                #(#lookup_claim_log_sizes_body)*
                sizes
            }

            pub fn main_trace_log_sizes(&self) -> Vec<u32> {
                self.log_sizes()
            }
        }

        /// Generic visitor over the typed components (the trait-object
        /// `verifiers()` cannot expose the generic `FrameworkEval`).
        pub trait ComponentVisitor {
            fn visit<E: stwo_constraint_framework::FrameworkEval>(
                &mut self,
                component: &stwo_constraint_framework::FrameworkComponent<E>,
                claimed_sum: QM31,
            );
        }

        #[derive(Clone, Debug, Serialize, Deserialize)]
        pub struct ClaimedSum {
            #(#claimed_sum_fields)*
            #(#lookup_claimed_sum_fields)*
        }

        impl ClaimedSum {
            pub fn sum(&self) -> QM31 {
                use num_traits::Zero;
                let mut total = QM31::zero();
                #(#claimed_sum_body)*
                #(#lookup_claimed_sum_body)*
                total
            }

            pub fn total(&self) -> QM31 {
                self.sum()
            }

            pub fn mix_into(&self, channel: &mut impl stwo::core::channel::Channel) {
                #(#claimed_sum_mix_into)*
                #(#lookup_claimed_sum_mix_into)*
            }
        }

        pub struct Components {
            #(#components_fields)*
            #(#lookup_components_fields)*
        }
    }
}
