mod claims;
mod component_impl;
mod interaction;
mod interaction_tests;
mod traces;
mod witness;

use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::Ident;

use super::input::ComponentEntry;

pub(super) fn render_components(opcodes: Vec<ComponentEntry>, lookups: Vec<Ident>) -> TokenStream2 {
    let header_and_traces = traces::render_header_and_struct(&opcodes, &lookups);
    let interaction_surface = interaction::render_surface(&opcodes, &lookups);
    let traces_impl = traces::render_impl(&opcodes, &lookups);
    let claims = claims::render(&opcodes, &lookups);
    let witness = witness::render(&opcodes, &lookups);
    let interaction = interaction::render_generation(&opcodes, &lookups);
    let interaction_tests = interaction_tests::render(&opcodes, &lookups);
    let component_impl = component_impl::render(&opcodes, &lookups);

    quote! {
        #header_and_traces
        #interaction_surface
        #traces_impl
        #claims
        #witness
        #interaction
        #interaction_tests
        #component_impl
    }
}
