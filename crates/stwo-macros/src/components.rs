//! Proc-macros for generating AIR component infrastructure.

mod input;
mod lookup;
mod render;
mod trace;

use proc_macro::TokenStream;
use quote::quote;

use self::input::ComponentsInput;
use self::lookup::render_lookup_components;
use self::render::render_components;
use self::trace::render_trace_components;

pub fn components(input: TokenStream) -> TokenStream {
    let ComponentsInput { trace, lookup } = syn::parse_macro_input!(input as ComponentsInput);
    let lookup_components = render_lookup_components(&lookup);
    let trace_components = render_trace_components(&trace);
    let components = render_components(trace, lookup);
    quote! {
        pub mod lookups {
            #lookup_components
        }

        #trace_components

        #components
    }
    .into()
}
