use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{Ident, Path, Token, braced};

/// Convert snake_case to PascalCase.
pub(super) fn to_pascal_case(s: &str) -> String {
    s.split('_')
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
            }
        })
        .collect()
}

pub(super) struct ComponentEntry {
    pub(super) name: Ident,
    pub(super) module: Path,
    /// Bare entries get their whole component module (air + witness)
    /// generated from the table's `define_trace_tables!` declaration;
    /// `name: module` entries point at a hand-written module (the escape
    /// hatch for AIRs the table DSL cannot express, e.g. the unrolled
    /// Poseidon2 permutation rounds).
    pub(super) generated: bool,
}

impl Parse for ComponentEntry {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let first: Path = input.parse()?;
        let name = path_name(&first)?;
        let (module, generated) = if input.peek(Token![:]) {
            input.parse::<Token![:]>()?;
            (input.parse()?, false)
        } else {
            (first, true)
        };
        Ok(Self {
            name,
            module,
            generated,
        })
    }
}

fn path_name(path: &Path) -> syn::Result<Ident> {
    path.segments
        .last()
        .map(|segment| segment.ident.clone())
        .ok_or_else(|| syn::Error::new_spanned(path, "component path must have a final segment"))
}

/// Input for trace-backed component lists: `component, nested::component, ...`
struct ComponentList {
    components: Vec<ComponentEntry>,
}

pub(super) struct ComponentsInput {
    pub(super) trace: Vec<ComponentEntry>,
    pub(super) lookup: Vec<Ident>,
}

struct IdentList {
    idents: Vec<Ident>,
}

impl Parse for IdentList {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let idents: Punctuated<Ident, Token![,]> = Punctuated::parse_terminated(input)?;
        Ok(Self {
            idents: idents.into_iter().collect(),
        })
    }
}

impl Parse for ComponentList {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let components: Punctuated<ComponentEntry, Token![,]> =
            Punctuated::parse_terminated(input)?;
        Ok(ComponentList {
            components: components.into_iter().collect(),
        })
    }
}

impl Parse for ComponentsInput {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let trace_label: Ident = input.parse()?;
        if trace_label != "trace" {
            return Err(syn::Error::new_spanned(
                trace_label,
                "expected `trace: { ... }` section",
            ));
        }
        input.parse::<Token![:]>()?;
        let trace_content;
        braced!(trace_content in input);
        let ComponentList { components: trace } = trace_content.parse()?;

        input.parse::<Token![,]>()?;

        let lookup_label: Ident = input.parse()?;
        if lookup_label != "lookup" {
            return Err(syn::Error::new_spanned(
                lookup_label,
                "expected `lookup: { ... }` section",
            ));
        }
        input.parse::<Token![:]>()?;
        let lookup_content;
        braced!(lookup_content in input);
        let IdentList { idents: lookup } = lookup_content.parse()?;
        let _ = input.parse::<Token![,]>();

        Ok(Self { trace, lookup })
    }
}
