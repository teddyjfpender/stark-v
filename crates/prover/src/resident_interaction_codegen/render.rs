//! Reachable typed-DAG to deterministic sharded MSL lowering.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use crate::aot_dag::{BaseId, BaseNode, ExtNode};
use crate::aot_msl::KERNEL_PREAMBLE;
use crate::composition_csp_aot_schema::RELATION_ALPHA0_SLOTS;
use crate::resident_interaction_schema::{
    CapturedResidentComponent, CapturedResidentShape, SourceBinding, component_digest, shape_digest,
};

use super::{GeneratedResidentBundle, ROOT_SOURCE, ensure_budget};

mod runtime;

const STATEMENTS_PER_FRAGMENT: usize = 256;

struct Abi {
    by_name: BTreeMap<String, usize>,
    alpha0: BTreeSet<usize>,
}

impl Abi {
    fn new(shape: &CapturedResidentShape) -> Result<Self, String> {
        let mut by_name = BTreeMap::new();
        let mut alpha0 = BTreeSet::new();
        for (index, parameter) in shape.relation_parameters.iter().enumerate() {
            if parameter.abi_index != index {
                return Err(format!("noncanonical relation slot: {}", parameter.name));
            }
            if parameter.is_literal_alpha0 {
                if parameter.words != [1, 0, 0, 0] {
                    return Err(format!("nonliteral alpha0: {}", parameter.name));
                }
                alpha0.insert(index);
            } else if by_name
                .insert(parameter.name.clone(), parameter.abi_index)
                .is_some()
            {
                return Err(format!("duplicate relation name: {}", parameter.name));
            }
        }
        if alpha0.iter().copied().ne(RELATION_ALPHA0_SLOTS) {
            return Err("literal alpha0 slots differ from global relation ABI".into());
        }
        Ok(Self { by_name, alpha0 })
    }
}

pub(super) fn generate(
    sha: &CapturedResidentShape,
    keccak: &CapturedResidentShape,
) -> Result<GeneratedResidentBundle, String> {
    ensure_shared_programs(sha, keccak)?;
    let abi = Abi::new(sha)?;
    let mut files = BTreeMap::new();
    let mut root = String::from(KERNEL_PREAMBLE);
    render_schema_digest(&mut root, "RESIDENT_SHA2K_SCHEMA_DIGEST", shape_digest(sha));
    render_schema_digest(
        &mut root,
        "RESIDENT_KECCAK2K_SCHEMA_DIGEST",
        shape_digest(keccak),
    );
    root.push_str(
        "\nconstant QM31v QM31_ONE = QM31v{CM31v{1u, 0u}, CM31v{0u, 0u}};\n\
         struct Fraction { QM31v numerator; QM31v denominator; };\n\
         inline Fraction fraction_add(Fraction lhs, Fraction rhs) {\n\
         \x20   return Fraction{\n\
         \x20       qm31_add(qm31_mul(rhs.denominator, lhs.numerator), qm31_mul(lhs.denominator, rhs.numerator)),\n\
         \x20       qm31_mul(lhs.denominator, rhs.denominator)\n\
         \x20   };\n}\n",
    );
    for component in &sha.components {
        let header = render_component(component, &abi, &mut files)?;
        writeln!(root, "#include \"{header}\"").unwrap();
    }
    root.push_str(&runtime::render(sha));
    files.insert(ROOT_SOURCE.to_owned(), root);

    let shape_digests = [sha, keccak]
        .into_iter()
        .map(|shape| (shape.shape.label(), shape_digest(shape)))
        .collect();
    let bundle = GeneratedResidentBundle {
        files,
        shape_digests,
    };
    ensure_budget(&bundle)?;
    Ok(bundle)
}

fn render_schema_digest(source: &mut String, name: &str, digest: [u32; 8]) {
    write!(source, "\nconstant uint {name}[8] = {{ ").unwrap();
    for (index, word) in digest.iter().enumerate() {
        if index != 0 {
            source.push_str(", ");
        }
        write!(source, "0x{word:08x}u").unwrap();
    }
    source.push_str(" };\n");
}

fn ensure_shared_programs(
    sha: &CapturedResidentShape,
    keccak: &CapturedResidentShape,
) -> Result<(), String> {
    if sha.relation_parameters != keccak.relation_parameters
        || sha.components.len() != keccak.components.len()
    {
        return Err("resident exact shapes do not share one relation/component ABI".into());
    }
    for (lhs, rhs) in sha.components.iter().zip(&keccak.components) {
        if lhs.index() != rhs.index()
            || lhs.name() != rhs.name()
            || component_digest(lhs) != component_digest(rhs)
        {
            return Err(format!(
                "resident component {} is not shape-invariant",
                lhs.name()
            ));
        }
    }
    Ok(())
}

fn render_component(
    component: &CapturedResidentComponent,
    abi: &Abi,
    files: &mut BTreeMap<String, String>,
) -> Result<String, String> {
    let program = &component.component.dag;
    let mut statements = Vec::with_capacity(component.reachable.node_count() + 256);
    for (index, node) in program.arena.base_nodes().iter().enumerate() {
        if component.reachable.base_is_reachable(index) {
            statements.push(render_base(component, index, node)?);
        }
    }
    for (index, node) in program.arena.ext_nodes().iter().enumerate() {
        if component.reachable.ext_is_reachable(index) {
            statements.push(render_ext(index, node, abi)?);
        }
    }
    for (batch_index, batch) in program.batches.iter().enumerate() {
        let first = batch
            .fractions
            .first()
            .ok_or_else(|| format!("{} has empty batch {batch_index}", component.name()))?;
        statements.push(format!(
            "Fraction batch_{batch_index} = Fraction{{q{}, q{}}};",
            first.numerator.index(),
            first.denominator.index()
        ));
        for fraction in &batch.fractions[1..] {
            statements.push(format!(
                "batch_{batch_index} = fraction_add(batch_{batch_index}, Fraction{{q{}, q{}}});",
                fraction.numerator.index(),
                fraction.denominator.index()
            ));
        }
        statements.push(format!("outputs[{batch_index}u] = batch_{batch_index};"));
    }

    let stem = format!("resident_interaction_component_{:02}", component.index());
    let mut header = String::from("// @generated resident-interaction program.\n");
    writeln!(
        header,
        "inline void resident_component_{:02}(uint row, device const ColPtr* sources, device const uint* params, thread Fraction* outputs) {{",
        component.index()
    )
    .unwrap();
    for (part, chunk) in statements.chunks(STATEMENTS_PER_FRAGMENT).enumerate() {
        let fragment = format!("{stem}_{part:02}.inc");
        writeln!(header, "#include \"{fragment}\"").unwrap();
        let mut body = String::from("// @generated reachable typed-DAG statements.\n");
        for statement in chunk {
            writeln!(body, "    {statement}").unwrap();
        }
        insert_unique(files, fragment, body)?;
    }
    header.push_str("}\n");
    let name = format!("{stem}.metal");
    insert_unique(files, name.clone(), header)?;
    Ok(name)
}

fn render_base(
    component: &CapturedResidentComponent,
    index: usize,
    node: &BaseNode,
) -> Result<String, String> {
    let expression = match node {
        BaseNode::Column {
            interaction,
            column,
            offset,
        } => {
            if *offset != 0 {
                return Err(format!("reachable source offset is {offset}"));
            }
            let slot = component
                .reachable
                .source_slot(*interaction, *column)
                .ok_or_else(|| format!("missing source binding {interaction}:{column}"))?;
            format!("m31_canon(sources[{slot}u].data[row])")
        }
        BaseNode::Preprocessed { .. } => {
            return Err("resident interaction MSL rejects preprocessed sources".into());
        }
        BaseNode::Const(value) => format!("{}u", value % 0x7fff_ffff),
        BaseNode::Param(name) => {
            return Err(format!("resident fraction reaches base parameter {name}"));
        }
        BaseNode::Add(lhs, rhs) => base_binary("m31_add", *lhs, *rhs),
        BaseNode::Sub(lhs, rhs) => base_binary("m31_sub", *lhs, *rhs),
        BaseNode::Mul(lhs, rhs) => base_binary("m31_mul", *lhs, *rhs),
        BaseNode::Neg(value) => format!("m31_sub(0u, b{})", value.index()),
        BaseNode::Inv(_) => return Err("resident fraction reaches a base-field inverse".into()),
    };
    Ok(format!("uint b{index} = {expression};"))
}

fn render_ext(index: usize, node: &ExtNode, abi: &Abi) -> Result<String, String> {
    let expression = match node {
        ExtNode::SecureCol(values) => format!(
            "qm31_from_coords(b{}, b{}, b{}, b{})",
            values[0].index(),
            values[1].index(),
            values[2].index(),
            values[3].index()
        ),
        ExtNode::Const(words) => format!(
            "qm31_from_coords({}u, {}u, {}u, {}u)",
            words[0] % 0x7fff_ffff,
            words[1] % 0x7fff_ffff,
            words[2] % 0x7fff_ffff,
            words[3] % 0x7fff_ffff
        ),
        ExtNode::Param(name) => {
            let slot = abi
                .by_name
                .get(name)
                .ok_or_else(|| format!("unknown secure parameter {name}"))?;
            if abi.alpha0.contains(slot) {
                return Err(format!("literal alpha0 {name} reached runtime lowering"));
            }
            format!("load_qm31(params, {slot}u)")
        }
        ExtNode::Add(lhs, rhs) => ext_binary("qm31_add", lhs.index(), rhs.index()),
        ExtNode::Sub(lhs, rhs) => ext_binary("qm31_sub", lhs.index(), rhs.index()),
        ExtNode::Mul(lhs, rhs) => ext_binary("qm31_mul", lhs.index(), rhs.index()),
        ExtNode::Neg(value) => format!("qm31_sub(QM31_ZERO, q{})", value.index()),
    };
    Ok(format!("QM31v q{index} = {expression};"))
}

fn base_binary(operation: &str, lhs: BaseId, rhs: BaseId) -> String {
    format!("{operation}(b{}, b{})", lhs.index(), rhs.index())
}

fn ext_binary(operation: &str, lhs: usize, rhs: usize) -> String {
    format!("{operation}(q{lhs}, q{rhs})")
}

fn insert_unique(
    files: &mut BTreeMap<String, String>,
    name: String,
    source: String,
) -> Result<(), String> {
    if files.insert(name.clone(), source).is_some() {
        return Err(format!("duplicate generated source {name}"));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn emitted_source_bindings(component: &CapturedResidentComponent) -> Vec<SourceBinding> {
    component.reachable.sources().to_vec()
}
