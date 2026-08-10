//! Typed DAG to MSL rendering. Every node is emitted once in arena order.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use crate::aot_dag::{BaseId, BaseNode, DagProgram, ExtNode};
use crate::aot_msl::KERNEL_PREAMBLE;
use crate::composition_csp_aot_schema::{
    CapturedCspComponent, CapturedCspShape, CspShape, shape_digest,
};
use crate::composition_schedule::{COMPONENT_COUNT, CONSTRAINT_COUNTS};

use super::{GeneratedBundle, MAX_SHARD_BYTES, ROOT_SOURCE};

const STATEMENTS_PER_FRAGMENT: usize = 384;

struct Abi {
    relation_by_words: BTreeMap<[u32; 4], usize>,
    relation_by_name: BTreeMap<String, usize>,
    relation_count: usize,
    constraint_starts: [usize; COMPONENT_COUNT],
}

impl Abi {
    fn new(shape: &CapturedCspShape) -> Result<Self, String> {
        let mut relation_by_words = BTreeMap::new();
        let mut relation_by_name = BTreeMap::new();
        for (index, parameter) in shape.relation_parameters.iter().enumerate() {
            if parameter.abi_index != index {
                return Err(format!(
                    "noncanonical relation ABI index: {}",
                    parameter.name
                ));
            }
            if parameter.is_literal_alpha0 {
                if parameter.words != [1, 0, 0, 0] {
                    return Err(format!("nonliteral relation alpha0: {}", parameter.name));
                }
                continue;
            }
            if relation_by_name
                .insert(parameter.name.clone(), parameter.abi_index)
                .is_some()
            {
                return Err(format!("duplicate relation ABI name: {}", parameter.name));
            }
            if relation_by_words
                .insert(parameter.words, parameter.abi_index)
                .is_some()
            {
                return Err(format!(
                    "duplicate tagged relation value: {}",
                    parameter.name
                ));
            }
        }
        let mut next = 0;
        let constraint_starts = std::array::from_fn(|index| {
            let start = next;
            next += CONSTRAINT_COUNTS[index];
            start
        });
        if next != 925 {
            return Err(format!(
                "global constraint schedule is {next}, expected 925"
            ));
        }
        Ok(Self {
            relation_count: shape.relation_parameters.len(),
            relation_by_words,
            relation_by_name,
            constraint_starts,
        })
    }

    fn claimed_sum(&self, component: usize) -> usize {
        self.relation_count + component
    }
}

pub(super) fn generate(
    sha: &CapturedCspShape,
    keccak: &CapturedCspShape,
) -> Result<GeneratedBundle, String> {
    ensure_shared_programs(sha, keccak)?;
    let abi = Abi::new(sha)?;
    let mut files = BTreeMap::new();
    let mut root = String::from(KERNEL_PREAMBLE);
    root.push_str("\nconstant uint CSP_SCHEMA_ERROR = 0x80000000u;\n");

    for component in &sha.components {
        let header = render_component(component, &abi, &mut files)?;
        writeln!(root, "#include \"{header}\"").unwrap();
    }
    for shape in [sha, keccak] {
        let wrappers = render_shape(shape, &mut files)?;
        writeln!(root, "#include \"{wrappers}\"").unwrap();
    }
    files.insert(ROOT_SOURCE.to_owned(), root);

    for (name, source) in &files {
        if source.len() > MAX_SHARD_BYTES {
            return Err(format!(
                "generated shard {name} is {} bytes, exceeds {MAX_SHARD_BYTES}",
                source.len()
            ));
        }
    }
    let total = files.values().map(String::len).sum::<usize>();
    if total > super::MAX_TOTAL_BYTES {
        return Err(format!(
            "generated source is {total} bytes, exceeds {}",
            super::MAX_TOTAL_BYTES
        ));
    }
    let shape_digests = [sha, keccak]
        .into_iter()
        .map(|shape| {
            (
                shape.shape.label(),
                shape_digest(shape).expect("tagged schema relation parameters are unique"),
            )
        })
        .collect();
    Ok(GeneratedBundle {
        files,
        shape_digests,
    })
}

fn ensure_shared_programs(sha: &CapturedCspShape, keccak: &CapturedCspShape) -> Result<(), String> {
    if sha.shape != CspShape::Sha2K || keccak.shape != CspShape::Keccak2K {
        return Err("CSP shapes supplied in noncanonical order".to_owned());
    }
    if sha.components.len() != COMPONENT_COUNT || keccak.components.len() != COMPONENT_COUNT {
        return Err("CSP shape does not contain exactly 27 components".to_owned());
    }
    if sha.relation_parameters != keccak.relation_parameters {
        return Err("CSP relation ABI differs between exact shapes".to_owned());
    }
    for (lhs, rhs) in sha.components.iter().zip(&keccak.components) {
        if lhs.index != rhs.index
            || lhs.name != rhs.name
            || lhs.dag.digest() != rhs.dag.digest()
            || !lhs
                .info
                .mask_offsets
                .iter()
                .eq(rhs.info.mask_offsets.iter())
            || lhs.info.preprocessed_columns != rhs.info.preprocessed_columns
        {
            return Err(format!("component {} is not shape-invariant", lhs.name));
        }
    }
    Ok(())
}

fn render_component(
    component: &CapturedCspComponent,
    abi: &Abi,
    files: &mut BTreeMap<String, String>,
) -> Result<String, String> {
    validate_inverse_contract(&component.dag)?;
    let mut statements =
        Vec::with_capacity(component.dag.node_count() + component.dag.constraints.len());
    for (index, node) in component.dag.arena.base_nodes().iter().enumerate() {
        statements.push(render_base(component, abi, index, node)?);
    }
    for (index, node) in component.dag.arena.ext_nodes().iter().enumerate() {
        statements.push(render_ext(component, abi, index, node)?);
    }
    for (local, constraint) in component.dag.constraints.iter().enumerate() {
        let weight = abi.constraint_starts[component.index] + local;
        statements.push(format!(
            "component_acc = qm31_add(component_acc, qm31_mul(load_qm31(weights, {weight}u), q{}));",
            constraint.index()
        ));
    }

    let stem = format!("composition_csp_component_{:02}", component.index);
    let mut header = String::from("// @generated; exact typed AIR DAG component.\n");
    writeln!(
        header,
        "inline QM31v csp_component_{:02}(device const ColPtr* sources, device const uint* secure_params, device const uint* base_params, device const uint* weights, uint source_start, uint eval_row, uint trace_log, uint eval_log) {{",
        component.index
    )
    .unwrap();
    header.push_str("    QM31v component_acc = QM31_ZERO;\n");
    for (part, chunk) in statements.chunks(STATEMENTS_PER_FRAGMENT).enumerate() {
        let fragment = format!("{stem}_{part:02}.inc");
        writeln!(header, "#include \"{fragment}\"").unwrap();
        let mut body = String::from("// @generated; typed DAG statements.\n");
        for statement in chunk {
            writeln!(body, "    {statement}").unwrap();
        }
        insert_unique(files, fragment, body)?;
    }
    header.push_str("    return component_acc;\n}\n");
    let name = format!("{stem}.metal");
    insert_unique(files, name.clone(), header)?;
    Ok(name)
}

fn render_base(
    component: &CapturedCspComponent,
    _abi: &Abi,
    index: usize,
    node: &BaseNode,
) -> Result<String, String> {
    let expression = match node {
        BaseNode::Column {
            interaction,
            column,
            offset,
        } => {
            let slot = component.source_slot(0, *interaction, *column);
            format!(
                "load_trace(sources, source_start + {slot}u, eval_row, trace_log, eval_log, {offset})"
            )
        }
        BaseNode::Preprocessed { access, .. } => format!(
            "load_trace(sources, source_start + {access}u, eval_row, trace_log, eval_log, 0)"
        ),
        BaseNode::Const(value) => format!("{}u", value % 0x7fff_ffff),
        BaseNode::Param(name) if name == "column_size" => {
            return Ok(format!(
                "// b{index} is the formal column_size; only its pinned inverse may be consumed."
            ));
        }
        BaseNode::Param(name) => return Err(format!("unsupported base parameter {name}")),
        BaseNode::Add(lhs, rhs) => binary("m31_add", *lhs, *rhs),
        BaseNode::Sub(lhs, rhs) => binary("m31_sub", *lhs, *rhs),
        BaseNode::Mul(lhs, rhs) => binary("m31_mul", *lhs, *rhs),
        BaseNode::Neg(value) => format!("m31_sub(0u, b{})", value.index()),
        BaseNode::Inv(value) => match &component.dag.arena.base_nodes()[value.index()] {
            BaseNode::Param(name) if name == "column_size" => {
                format!("base_params[{}u]", component.index)
            }
            _ => return Err(format!("dynamic inverse in component {}", component.name)),
        },
    };
    Ok(format!("uint b{index} = {expression};"))
}

fn render_ext(
    component: &CapturedCspComponent,
    abi: &Abi,
    index: usize,
    node: &ExtNode,
) -> Result<String, String> {
    let expression = match node {
        ExtNode::SecureCol(values) => format!(
            "qm31_from_coords(b{}, b{}, b{}, b{})",
            values[0].index(),
            values[1].index(),
            values[2].index(),
            values[3].index()
        ),
        ExtNode::Const(words) => {
            if let Some(parameter) = abi.relation_by_words.get(words) {
                format!("load_qm31(secure_params, {parameter}u)")
            } else {
                format!(
                    "qm31_from_coords({}u, {}u, {}u, {}u)",
                    words[0], words[1], words[2], words[3]
                )
            }
        }
        ExtNode::Param(name) if name == "claimed_sum" => format!(
            "load_qm31(secure_params, {}u)",
            abi.claimed_sum(component.index)
        ),
        ExtNode::Param(name) => abi
            .relation_by_name
            .get(name)
            .map(|index| format!("load_qm31(secure_params, {index}u)"))
            .ok_or_else(|| format!("unsupported secure parameter {name}"))?,
        ExtNode::Add(lhs, rhs) => ext_binary("qm31_add", lhs.index(), rhs.index()),
        ExtNode::Sub(lhs, rhs) => ext_binary("qm31_sub", lhs.index(), rhs.index()),
        ExtNode::Mul(lhs, rhs) => ext_binary("qm31_mul", lhs.index(), rhs.index()),
        ExtNode::Neg(value) => format!("qm31_sub(QM31_ZERO, q{})", value.index()),
    };
    Ok(format!("QM31v q{index} = {expression};"))
}

fn binary(operation: &str, lhs: BaseId, rhs: BaseId) -> String {
    format!("{operation}(b{}, b{})", lhs.index(), rhs.index())
}

fn ext_binary(operation: &str, lhs: usize, rhs: usize) -> String {
    format!("{operation}(q{lhs}, q{rhs})")
}

fn validate_inverse_contract(program: &DagProgram) -> Result<(), String> {
    let column_size = program
        .arena
        .base_nodes()
        .iter()
        .enumerate()
        .filter_map(|(index, node)| {
            matches!(node, BaseNode::Param(name) if name == "column_size").then_some(index)
        })
        .collect::<BTreeSet<_>>();
    for (index, node) in program.arena.base_nodes().iter().enumerate() {
        match node {
            BaseNode::Add(lhs, rhs) | BaseNode::Sub(lhs, rhs) | BaseNode::Mul(lhs, rhs) => {
                if column_size.contains(&lhs.index()) || column_size.contains(&rhs.index()) {
                    return Err(format!(
                        "column_size has a direct consumer at base node {index}"
                    ));
                }
            }
            BaseNode::Neg(value) if column_size.contains(&value.index()) => {
                return Err(format!(
                    "column_size has a direct consumer at base node {index}"
                ));
            }
            BaseNode::Inv(value) => {
                if !column_size.contains(&value.index()) {
                    return Err(format!("dynamic inverse at base node {index}"));
                }
            }
            _ => {}
        }
    }
    for (index, node) in program.arena.ext_nodes().iter().enumerate() {
        if let ExtNode::SecureCol(values) = node
            && values
                .iter()
                .any(|value| column_size.contains(&value.index()))
        {
            return Err(format!("column_size escapes into extension node {index}"));
        }
    }
    Ok(())
}

fn render_shape(
    shape: &CapturedCspShape,
    files: &mut BTreeMap<String, String>,
) -> Result<String, String> {
    let digest = shape_digest(shape).ok_or_else(|| "duplicate schema relation tag".to_owned())?;
    let mut source = String::from("// @generated; exact CSP shape kernels.\n");
    for (eval_log, components) in shape.buckets().iter().rev() {
        render_kernel(&mut source, shape, *eval_log, components, digest)?;
    }
    let name = format!("composition_csp_{}_kernels.metal", shape.shape.label());
    insert_unique(files, name.clone(), source)?;
    Ok(name)
}

fn render_kernel(
    source: &mut String,
    shape: &CapturedCspShape,
    eval_log: u32,
    components: &[usize],
    digest: [u32; 8],
) -> Result<(), String> {
    let kernel = format!("composition_csp_{}_log{eval_log}", shape.shape.label());
    writeln!(source, "kernel void {kernel}(").unwrap();
    source.push_str("    device const ColPtr* sources [[buffer(0)]], device const uint* secure_params [[buffer(1)]],\n");
    source.push_str("    device const uint* base_params [[buffer(2)]], device const uint* weights [[buffer(3)]],\n");
    source.push_str(
        "    device const uint* denom_inv [[buffer(4)]], device uint* out0 [[buffer(5)]],\n",
    );
    source.push_str("    device uint* out1 [[buffer(6)]], device uint* out2 [[buffer(7)]], device uint* out3 [[buffer(8)]],\n");
    source.push_str("    constant DispatchParams& dispatch [[buffer(9)]], device const uint* manifest [[buffer(10)]],\n");
    source.push_str(
        "    device atomic_uint* error [[buffer(11)]], uint row [[thread_position_in_grid]]) {\n",
    );
    let mismatch = digest
        .iter()
        .enumerate()
        .map(|(index, word)| format!("manifest[{index}] != 0x{word:08x}u"))
        .collect::<Vec<_>>()
        .join(" || ");
    writeln!(source, "    if ({mismatch}) {{ atomic_fetch_or_explicit(error, CSP_SCHEMA_ERROR, memory_order_relaxed); return; }}").unwrap();
    writeln!(source, "    uint eval_row = row + dispatch.row_start; if (row >= dispatch.n_rows || eval_row >= (1u << {eval_log}u)) return;").unwrap();
    source.push_str("    QM31v bucket_acc = QM31_ZERO;\n");
    let mut source_start = 0;
    for index in components {
        let component = &shape.components[*index];
        if component.trace_log + 1 != eval_log {
            return Err(format!(
                "component {} assigned to wrong bucket",
                component.name
            ));
        }
        writeln!(source, "    bucket_acc = qm31_add(bucket_acc, csp_component_{index:02}(sources, secure_params, base_params, weights, {source_start}u, eval_row, {}u, {eval_log}u));", component.trace_log).unwrap();
        source_start += component.source_count();
    }
    let trace_log = eval_log - 1;
    writeln!(
        source,
        "    uint denominator = m31_canon(denom_inv[eval_row >> {trace_log}u]);"
    )
    .unwrap();
    source.push_str("    bucket_acc = qm31_scale_m31(bucket_acc, denominator);\n");
    source.push_str("    out0[row] = bucket_acc.a.a; out1[row] = bucket_acc.a.b; out2[row] = bucket_acc.b.a; out3[row] = bucket_acc.b.b;\n}\n");
    Ok(())
}

fn insert_unique(
    files: &mut BTreeMap<String, String>,
    name: String,
    source: String,
) -> Result<(), String> {
    if files.insert(name.clone(), source).is_some() {
        return Err(format!("duplicate generated source path {name}"));
    }
    Ok(())
}
