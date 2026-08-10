//! Live schema for the exact SHA/Keccak resident-interaction cohort.

use crate::composition_csp_aot_schema::{
    CapturedCspComponent, CapturedCspShape, CspShape, RELATION_ABI, RELATION_ALPHA0_SLOTS,
    RelationParameter, capture_shape,
};
use crate::composition_schedule::COMPONENT_NAMES;

#[cfg(test)]
mod differential;
mod digest;
mod reachability;

pub(crate) use digest::{component_digest, shape_digest};
pub(crate) use reachability::{Reachability, SourceBinding};

pub(crate) const HOT_COMPONENT_INDICES: [usize; 10] = [1, 2, 3, 4, 8, 14, 16, 17, 18, 19];
pub(crate) const SHA2K_HOT_TRACE_LOGS: [u32; 10] = [11, 17, 7, 7, 15, 16, 13, 10, 15, 15];
pub(crate) const KECCAK2K_HOT_TRACE_LOGS: [u32; 10] = [13, 17, 8, 7, 17, 16, 12, 11, 14, 14];
pub(crate) const FRACTION_COUNT: usize = 102;
pub(crate) const SECURE_COLUMN_COUNT: usize = 54;
pub(crate) const BASE_COLUMN_COUNT: usize = 216;
pub(crate) const COMPONENT_FRACTION_COUNTS: [usize; 10] = [16, 18, 9, 11, 14, 13, 5, 7, 5, 4];
pub(crate) const COMPONENT_SECURE_COLUMN_COUNTS: [usize; 10] = [8, 9, 5, 6, 7, 7, 3, 4, 3, 2];
pub(crate) const COMPONENT_BASE_NODE_COUNTS: [usize; 10] = [68, 68, 44, 65, 88, 80, 16, 17, 18, 45];
pub(crate) const COMPONENT_EXT_NODE_COUNTS: [usize; 10] =
    [180, 206, 119, 133, 174, 145, 62, 81, 54, 200];
pub(crate) const COMPONENT_SOURCE_COUNTS: [usize; 10] = [29, 37, 26, 35, 42, 38, 8, 9, 10, 35];
pub(crate) const COMPONENT_DAG_DIGESTS: [[u32; 8]; 10] = [
    [
        0x47df8a23, 0xf3fcc526, 0x43a8cc77, 0x4d1843c8, 0xb782849d, 0xc3f04b8f, 0xe32d5b7c,
        0xf90f5f2d,
    ],
    [
        0x7e338985, 0x729d2e45, 0x072bbb3a, 0x1a201b33, 0x225b44d4, 0x3b99f8b3, 0xfe1241a8,
        0x376b4af5,
    ],
    [
        0xaa4cd8d7, 0xfa9b7731, 0x41da091f, 0x8a739781, 0x978f2996, 0x8c8ebfff, 0x915f7a80,
        0xf604f34e,
    ],
    [
        0x50b2bab4, 0x8dafe65d, 0xaafcb975, 0x51de3be0, 0x9e35e671, 0xaf07c402, 0x93bb1f36,
        0x52b78949,
    ],
    [
        0x9a832ece, 0x9113f2b7, 0x6ef772e9, 0x1b8f8787, 0x5d92082e, 0xfc09aa49, 0xe176f95c,
        0xa1c49d52,
    ],
    [
        0x28a72e71, 0x6036132f, 0xce2c1dec, 0x8409d0f3, 0x66699cfd, 0x2ac3bff0, 0xca2195f3,
        0x1aa955f9,
    ],
    [
        0x6a91c082, 0x6aac35e6, 0xe2bb28a5, 0x6f18208a, 0x98a342a5, 0x09684bfd, 0xdd7c7c44,
        0x1efab0fa,
    ],
    [
        0xd37d6ca6, 0x0eedaf34, 0xbcf9518a, 0x58bdd8d4, 0x61cfd96e, 0x04132b88, 0x5116cddc,
        0x511031d4,
    ],
    [
        0xaaa62d7b, 0xfb4668d8, 0x66301974, 0x06ff9259, 0xd0e932a4, 0xb6fecb6a, 0x5afb76ce,
        0x73914c99,
    ],
    [
        0x19a1b5e5, 0xf7f7397c, 0x533268fc, 0x7c4ad222, 0x50ea4acc, 0x41c11b82, 0xbac09b10,
        0xa74ba7fe,
    ],
];
pub(crate) const SHA2K_SCHEMA_DIGEST: [u32; 8] = [
    0x19e84587, 0x2815d80b, 0x1be509c0, 0xa1599b80, 0xe1e7f91a, 0xcfcf45a9, 0x46290bad, 0x0be77525,
];
pub(crate) const KECCAK2K_SCHEMA_DIGEST: [u32; 8] = [
    0xa2f2cb2b, 0x2baeca19, 0xe475badd, 0x1e05f623, 0xb13be8aa, 0x9e5e099d, 0x310b01b5, 0x36543bf7,
];
pub(crate) const RELATION_PARAM_COUNT: usize = 92;
pub(crate) const REACHABLE_BINDING_BUDGET: usize = 320;
pub(crate) const TOTAL_NODE_BUDGET: usize = 100_000;
pub(crate) const POSEIDON_NODE_BUDGET: usize = 20_000;

/// Exact interaction algorithm bound into the live 256-bit schema.
pub(crate) const LOWERING_CONTRACT: &[&str] = &[
    "roots:raw-logup-fractions-in-component-write-order;numerator-then-denominator",
    "cohort:canonical-components-1,2,3,4,8,14,16,17,18,19;fixed-lookups-separate",
    "relation-abi:92-qm31-slots-in-global-csp-order;all-alpha0-slots-raw-exact-one",
    "relation-lowering:alpha0-is-literal;all-other-alpha-and-z-leaves-use-explicit-abi-index",
    "host-admission:all-92-relation-qm31-coordinates-raw-canonical-less-than-P;reject-plus-P-before-submit",
    "source-abi:reachable-original-trace-columns-only;component-local-column-order;offset-zero",
    "m31-source-load:raw-P-canonicalizes-to-zero;all-output-and-claim-coordinates-are-canonical-less-than-P",
    "fraction-add:(n0,d0)+(n1,d1)=(d1*n0+d0*n1,d0*d1);left-fold-in-write-order",
    "batching:captured-finalize-call-order;captured-batch-size;short-final-batch-preserved",
    "row-generation:reverse-batch-order-denominator-product;one-batch-inversion;forward-prefix-recovery",
    "poles:denominator-canonicalizing-to-zero-is-recorded;all-results-discarded;post-submit-terminal",
    "partial-groups:ceil-divide-by-256;inactive-lanes-read-write-nothing;use-fraction-zero-over-one;join-every-barrier;never-signal-poles",
    "scan-storage:scan-index-even-forward-odd-reverse-circle-index;then-bit-reverse-to-storage-row",
    "scan:inclusive-local-prefix;exclusive-block-prefix;last-secure-column-only",
    "centering:unshifted-inclusive-prefix-minus-claimed-sum-times-(scan-index-plus-one)-times-inverse(2^trace-log)",
    "storage:54-qm31-columns-as-216-coordinate-major-m31-columns;canonical-component-and-batch-order",
    "claims:ten-claimed-sums-in-canonical-component-order;install-all-ten-traces-and-claims-atomically-after-full-validation",
    "terminal-policy:pre-submit-decline-only;every-error-after-submit-terminal;checked-command-buffer",
    "lowering-version:resident-interaction-hot10-phase1-v1",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResidentShape {
    Sha2K,
    Keccak2K,
}

impl ResidentShape {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Sha2K => "sha2k",
            Self::Keccak2K => "keccak2k",
        }
    }

    pub(crate) const fn csp_shape(self) -> CspShape {
        match self {
            Self::Sha2K => CspShape::Sha2K,
            Self::Keccak2K => CspShape::Keccak2K,
        }
    }

    pub(crate) const fn hot_trace_logs(self) -> &'static [u32; 10] {
        match self {
            Self::Sha2K => &SHA2K_HOT_TRACE_LOGS,
            Self::Keccak2K => &KECCAK2K_HOT_TRACE_LOGS,
        }
    }
}

pub(crate) struct CapturedResidentComponent {
    pub(crate) component: CapturedCspComponent,
    pub(crate) reachable: Reachability,
}

impl CapturedResidentComponent {
    pub(crate) fn index(&self) -> usize {
        self.component.index
    }

    pub(crate) fn name(&self) -> &'static str {
        self.component.name
    }

    pub(crate) fn fraction_count(&self) -> usize {
        self.component.dag.fractions.len()
    }

    pub(crate) fn batch_count(&self) -> usize {
        self.component.dag.batches.len()
    }
}

pub(crate) struct CapturedResidentShape {
    pub(crate) shape: ResidentShape,
    pub(crate) relation_parameters: Vec<RelationParameter>,
    pub(crate) components: Vec<CapturedResidentComponent>,
}

impl CapturedResidentShape {
    pub(crate) fn fraction_count(&self) -> usize {
        self.components
            .iter()
            .map(|component| component.fraction_count())
            .sum()
    }

    pub(crate) fn secure_column_count(&self) -> usize {
        self.components
            .iter()
            .map(|component| component.batch_count())
            .sum()
    }

    pub(crate) fn reachable_binding_count(&self) -> usize {
        self.components
            .iter()
            .map(|component| component.reachable.sources().len())
            .sum()
    }

    pub(crate) fn reachable_node_count(&self) -> usize {
        self.components
            .iter()
            .map(|component| component.reachable.node_count())
            .sum()
    }
}

pub(crate) fn capture_resident_shape(
    shape: ResidentShape,
) -> Result<CapturedResidentShape, String> {
    let CapturedCspShape {
        relation_parameters,
        components,
        ..
    } = capture_shape(shape.csp_shape());
    validate_relation_abi(&relation_parameters)?;

    let mut selected = Vec::with_capacity(HOT_COMPONENT_INDICES.len());
    let mut components = components.into_iter().map(Some).collect::<Vec<_>>();
    for (slot, index) in HOT_COMPONENT_INDICES.into_iter().enumerate() {
        let component = components[index]
            .take()
            .ok_or_else(|| format!("missing resident component {index}"))?;
        if component.index != index || component.name != COMPONENT_NAMES[index] {
            return Err(format!(
                "resident component {index} is out of canonical order"
            ));
        }
        let expected_log = shape.hot_trace_logs()[slot];
        if component.trace_log != expected_log {
            return Err(format!(
                "{} trace log is {}, expected {expected_log}",
                component.name, component.trace_log
            ));
        }
        let reachable = Reachability::from_fraction_roots(&component.dag)?;
        if component.dag.fractions.len() != COMPONENT_FRACTION_COUNTS[slot]
            || component.dag.batches.len() != COMPONENT_SECURE_COLUMN_COUNTS[slot]
        {
            return Err(format!(
                "{} interaction cardinality differs: fractions={} batches={}",
                component.name,
                component.dag.fractions.len(),
                component.dag.batches.len()
            ));
        }
        validate_reachable_parameters(&component, &reachable, &relation_parameters)?;
        let captured_component = CapturedResidentComponent {
            component,
            reachable,
        };
        if captured_component.reachable.base_count() != COMPONENT_BASE_NODE_COUNTS[slot]
            || captured_component.reachable.ext_count() != COMPONENT_EXT_NODE_COUNTS[slot]
            || captured_component.reachable.sources().len() != COMPONENT_SOURCE_COUNTS[slot]
            || component_digest(&captured_component) != COMPONENT_DAG_DIGESTS[slot]
        {
            return Err(format!(
                "{} reachable interaction inventory differs",
                captured_component.name()
            ));
        }
        selected.push(captured_component);
    }
    let captured = CapturedResidentShape {
        shape,
        relation_parameters,
        components: selected,
    };
    validate_totals(&captured)?;
    let expected_digest = match shape {
        ResidentShape::Sha2K => SHA2K_SCHEMA_DIGEST,
        ResidentShape::Keccak2K => KECCAK2K_SCHEMA_DIGEST,
    };
    let actual_digest = shape_digest(&captured);
    if actual_digest != expected_digest {
        return Err(format!(
            "{} resident schema digest differs: actual={actual_digest:08x?} expected={expected_digest:08x?}",
            shape.label()
        ));
    }
    Ok(captured)
}

fn validate_relation_abi(parameters: &[RelationParameter]) -> Result<(), String> {
    if parameters.len() != RELATION_PARAM_COUNT {
        return Err(format!("relation ABI has {} slots", parameters.len()));
    }
    let mut expected_index = 0usize;
    for (relation, arity) in RELATION_ABI {
        for alpha in 0..arity {
            let parameter = &parameters[expected_index];
            let name = format!("{relation}_alpha{alpha}");
            if parameter.abi_index != expected_index
                || parameter.name != name
                || parameter.is_literal_alpha0 != (alpha == 0)
                || (alpha == 0 && parameter.words != [1, 0, 0, 0])
            {
                return Err(format!(
                    "invalid relation ABI slot {expected_index}: {name}"
                ));
            }
            expected_index += 1;
        }
        let parameter = &parameters[expected_index];
        let name = format!("{relation}_z");
        if parameter.abi_index != expected_index
            || parameter.name != name
            || parameter.is_literal_alpha0
        {
            return Err(format!(
                "invalid relation ABI slot {expected_index}: {name}"
            ));
        }
        expected_index += 1;
    }
    let alpha0 = parameters
        .iter()
        .filter(|parameter| parameter.is_literal_alpha0)
        .map(|parameter| parameter.abi_index)
        .collect::<Vec<_>>();
    if alpha0 != RELATION_ALPHA0_SLOTS {
        return Err("relation alpha0 slot list differs from the global ABI".into());
    }
    Ok(())
}

fn validate_reachable_parameters(
    component: &CapturedCspComponent,
    reachable: &Reachability,
    parameters: &[RelationParameter],
) -> Result<(), String> {
    for (index, node) in component.dag.arena.base_nodes().iter().enumerate() {
        if reachable.base_is_reachable(index) && matches!(node, crate::aot_dag::BaseNode::Param(_))
        {
            return Err(format!(
                "{} fraction reaches base parameter {node:?}",
                component.name
            ));
        }
    }
    for (index, node) in component.dag.arena.ext_nodes().iter().enumerate() {
        if !reachable.ext_is_reachable(index) {
            continue;
        }
        match node {
            crate::aot_dag::ExtNode::Param(name) => {
                let Some(parameter) = parameters.iter().find(|parameter| parameter.name == *name)
                else {
                    return Err(format!(
                        "{} reaches unknown parameter {name}",
                        component.name
                    ));
                };
                if parameter.is_literal_alpha0 {
                    return Err(format!("{} loads literal alpha0 {name}", component.name));
                }
            }
            crate::aot_dag::ExtNode::Const(words) => {
                if parameters
                    .iter()
                    .any(|parameter| !parameter.is_literal_alpha0 && parameter.words == *words)
                {
                    return Err(format!(
                        "{} embeds a capture-time relation tag",
                        component.name
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_totals(shape: &CapturedResidentShape) -> Result<(), String> {
    if shape.components.len() != HOT_COMPONENT_INDICES.len()
        || shape.fraction_count() != FRACTION_COUNT
        || shape.secure_column_count() != SECURE_COLUMN_COUNT
        || SECURE_COLUMN_COUNT * 4 != BASE_COLUMN_COUNT
    {
        return Err(format!(
            "resident totals differ: components={} fractions={} secure_columns={}",
            shape.components.len(),
            shape.fraction_count(),
            shape.secure_column_count()
        ));
    }
    if shape.reachable_binding_count() > REACHABLE_BINDING_BUDGET {
        return Err(format!(
            "resident source bindings {} exceed {REACHABLE_BINDING_BUDGET}",
            shape.reachable_binding_count()
        ));
    }
    if shape.reachable_node_count() > TOTAL_NODE_BUDGET {
        return Err(format!(
            "resident reachable nodes {} exceed {TOTAL_NODE_BUDGET}",
            shape.reachable_node_count()
        ));
    }
    let poseidon = shape
        .components
        .iter()
        .find(|component| component.index() == 19)
        .expect("Poseidon is in the exact cohort");
    if poseidon.reachable.node_count() >= POSEIDON_NODE_BUDGET {
        return Err(format!(
            "Poseidon reachable nodes {} must stay below {POSEIDON_NODE_BUDGET}",
            poseidon.reachable.node_count()
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "resident_interaction_schema/tests.rs"]
mod tests;
