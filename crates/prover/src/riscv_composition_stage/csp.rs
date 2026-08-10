//! Canonical host bindings for exact full-shape CSP composition kernels.

use std::collections::BTreeMap;

use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::prover::Trace;
use stwo::prover::backend::CpuBackend;
use stwo_constraint_framework::{
    FrameworkComponent, FrameworkEval, RelationParameterEvaluator, RelationParameterSet,
};

use super::bindings::{column_size_inverse, component_sources, denominator_inverses};
use crate::components::Components;
use crate::composition_aot_metal::{CspBucketInput, CspCompositionInputs};
use crate::composition_csp_aot_manifest::{
    CSP_ALPHA0_SLOTS, CSP_KECCAK2K_KERNELS, CSP_SECURE_PARAM_COUNT, CSP_SHA2K_KERNELS,
    CspKernelManifest,
};
use crate::composition_csp_aot_schema::{COMPONENT_SOURCE_COUNTS, CspShape, RELATION_ABI};

struct OwnedCspBucket<'trace> {
    sources: Vec<&'trace [BaseField]>,
    denominator: [BaseField; 2],
}

pub(crate) struct CspBindings<'trace> {
    shape: CspShape,
    buckets: Vec<OwnedCspBucket<'trace>>,
    secure_params: Vec<SecureField>,
    base_params: Vec<BaseField>,
}

fn kernels(shape: CspShape) -> &'static [CspKernelManifest] {
    match shape {
        CspShape::Sha2K => &CSP_SHA2K_KERNELS,
        CspShape::Keccak2K => &CSP_KECCAK2K_KERNELS,
    }
}

fn merge_relations<E: FrameworkEval>(
    component: &FrameworkComponent<E>,
    relations: &mut BTreeMap<String, RelationParameterSet>,
) -> Option<()> {
    for (name, parameters) in component
        .evaluate(RelationParameterEvaluator::new())
        .into_parameters()
    {
        if let Some(previous) = relations.insert(name, parameters.clone())
            && previous != parameters
        {
            return None;
        }
    }
    Some(())
}

fn capture_component<'trace, E: FrameworkEval>(
    component: &FrameworkComponent<E>,
    trace: &'trace Trace<'_, CpuBackend>,
    index: usize,
    expected_log: u32,
    relations: &mut BTreeMap<String, RelationParameterSet>,
) -> Option<Vec<&'trace [BaseField]>> {
    if component.log_size() != expected_log {
        return None;
    }
    merge_relations(component, relations)?;
    let preprocessed = component
        .preprocessed_columns()
        .iter()
        .map(|column| column.id.as_str())
        .collect::<Vec<_>>();
    component_sources(
        component,
        trace,
        COMPONENT_SOURCE_COUNTS[index],
        1usize << (expected_log + 1),
        &preprocessed,
    )
}

impl<'trace> CspBindings<'trace> {
    pub(crate) fn new(
        components: &Components,
        trace: &'trace Trace<'_, CpuBackend>,
        shape: CspShape,
    ) -> Option<Self> {
        let logs = shape.trace_logs();
        let mut relations = BTreeMap::new();
        let mut sources = Vec::with_capacity(logs.len());
        let mut claims = Vec::with_capacity(logs.len());
        macro_rules! capture {
            ($index:expr, $field:ident) => {{
                sources.push(capture_component(
                    &components.$field,
                    trace,
                    $index,
                    logs[$index],
                    &mut relations,
                )?);
                claims.push(components.$field.claimed_sum());
            }};
        }
        capture!(0, auipc);
        capture!(1, base_alu_imm);
        capture!(2, base_alu_reg);
        capture!(3, branch_eq);
        capture!(4, branch_lt);
        capture!(5, div);
        capture!(6, jal);
        capture!(7, jalr);
        capture!(8, load_store);
        capture!(9, lt_imm);
        capture!(10, lt_reg);
        capture!(11, lui);
        capture!(12, mul);
        capture!(13, mulh);
        capture!(14, shifts_imm);
        capture!(15, shifts_reg);
        capture!(16, program);
        capture!(17, memory);
        capture!(18, merkle);
        capture!(19, poseidon2);
        capture!(20, clock_update);
        capture!(21, bitwise);
        capture!(22, range_check_20);
        capture!(23, range_check_8_11);
        capture!(24, range_check_8_8_4);
        capture!(25, range_check_8_8);
        capture!(26, range_check_m31);

        if relations.len() != RELATION_ABI.len() {
            return None;
        }
        let mut secure_params = Vec::with_capacity(CSP_SECURE_PARAM_COUNT);
        for (name, arity) in RELATION_ABI {
            let relation = relations.get(name)?;
            if relation.alphas.len() != arity {
                return None;
            }
            secure_params.extend_from_slice(&relation.alphas);
            secure_params.push(relation.z);
        }
        secure_params.extend(claims);
        if secure_params.len() != CSP_SECURE_PARAM_COUNT {
            return None;
        }
        if !CSP_ALPHA0_SLOTS
            .iter()
            .all(|&slot| secure_params[slot].to_m31_array().map(|word| word.0) == [1, 0, 0, 0])
        {
            return None;
        }
        let base_params = logs
            .iter()
            .map(|log| column_size_inverse(*log))
            .collect::<Vec<_>>();
        let buckets = kernels(shape)
            .iter()
            .map(|kernel| {
                let bucket_sources = kernel
                    .components
                    .iter()
                    .flat_map(|index| sources[*index].iter().copied())
                    .collect::<Vec<_>>();
                (bucket_sources.len() == kernel.sources).then(|| OwnedCspBucket {
                    sources: bucket_sources,
                    denominator: denominator_inverses(kernel.eval_log - 1),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            shape,
            buckets,
            secure_params,
            base_params,
        })
    }

    pub(crate) fn inputs<'borrow>(
        &'borrow self,
        weights: &'borrow [SecureField],
    ) -> CspCompositionInputs<'borrow>
    where
        'trace: 'borrow,
    {
        CspCompositionInputs {
            shape: self.shape,
            buckets: self
                .buckets
                .iter()
                .map(|bucket| CspBucketInput {
                    sources: &bucket.sources,
                    denom_inv: &bucket.denominator,
                })
                .collect(),
            secure_params: &self.secure_params,
            base_params: &self.base_params,
            weights,
        }
    }
}
