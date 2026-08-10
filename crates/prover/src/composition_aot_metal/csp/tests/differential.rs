//! Bounded typed-DAG ↔ Metal differentials for every exact CSP bucket.

use std::collections::BTreeSet;
use std::ffi::c_void;

use metal::{MTLResourceUsage, MTLSize};
use num_traits::{One, Zero};
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;

use super::super::*;
use crate::aot_dag::{DagInterpreterInputs, interpret_constraints};
use crate::composition_csp_aot_manifest::{CSP_RELATION_PARAM_COUNT, CSP_WEIGHT_COUNT};
use crate::composition_csp_aot_schema::column_size_inverse;
use crate::composition_csp_aot_schema::{CapturedCspShape, CspShape, RELATION_ABI, capture_shape};
use crate::composition_schedule::CONSTRAINT_COUNTS;

const CHECK_ROWS: usize = 3;

fn secure(words: [u32; 4]) -> SecureField {
    SecureField::from_m31_array(words.map(BaseField::from_u32_unchecked))
}

fn canonical(value: SecureField) -> SecureField {
    SecureField::from_m31_array(value.to_m31_array().map(|coordinate| {
        BaseField::from_u32_unchecked(if coordinate.0 == P { 0 } else { coordinate.0 })
    }))
}

fn test_secure(seed: usize) -> SecureField {
    let base = 1_000_003u64 + seed as u64 * 65_537;
    secure(std::array::from_fn(|lane| {
        ((base + lane as u64 * 104_729) % (P as u64 - 1) + 1) as u32
    }))
}

pub(super) fn parameters(
    captured: &CapturedCspShape,
    seed: usize,
) -> (Vec<SecureField>, Vec<BaseField>, Vec<SecureField>) {
    let mut secure_params = Vec::with_capacity(CSP_SECURE_PARAM_COUNT);
    for (relation, (_, arity)) in RELATION_ABI.iter().enumerate() {
        let alpha = test_secure(seed + relation * 2);
        let mut power = SecureField::one();
        for _ in 0..*arity {
            secure_params.push(power);
            power *= alpha;
        }
        secure_params.push(test_secure(seed + relation * 2 + 1));
    }
    assert_eq!(secure_params.len(), CSP_RELATION_PARAM_COUNT);
    let captured_tags = captured
        .relation_parameters
        .iter()
        .filter(|parameter| !parameter.is_literal_alpha0)
        .map(|parameter| parameter.words)
        .collect::<BTreeSet<_>>();
    let nonliteral = captured
        .relation_parameters
        .iter()
        .filter(|parameter| !parameter.is_literal_alpha0)
        .map(|parameter| {
            secure_params[parameter.abi_index]
                .to_m31_array()
                .map(|word| word.0)
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(nonliteral.len(), 80);
    assert!(nonliteral.is_disjoint(&captured_tags));
    for &slot in &CSP_ALPHA0_SLOTS {
        assert_eq!(
            secure_params[slot].to_m31_array().map(|word| word.0),
            [1, 0, 0, 0]
        );
    }
    secure_params.extend((0..CSP_COMPONENT_COUNT).map(|index| test_secure(seed + 10_000 + index)));
    let base_params = captured
        .shape
        .trace_logs()
        .map(|log| BaseField::from_u32_unchecked(column_size_inverse(log)));
    let weights = (0..CSP_WEIGHT_COUNT)
        .map(|index| test_secure(seed + 20_000 + index))
        .collect();
    (secure_params, base_params.to_vec(), weights)
}

fn arena_value(eval_log: u32, index: usize) -> BaseField {
    if index == 0 {
        return BaseField::from_u32_unchecked(P);
    }
    let value = u64::from(eval_log) * 50_000_000 + index as u64;
    assert!(value < P as u64);
    BaseField::from_u32_unchecked(value as u32)
}

pub(super) fn source_arenas(kernels: &[CspKernelManifest]) -> Vec<Vec<BaseField>> {
    kernels
        .iter()
        .map(|kernel| {
            let rows = 1usize << kernel.eval_log;
            (0..rows + kernel.sources)
                .map(|index| arena_value(kernel.eval_log, index))
                .collect()
        })
        .collect()
}

fn bit_reverse_index(index: usize, log_size: u32) -> usize {
    index.reverse_bits() >> (usize::BITS - log_size)
}

fn signed_offset_index(row: usize, trace_log: u32, eval_log: u32, offset: isize) -> usize {
    let natural = bit_reverse_index(row, eval_log);
    let half_size = 1usize << (eval_log - 1);
    let step = offset * (1isize << (eval_log - trace_log - 1));
    let relative = if natural < half_size {
        natural as isize + step
    } else {
        (natural - half_size) as isize - step
    };
    let relative = relative.rem_euclid(half_size as isize) as usize;
    let shifted = relative + usize::from(natural >= half_size) * half_size;
    bit_reverse_index(shifted, eval_log)
}

fn source_index(row: usize, trace_log: u32, eval_log: u32, offset: isize) -> usize {
    if offset == 0 {
        row
    } else {
        signed_offset_index(row, trace_log, eval_log, offset)
    }
}

pub(super) fn expected_bucket(
    captured: &CapturedCspShape,
    kernel: &CspKernelManifest,
    sources: &[&[BaseField]],
    weights: &[SecureField],
    secure_params: &[SecureField],
    denominator: &[BaseField; 2],
    eval_row: usize,
) -> SecureField {
    let secure_by_name = captured
        .relation_parameters
        .iter()
        .map(|parameter| (parameter.name.as_str(), secure_params[parameter.abi_index]))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut result = SecureField::zero();
    let mut source_start = 0;
    for &component_index in kernel.components {
        let component = &captured.components[component_index];
        assert!(component.info.mask_offsets[0].is_empty());
        let claim = secure_params[CSP_RELATION_PARAM_COUNT + component_index];
        let values = interpret_constraints(
            &component.dag,
            &DagInterpreterInputs {
                trace_log: component.trace_log,
                claimed_sum: claim,
                column: &|interaction, column, offset| {
                    assert!(interaction < component.info.mask_offsets.len());
                    assert!(column < component.info.mask_offsets[interaction].len());
                    // This is intentionally derived in the test, independently
                    // of the renderer's `CapturedCspComponent::source_slot`.
                    let slot = source_start
                        + component.info.preprocessed_columns.len()
                        + component.info.mask_offsets[..interaction]
                            .iter()
                            .map(Vec::len)
                            .sum::<usize>()
                        + column;
                    let index =
                        source_index(eval_row, component.trace_log, kernel.eval_log, offset);
                    sources[slot][index]
                },
                preprocessed: &|id, access| {
                    assert_eq!(id, component.info.preprocessed_columns[access].id);
                    sources[source_start + access][eval_row]
                },
                secure_parameter: &|name| secure_by_name.get(name).copied(),
            },
        )
        .expect("reviewed CSP DAG must remain scalar-interpretable");
        let weight_start = CONSTRAINT_COUNTS[..component_index].iter().sum::<usize>();
        result += values
            .into_iter()
            .zip(&weights[weight_start..weight_start + CONSTRAINT_COUNTS[component_index]])
            .fold(SecureField::zero(), |sum, (value, weight)| {
                sum + value * *weight
            });
        source_start += component.source_count();
    }
    assert_eq!(source_start, kernel.sources);
    canonical(result * denominator[eval_row >> (kernel.eval_log - 1)])
}

fn encode_rows(
    encoder: &metal::ComputeCommandEncoderRef,
    bucket: &BoundBucket,
    rows: u32,
    row_start: u32,
    output_offset: u64,
) {
    for (coordinate, output) in bucket.outputs.iter().enumerate() {
        encoder.set_buffer(5 + coordinate as u64, Some(output), output_offset);
    }
    let dispatch = DispatchParams {
        n_rows: rows,
        row_start,
    };
    encoder.set_bytes(
        9,
        size_of::<DispatchParams>() as u64,
        (&dispatch as *const DispatchParams).cast::<c_void>(),
    );
    encoder.dispatch_threads(
        MTLSize::new(rows as u64, 1, 1),
        MTLSize::new(rows as u64, 1, 1),
    );
}

fn run_shape(shape: CspShape) {
    metal::objc::rc::autoreleasepool(|| {
        let captured = capture_shape(shape);
        let (kernels, manifest_digest, _) = manifest(shape);
        let arenas = source_arenas(kernels);
        let source_columns = kernels
            .iter()
            .zip(&arenas)
            .map(|(kernel, arena)| {
                let rows = 1usize << kernel.eval_log;
                (0..kernel.sources)
                    .map(|slot| &arena[slot..slot + rows])
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        for (kernel, sources) in kernels.iter().zip(&source_columns) {
            assert_eq!(sources.len(), kernel.sources);
            for eval_row in [0, 1, (1usize << kernel.eval_log) - 1] {
                let distinct = sources
                    .iter()
                    .map(|source| {
                        let value = source[eval_row].0;
                        if value == P { 0 } else { value }
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(distinct.len(), kernel.sources);
            }
        }
        let denominators = kernels
            .iter()
            .map(|kernel| expected_denominators(kernel.eval_log - 1))
            .collect::<Vec<_>>();
        let inputs = source_columns
            .iter()
            .zip(&denominators)
            .map(|(sources, denominator)| CspBucketInput {
                sources,
                denom_inv: denominator,
            })
            .collect::<Vec<_>>();
        let context = context(shape).expect("Metal CSP context is required");
        let context = context.lock().expect("Metal CSP context mutex poisoned");
        let mut prior_parameters = BTreeSet::new();
        for seed in [31_337, 79_919] {
            let (secure_params, base_params, weights) = parameters(&captured, seed);
            let current_parameters = captured
                .relation_parameters
                .iter()
                .filter(|parameter| !parameter.is_literal_alpha0)
                .map(|parameter| {
                    secure_params[parameter.abi_index]
                        .to_m31_array()
                        .map(|word| word.0)
                })
                .collect::<BTreeSet<_>>();
            assert!(current_parameters.is_disjoint(&prior_parameters));
            prior_parameters.extend(current_parameters);
            assert!(canonical_secure(&secure_params));
            assert!(canonical_base(&base_params));
            assert!(canonical_secure(&weights));
            let buckets = inputs
                .iter()
                .map(|input| {
                    BoundBucket::new(&context.device, *input, CHECK_ROWS)
                        .expect("bounded CSP bucket binding must succeed")
                })
                .collect::<Vec<_>>();

            let secure_words = secure_params
                .iter()
                .flat_map(|value| value.to_m31_array())
                .map(|value| value.0)
                .collect::<Vec<_>>();
            let base_words = base_params.iter().map(|value| value.0).collect::<Vec<_>>();
            let weight_words = weights
                .iter()
                .flat_map(|value| value.to_m31_array())
                .map(|value| value.0)
                .collect::<Vec<_>>();
            let secure_buffer = buffer(&context.device, &secure_words);
            let base_buffer = buffer(&context.device, &base_words);
            let weight_buffer = buffer(&context.device, &weight_words);
            let manifest_buffer = buffer(&context.device, &manifest_digest);
            let error = buffer(&context.device, &[0u32]);

            let command = context.queue.new_command_buffer();
            let encoder = command.new_compute_command_encoder();
            for ((pipeline, bucket), kernel) in context.pipelines.iter().zip(&buckets).zip(kernels)
            {
                encoder.set_compute_pipeline_state(pipeline);
                encoder.set_buffer(0, Some(&bucket.addresses), 0);
                encoder.set_buffer(1, Some(&secure_buffer), 0);
                encoder.set_buffer(2, Some(&base_buffer), 0);
                encoder.set_buffer(3, Some(&weight_buffer), 0);
                encoder.set_buffer(4, Some(&bucket.denom_inv), 0);
                encoder.set_buffer(10, Some(&manifest_buffer), 0);
                encoder.set_buffer(11, Some(&error), 0);
                for source in &bucket.sources {
                    encoder.use_resource(source, MTLResourceUsage::Read);
                }
                encode_rows(encoder, bucket, 2, 0, 0);
                encode_rows(
                    encoder,
                    bucket,
                    1,
                    (1u32 << kernel.eval_log) - 1,
                    (2 * size_of::<BaseField>()) as u64,
                );
            }
            encoder.end_encoding();
            command.commit();
            stwo::prover::backend::metal::record_checked_completion(command)
                .expect("bounded CSP Metal command must complete");
            // SAFETY: checked completion ended the only atomic device access.
            assert_eq!(unsafe { *error.contents().cast::<u32>() }, 0);

            let rows = kernels
                .iter()
                .map(|kernel| [0, 1, (1usize << kernel.eval_log) - 1])
                .collect::<Vec<_>>();
            let outputs = buckets
                .into_iter()
                .zip(kernels)
                .map(|(bucket, kernel)| {
                    bucket
                        .into_output(kernel.name)
                        .expect("bounded CSP output must be canonical")
                })
                .collect::<Vec<_>>();
            for ((((kernel, input), denominator), output), eval_rows) in kernels
                .iter()
                .zip(&source_columns)
                .zip(&denominators)
                .zip(&outputs)
                .zip(&rows)
            {
                for (result_row, eval_row) in eval_rows.iter().copied().enumerate() {
                    let expected = expected_bucket(
                        &captured,
                        kernel,
                        input,
                        &weights,
                        &secure_params,
                        denominator,
                        eval_row,
                    );
                    let actual = std::array::from_fn(|coordinate| {
                        output.coordinates[coordinate][result_row].0
                    });
                    assert_eq!(
                        actual,
                        expected.to_m31_array().map(|value| value.0),
                        "{} parameter_seed={seed} row {eval_row}",
                        kernel.name
                    );
                }
            }
        }
    });
}

#[test]
#[ignore = "bounded 29-kernel Metal differential; requires Apple unified memory"]
fn every_exact_bucket_matches_typed_dag_on_metal() {
    run_shape(CspShape::Sha2K);
    run_shape(CspShape::Keccak2K);
}
