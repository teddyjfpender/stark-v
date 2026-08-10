//! Production adapters for independently admitted Metal interaction phases.

use crate::components::{InteractionTraceOverrides, Traces};
use crate::relations::Relations;

pub(super) fn no_interaction_trace_overrides(
    _traces: &Traces,
    _relations: &Relations,
) -> InteractionTraceOverrides {
    InteractionTraceOverrides::default()
}

#[cfg(all(feature = "metal", target_os = "macos"))]
mod metal {
    use std::time::Instant;

    use stwo::core::fields::m31::BaseField;
    use stwo::prover::backend::simd::SimdBackend;
    use stwo::prover::poly::BitReversedOrder;
    use stwo::prover::poly::circle::CircleEvaluation;
    use tracing::info;

    use super::*;
    use crate::components::InteractionTraceOutput;
    use crate::lookup_interaction_aot_metal::ExactLookupInputs;

    type MainTrace = [CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>];

    const LOOKUP_ORDER: [&str; 6] = [
        "bitwise",
        "range_check_20",
        "range_check_8_11",
        "range_check_8_8_4",
        "range_check_8_8",
        "range_check_m31",
    ];

    fn require_lookup_result(
        result: Result<
            Option<crate::lookup_interaction_aot_metal::ExactLookupOutputs>,
            crate::lookup_interaction_aot_metal::PostSubmitError,
        >,
    ) -> Option<crate::lookup_interaction_aot_metal::ExactLookupOutputs> {
        match result {
            Ok(outputs) => outputs,
            Err(error) => panic!(
                "lookup interaction Metal submission failed terminally; refusing CPU fallback: {error}"
            ),
        }
    }

    fn require_resident_result(
        result: Result<
            Option<InteractionTraceOverrides>,
            crate::resident_interaction_aot_metal::PostSubmitError,
        >,
    ) -> Option<InteractionTraceOverrides> {
        match result {
            Ok(outputs) => outputs,
            Err(error) => panic!(
                "resident interaction Metal submission failed terminally; refusing fallback: {error}"
            ),
        }
    }

    fn resident_overrides(traces: &Traces, relations: &Relations) -> InteractionTraceOverrides {
        let started = Instant::now();
        let outputs = require_resident_result(super::super::resident_interaction::try_generate(
            traces, relations,
        ));
        info!(
            "Resident interaction Metal {} in {:?}",
            if outputs.is_some() {
                "generated all ten"
            } else {
                "pre-submit declined"
            },
            started.elapsed()
        );
        outputs.unwrap_or_default()
    }

    fn sole_multiplicity(trace: &MainTrace) -> Option<&[BaseField]> {
        let [column] = trace else {
            return None;
        };
        Some(column.values.as_slice())
    }

    fn lookup_multiplicities(traces: &Traces) -> Option<[&[BaseField]; 6]> {
        debug_assert_eq!(
            LOOKUP_ORDER,
            crate::lookup_interaction_aot_manifest::LOOKUP_NAMES
        );
        Some([
            sole_multiplicity(&traces.bitwise)?,
            sole_multiplicity(&traces.range_check_20)?,
            sole_multiplicity(&traces.range_check_8_11)?,
            sole_multiplicity(&traces.range_check_8_8_4)?,
            sole_multiplicity(&traces.range_check_8_8)?,
            sole_multiplicity(&traces.range_check_m31)?,
        ])
    }

    fn install_lookup_outputs(
        overrides: InteractionTraceOverrides,
        outputs: crate::lookup_interaction_aot_metal::ExactLookupOutputs,
    ) -> InteractionTraceOverrides {
        let [
            bitwise,
            range_check_20,
            range_check_8_11,
            range_check_8_8_4,
            range_check_8_8,
            range_check_m31,
        ] = outputs.programs;
        InteractionTraceOverrides {
            bitwise: Some(InteractionTraceOutput {
                trace: bitwise.trace,
                claimed_sum: bitwise.claimed_sum,
            }),
            range_check_20: Some(InteractionTraceOutput {
                trace: range_check_20.trace,
                claimed_sum: range_check_20.claimed_sum,
            }),
            range_check_8_11: Some(InteractionTraceOutput {
                trace: range_check_8_11.trace,
                claimed_sum: range_check_8_11.claimed_sum,
            }),
            range_check_8_8_4: Some(InteractionTraceOutput {
                trace: range_check_8_8_4.trace,
                claimed_sum: range_check_8_8_4.claimed_sum,
            }),
            range_check_8_8: Some(InteractionTraceOutput {
                trace: range_check_8_8.trace,
                claimed_sum: range_check_8_8.claimed_sum,
            }),
            range_check_m31: Some(InteractionTraceOutput {
                trace: range_check_m31.trace,
                claimed_sum: range_check_m31.claimed_sum,
            }),
            ..overrides
        }
    }

    fn lookup_overrides(
        traces: &Traces,
        relations: &Relations,
        overrides: InteractionTraceOverrides,
    ) -> InteractionTraceOverrides {
        let started = Instant::now();
        let Some(multiplicities) = lookup_multiplicities(traces) else {
            info!(
                "Lookup interaction Metal pre-submit shape declined in {:?}",
                started.elapsed()
            );
            return overrides;
        };
        let outputs = require_lookup_result(crate::lookup_interaction_aot_metal::try_generate(
            ExactLookupInputs {
                multiplicities,
                relations,
            },
        ));
        info!(
            "Lookup interaction Metal {} in {:?}",
            if outputs.is_some() {
                "generated"
            } else {
                "pre-submit declined"
            },
            started.elapsed()
        );

        match outputs {
            Some(outputs) => install_lookup_outputs(overrides, outputs),
            None => overrides,
        }
    }

    pub(super) fn cpu_interaction_trace_overrides(
        traces: &Traces,
        relations: &Relations,
    ) -> InteractionTraceOverrides {
        // These two Metal phases are independent: either may decline before its
        // own submission. Within each phase, outputs are installed only as one
        // complete aggregate.
        let overrides = resident_overrides(traces, relations);
        lookup_overrides(traces, relations, overrides)
    }

    #[cfg(test)]
    mod tests {
        use stwo::core::fields::qm31::SecureField;
        use stwo::core::poly::circle::CanonicCoset;
        use stwo::prover::backend::Column;
        use stwo::prover::backend::simd::column::BaseColumn;
        use stwo::prover::poly::circle::CircleEvaluation;

        use super::*;

        fn marker(value: u32) -> SecureField {
            SecureField::from_u32_unchecked(value, value + 1, value + 2, value + 3)
        }

        fn marker_output(value: u32) -> InteractionTraceOutput {
            InteractionTraceOutput {
                trace: vec![],
                claimed_sum: marker(value),
            }
        }

        #[test]
        fn lookup_order_matches_manifest_and_installs_all_six_atomically() {
            assert_eq!(
                LOOKUP_ORDER,
                crate::lookup_interaction_aot_manifest::LOOKUP_NAMES
            );
            let existing = InteractionTraceOverrides {
                base_alu_imm: Some(marker_output(99)),
                ..InteractionTraceOverrides::default()
            };
            let outputs = crate::lookup_interaction_aot_metal::ExactLookupOutputs {
                programs: std::array::from_fn(|index| {
                    crate::lookup_interaction_aot_metal::LookupProgramOutput {
                        trace: vec![],
                        claimed_sum: marker(index as u32),
                    }
                }),
            };

            let overrides = install_lookup_outputs(existing, outputs);
            assert_eq!(overrides.base_alu_imm.unwrap().claimed_sum, marker(99));
            assert_eq!(overrides.bitwise.unwrap().claimed_sum, marker(0));
            assert_eq!(overrides.range_check_20.unwrap().claimed_sum, marker(1));
            assert_eq!(overrides.range_check_8_11.unwrap().claimed_sum, marker(2));
            assert_eq!(overrides.range_check_8_8_4.unwrap().claimed_sum, marker(3));
            assert_eq!(overrides.range_check_8_8.unwrap().claimed_sum, marker(4));
            assert_eq!(overrides.range_check_m31.unwrap().claimed_sum, marker(5));
        }

        #[test]
        fn sole_multiplicity_requires_one_column_and_borrows_without_copy() {
            let domain = CanonicCoset::new(4).circle_domain();
            let column = CircleEvaluation::new(domain, BaseColumn::zeros(1 << 4));
            let trace = vec![column];
            let source = sole_multiplicity(&trace).expect("one column is admissible");
            assert_eq!(source.as_ptr(), trace[0].values.as_slice().as_ptr());
            assert!(sole_multiplicity(&[]).is_none());
            let two_columns = vec![
                CircleEvaluation::new(domain, BaseColumn::zeros(1 << 4)),
                CircleEvaluation::new(domain, BaseColumn::zeros(1 << 4)),
            ];
            assert!(sole_multiplicity(&two_columns).is_none());
        }

        #[test]
        #[should_panic(expected = "lookup interaction Metal submission failed terminally")]
        fn lookup_post_submit_error_is_terminal() {
            let _ = require_lookup_result(Err(
                crate::lookup_interaction_aot_metal::PostSubmitError::ManifestMismatch,
            ));
        }

        #[test]
        #[should_panic(expected = "resident interaction Metal submission failed terminally")]
        fn resident_post_submit_error_is_terminal() {
            let _ = require_resident_result(Err(
                crate::resident_interaction_aot_metal::PostSubmitError::SchemaMismatch,
            ));
        }
    }
}

#[cfg(all(feature = "metal", target_os = "macos"))]
pub(super) fn cpu_interaction_trace_overrides(
    traces: &Traces,
    relations: &Relations,
) -> InteractionTraceOverrides {
    metal::cpu_interaction_trace_overrides(traces, relations)
}

#[cfg(not(all(feature = "metal", target_os = "macos")))]
pub(super) fn cpu_interaction_trace_overrides(
    traces: &Traces,
    relations: &Relations,
) -> InteractionTraceOverrides {
    no_interaction_trace_overrides(traces, relations)
}
