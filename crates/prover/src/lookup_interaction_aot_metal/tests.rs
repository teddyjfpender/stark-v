use std::time::Instant;

use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::backend::simd::qm31::PackedQM31;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;
use stwo_constraint_framework::Relation;
use stwo_constraint_framework::logup::LookupElements;

use super::{
    ExactLookupInputs, ExactLookupOutputs, PostSubmitError, has_exact_shape, relation_words,
    schema_is_exact, try_generate, try_generate_with_manifest,
};
use crate::components::lookups;
use crate::lookup_interaction_aot_manifest::{
    LOOKUP_ARITIES, LOOKUP_LOG_SIZES, LOOKUP_MANIFEST_SHA256, LOOKUP_PARAM_BASES,
    LOOKUP_PROGRAM_COUNT,
};
use crate::relations::Relations;

type Trace = Vec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>;

fn pseudo_random_word(mut state: u64) -> u32 {
    state ^= state >> 30;
    state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    state ^= state >> 27;
    state = state.wrapping_mul(0x94d0_49bb_1331_11eb);
    ((state ^ (state >> 31)) % u64::from(P)) as u32
}

fn multiplicities() -> [BaseColumn; LOOKUP_PROGRAM_COUNT] {
    std::array::from_fn(|program| {
        let rows = 1usize << LOOKUP_LOG_SIZES[program];
        let mut column = BaseColumn::zeros(rows);
        for (row, value) in column.as_mut_slice().iter_mut().enumerate() {
            let key = 0x13a5_9d7b_2468_ace0u64
                ^ (program as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
                ^ (row as u64).wrapping_mul(0xd1b5_4a32_d192_ed03);
            let raw = if key.is_multiple_of(257) {
                P
            } else {
                pseudo_random_word(key)
            };
            *value = BaseField::from_u32_unchecked(raw);
        }
        column
    })
}

fn drawn_relations(seed: u64) -> Relations {
    let mut channel = Blake2sChannel::default();
    channel.mix_u64(seed);
    Relations::draw(&mut channel)
}

fn set_parameter_coordinate<const N: usize>(
    elements: &mut LookupElements<N>,
    coordinate: usize,
    raw: u32,
) {
    for value in elements
        .alpha_powers
        .iter_mut()
        .chain(std::iter::once(&mut elements.z))
    {
        let mut coordinates = value.to_m31_array();
        coordinates[coordinate] = BaseField::from_u32_unchecked(raw);
        *value = SecureField::from_m31_array(coordinates);
    }
}

fn set_all_loaded_parameter_coordinates(relations: &mut Relations, coordinate: usize, raw: u32) {
    set_parameter_coordinate(&mut relations.bitwise.0, coordinate, raw);
    set_parameter_coordinate(&mut relations.range_check_20.0, coordinate, raw);
    set_parameter_coordinate(&mut relations.range_check_8_11.0, coordinate, raw);
    set_parameter_coordinate(&mut relations.range_check_8_8_4.0, coordinate, raw);
    set_parameter_coordinate(&mut relations.range_check_8_8.0, coordinate, raw);
    set_parameter_coordinate(&mut relations.range_check_m31.0, coordinate, raw);
}

fn set_raw_modulus_row_zero_pole(relations: &mut Relations, program: usize) {
    let raw_modulus_zero = SecureField::from_m31_array([
        BaseField::from_u32_unchecked(P),
        BaseField::from_u32_unchecked(P),
        BaseField::from_u32_unchecked(P),
        BaseField::from_u32_unchecked(P),
    ]);
    match program {
        0 => relations.bitwise.0.z = raw_modulus_zero,
        1 => relations.range_check_20.0.z = raw_modulus_zero,
        2 => relations.range_check_8_11.0.z = raw_modulus_zero,
        3 => relations.range_check_8_8_4.0.z = raw_modulus_zero,
        4 => relations.range_check_8_8.0.z = raw_modulus_zero,
        5 => relations.range_check_m31.0.z = raw_modulus_zero,
        _ => unreachable!(),
    }
}

fn input_refs(
    columns: &[BaseColumn; LOOKUP_PROGRAM_COUNT],
) -> [&[BaseField]; LOOKUP_PROGRAM_COUNT] {
    std::array::from_fn(|program| columns[program].as_slice())
}

fn input_trace(columns: &[BaseColumn; LOOKUP_PROGRAM_COUNT], program: usize) -> Trace {
    vec![CircleEvaluation::new(
        CanonicCoset::new(LOOKUP_LOG_SIZES[program]).circle_domain(),
        columns[program].clone(),
    )]
}

fn cpu_oracle(program: usize, trace: &Trace, relations: &Relations) -> (Trace, SecureField) {
    match program {
        0 => lookups::bitwise::witness::gen_interaction_trace_oracle(trace, relations),
        1 => lookups::range_check_20::witness::gen_interaction_trace_oracle(trace, relations),
        2 => lookups::range_check_8_11::witness::gen_interaction_trace_oracle(trace, relations),
        3 => lookups::range_check_8_8_4::witness::gen_interaction_trace_oracle(trace, relations),
        4 => lookups::range_check_8_8::witness::gen_interaction_trace_oracle(trace, relations),
        5 => lookups::range_check_m31::witness::gen_interaction_trace_oracle(trace, relations),
        _ => unreachable!(),
    }
}

fn cpu_production(program: usize, trace: &Trace, relations: &Relations) -> (Trace, SecureField) {
    match program {
        0 => lookups::bitwise::witness::gen_interaction_trace(trace, relations),
        1 => lookups::range_check_20::witness::gen_interaction_trace(trace, relations),
        2 => lookups::range_check_8_11::witness::gen_interaction_trace(trace, relations),
        3 => lookups::range_check_8_8_4::witness::gen_interaction_trace(trace, relations),
        4 => lookups::range_check_8_8::witness::gen_interaction_trace(trace, relations),
        5 => lookups::range_check_m31::witness::gen_interaction_trace(trace, relations),
        _ => unreachable!(),
    }
}

fn assert_program_eq(actual: &super::LookupProgramOutput, expected: &(Trace, SecureField)) {
    assert_eq!(actual.claimed_sum, expected.1);
    assert_eq!(actual.trace.len(), 4);
    for (actual, expected) in actual.trace.iter().zip(&expected.0) {
        assert_eq!(actual.domain, expected.domain);
        assert_eq!(actual.values.as_slice(), expected.values.as_slice());
    }
}

fn set_isolated_pole(relations: &mut Relations, program: usize, row: usize) {
    let vec_row = row / 16;
    let lane = row % 16;
    let offset = match program {
        0 => {
            let values = lookups::bitwise::witness::procedural_preprocessed_row(vec_row);
            Relation::<_, PackedQM31>::combine(&relations.bitwise, &values).to_array()[lane]
        }
        1 => {
            let values = lookups::range_check_20::witness::procedural_preprocessed_row(vec_row);
            Relation::<_, PackedQM31>::combine(&relations.range_check_20, &values).to_array()[lane]
        }
        2 => {
            let values = lookups::range_check_8_11::witness::procedural_preprocessed_row(vec_row);
            Relation::<_, PackedQM31>::combine(&relations.range_check_8_11, &values).to_array()
                [lane]
        }
        3 => {
            let values = lookups::range_check_8_8_4::witness::procedural_preprocessed_row(vec_row);
            Relation::<_, PackedQM31>::combine(&relations.range_check_8_8_4, &values).to_array()
                [lane]
        }
        4 => {
            let values = lookups::range_check_8_8::witness::procedural_preprocessed_row(vec_row);
            Relation::<_, PackedQM31>::combine(&relations.range_check_8_8, &values).to_array()[lane]
        }
        5 => {
            let values = lookups::range_check_m31::witness::procedural_preprocessed_row(vec_row);
            Relation::<_, PackedQM31>::combine(&relations.range_check_m31, &values).to_array()[lane]
        }
        _ => unreachable!(),
    };
    match program {
        0 => relations.bitwise.0.z += offset,
        1 => relations.range_check_20.0.z += offset,
        2 => relations.range_check_8_11.0.z += offset,
        3 => relations.range_check_8_8_4.0.z += offset,
        4 => relations.range_check_8_8.0.z += offset,
        5 => relations.range_check_m31.0.z += offset,
        _ => unreachable!(),
    }
}

#[test]
fn exact_lookup_programs_match_cpu_and_fail_closed() {
    assert!(schema_is_exact());
    let columns = multiplicities();
    assert!(
        columns
            .iter()
            .any(|column| column.as_slice().iter().any(|value| value.0 == P))
    );
    let relations = drawn_relations(0x6c6f_6f6b_7570_7331);
    let outputs = try_generate(ExactLookupInputs {
        multiplicities: input_refs(&columns),
        relations: &relations,
    })
    .expect("submitted lookup work must complete")
    .expect("fixed page-aligned lookup shape must be admitted");

    for program in 0..LOOKUP_PROGRAM_COUNT {
        let trace = input_trace(&columns, program);
        let expected = cpu_oracle(program, &trace, &relations);
        assert_program_eq(&outputs.programs[program], &expected);
    }
    drop(outputs);

    let mut corrupt_manifest = LOOKUP_MANIFEST_SHA256;
    corrupt_manifest[7] ^= 1;
    let manifest_error = try_generate_with_manifest(
        ExactLookupInputs {
            multiplicities: input_refs(&columns),
            relations: &relations,
        },
        corrupt_manifest,
    );
    assert!(matches!(
        manifest_error,
        Err(PostSubmitError::ManifestMismatch)
    ));

    for program in 0..LOOKUP_PROGRAM_COUNT {
        let expected_row = 256 * (program + 1) + (2 * program + 1);
        let mut pole_relations = relations.clone();
        set_isolated_pole(&mut pole_relations, program, expected_row);
        let error = try_generate(ExactLookupInputs {
            multiplicities: input_refs(&columns),
            relations: &pole_relations,
        });
        let Err(PostSubmitError::Pole {
            instance_mask,
            first_rows,
        }) = error
        else {
            panic!("program {program} did not fail with an isolated pole");
        };
        assert_eq!(instance_mask, 1 << program);
        assert_eq!(first_rows[program], expected_row as u32);
        assert_eq!(expected_row % 16, 2 * program + 1);
    }
}

#[test]
fn aot_metallib_loads_all_pipelines_and_cache_is_warm() {
    assert!(!super::METALLIB.is_empty());

    let cold_started = Instant::now();
    assert!(super::prewarm());
    let cold = cold_started.elapsed();

    let warm_started = Instant::now();
    assert!(super::prewarm());
    let warm = warm_started.elapsed();

    eprintln!("lookup AOT context: cold {cold:?}, warm {warm:?}");
}

#[test]
fn raw_modulus_relation_parameters_match_cpu_and_fail_closed() {
    let columns = multiplicities();
    let traces: [Trace; LOOKUP_PROGRAM_COUNT] =
        std::array::from_fn(|program| input_trace(&columns, program));
    let relations = drawn_relations(0x7261_772d_7061_7261);

    // Cover every u32 coordinate of every QM31 parameter consumed by `load_qm`.
    // Each trial changes all twenty parameters at one coordinate, keeping the
    // number of resident output sets fixed rather than issuing eighty full runs.
    for coordinate in 0..4 {
        let mut raw_zero_relations = relations.clone();
        let mut raw_modulus_relations = relations.clone();
        set_all_loaded_parameter_coordinates(&mut raw_zero_relations, coordinate, 0);
        set_all_loaded_parameter_coordinates(&mut raw_modulus_relations, coordinate, P);

        let raw_zero_words = relation_words(&raw_zero_relations);
        let raw_modulus_words = relation_words(&raw_modulus_relations);
        assert_eq!(raw_zero_words.len(), raw_modulus_words.len());
        let mut covered_parameters = 0;
        for (word, (&raw_zero, &raw_modulus)) in
            raw_zero_words.iter().zip(&raw_modulus_words).enumerate()
        {
            if word % 4 == coordinate {
                assert_eq!(raw_zero, 0);
                assert_eq!(raw_modulus, P);
                covered_parameters += 1;
            } else {
                assert_eq!(raw_zero, raw_modulus);
            }
        }
        assert_eq!(covered_parameters, raw_modulus_words.len() / 4);

        let raw_zero_outputs = try_generate(ExactLookupInputs {
            multiplicities: input_refs(&columns),
            relations: &raw_zero_relations,
        })
        .expect("raw-zero lookup submission must complete")
        .expect("fixed lookup shape must be admitted");
        let raw_modulus_outputs = try_generate(ExactLookupInputs {
            multiplicities: input_refs(&columns),
            relations: &raw_modulus_relations,
        })
        .expect("raw-modulus lookup submission must complete")
        .expect("fixed lookup shape must be admitted");

        for program in 0..LOOKUP_PROGRAM_COUNT {
            let expected = cpu_production(program, &traces[program], &raw_zero_relations);
            assert_program_eq(&raw_zero_outputs.programs[program], &expected);
            assert_program_eq(&raw_modulus_outputs.programs[program], &expected);
            drop(expected);

            let raw_modulus_expected =
                cpu_production(program, &traces[program], &raw_modulus_relations);
            assert_program_eq(
                &raw_modulus_outputs.programs[program],
                &raw_modulus_expected,
            );
        }
    }

    for program in 0..LOOKUP_PROGRAM_COUNT {
        let mut pole_relations = relations.clone();
        set_raw_modulus_row_zero_pole(&mut pole_relations, program);
        let words = relation_words(&pole_relations);
        let z_parameter = LOOKUP_PARAM_BASES[program] as usize + LOOKUP_ARITIES[program];
        assert_eq!(&words[z_parameter * 4..z_parameter * 4 + 4], &[P; 4]);

        let error = try_generate(ExactLookupInputs {
            multiplicities: input_refs(&columns),
            relations: &pole_relations,
        });
        let Err(PostSubmitError::Pole {
            instance_mask,
            first_rows,
        }) = error
        else {
            panic!("program {program} did not fail on its raw-P row-zero pole");
        };
        let mut expected_rows = [u32::MAX; LOOKUP_PROGRAM_COUNT];
        expected_rows[program] = 0;
        assert_eq!(instance_mask, 1 << program);
        assert_eq!(first_rows, expected_rows);
    }
}

#[test]
fn malformed_lookup_shapes_decline_before_context_or_binding() {
    let columns = multiplicities();
    let mut refs = input_refs(&columns);
    refs[3] = &refs[3][..refs[3].len() - 1];
    let inputs = ExactLookupInputs {
        multiplicities: refs,
        relations: &drawn_relations(7),
    };
    assert!(!has_exact_shape(&inputs));
    assert!(matches!(try_generate(inputs), Ok(None)));
}

#[test]
#[ignore = "bounded local performance characterization"]
fn benchmark_fixed_lookup_cpu_vs_metal() {
    let columns = multiplicities();
    let traces: [Trace; LOOKUP_PROGRAM_COUNT] =
        std::array::from_fn(|program| input_trace(&columns, program));
    let relations = drawn_relations(0x6265_6e63_686d_6172);
    assert!(super::prewarm());

    // Warm both paths and prove exact parity against the actual production CPU
    // functions (not just the independent procedural oracle used above).
    let warm_metal = try_generate(ExactLookupInputs {
        multiplicities: input_refs(&columns),
        relations: &relations,
    })
    .expect("submitted lookup work must complete")
    .expect("fixed lookup shape must be admitted");
    for program in 0..LOOKUP_PROGRAM_COUNT {
        let expected = cpu_production(program, &traces[program], &relations);
        assert_program_eq(&warm_metal.programs[program], &expected);
    }
    drop(warm_metal);

    let mut cpu_times = Vec::with_capacity(3);
    let mut metal_times = Vec::with_capacity(3);
    for _ in 0..3 {
        let cpu_started = Instant::now();
        for program in 0..LOOKUP_PROGRAM_COUNT {
            drop(cpu_production(program, &traces[program], &relations));
        }
        cpu_times.push(cpu_started.elapsed());

        let metal_started = Instant::now();
        let output: ExactLookupOutputs = try_generate(ExactLookupInputs {
            multiplicities: input_refs(&columns),
            relations: &relations,
        })
        .expect("submitted lookup work must complete")
        .expect("fixed lookup shape must be admitted");
        metal_times.push(metal_started.elapsed());
        drop(output);
    }
    cpu_times.sort_unstable();
    metal_times.sort_unstable();
    eprintln!(
        "fixed lookup production medians: CPU {:?} ({cpu_times:?}), Metal {:?} ({metal_times:?})",
        cpu_times[1], metal_times[1]
    );
}
