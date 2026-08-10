//! Independent full-domain fixtures and CPU oracles for the Hot-10 Metal tests.

use std::collections::BTreeSet;

use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;

use super::super::{ExactResidentInputs, ExactResidentOutputs, ProgramInput, ProgramOutput};
use crate::components;
use crate::relations::Relations;
use crate::resident_interaction_aot_manifest::RESIDENT_PROGRAMS;
use crate::resident_interaction_schema::{BASE_COLUMN_COUNT, ResidentShape};

pub(super) type Trace = Vec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>;

pub(super) const SHA_RELATION_SEED: u64 = 0x5348_4132_4b2d_4131;
pub(super) const KECCAK_RELATION_SEED: u64 = 0x4b45_4343_414b_4232;

pub(super) struct ShapeFixture {
    pub(super) shape: ResidentShape,
    pub(super) traces: [Trace; 10],
}

impl ShapeFixture {
    pub(super) fn new(shape: ResidentShape) -> Self {
        let offsets = source_offsets();
        let traces =
            std::array::from_fn(|program| synthetic_trace(shape, program, offsets[program]));
        let fixture = Self { shape, traces };
        fixture.assert_source_patterns();
        fixture.assert_partial_groups();
        fixture
    }

    pub(super) fn sources(&self) -> [Vec<&[BaseField]>; 10] {
        std::array::from_fn(|program| {
            RESIDENT_PROGRAMS[program]
                .source_columns
                .iter()
                .map(|column| self.traces[program][*column].values.as_slice())
                .collect()
        })
    }

    fn assert_source_patterns(&self) {
        let offsets = source_offsets();
        let mut row_zero_markers = BTreeSet::new();
        let mut slots = 0usize;
        for (program, manifest) in RESIDENT_PROGRAMS.iter().enumerate() {
            let rows = 1usize << shape_log(self.shape, program);
            let mut columns = BTreeSet::new();
            for (local_slot, column) in manifest.source_columns.iter().copied().enumerate() {
                assert!(
                    columns.insert(column),
                    "duplicate source column in {}",
                    manifest.name
                );
                let global_slot = offsets[program] + local_slot;
                let values = self.traces[program][column].values.as_slice();
                assert_eq!(values.len(), rows);
                assert_eq!(values[0].0, global_slot as u32 + 1);
                assert!(row_zero_markers.insert(values[0].0));
                let raw_p_row = raw_p_row(global_slot, rows);
                assert_eq!(values[raw_p_row].0, P);
                let ordinary_row = if raw_p_row == 1 { 2 } else { 1 };
                assert_ne!(values[ordinary_row].0, values[0].0);
                slots += 1;
            }
        }
        assert_eq!(slots, 269);
        assert_eq!(row_zero_markers.len(), 269);
    }

    fn assert_partial_groups(&self) {
        let expected = match self.shape {
            ResidentShape::Sha2K => 2,
            ResidentShape::Keccak2K => 1,
        };
        let mut log_seven = 0usize;
        for program in 0..RESIDENT_PROGRAMS.len() {
            if shape_log(self.shape, program) == 7 {
                let rows = self.traces[program][0].values.len();
                assert_eq!(rows, 128);
                assert_eq!(rows.div_ceil(256), 1);
                assert_eq!((rows, 256 - rows), (128, 128));
                log_seven += 1;
            }
        }
        assert_eq!(log_seven, expected);
    }
}

pub(super) fn relations(seed: u64) -> Relations {
    let mut channel = Blake2sChannel::default();
    channel.mix_u64(seed);
    Relations::draw(&mut channel)
}

pub(super) fn exact_inputs<'a>(
    fixture: &'a ShapeFixture,
    sources: &'a [Vec<&'a [BaseField]>; 10],
    relations: &'a Relations,
) -> ExactResidentInputs<'a> {
    let programs = std::array::from_fn(|program| ProgramInput {
        rows: 1usize << shape_log(fixture.shape, program),
        sources: &sources[program],
    });
    ExactResidentInputs {
        shape: fixture.shape,
        programs,
        relations,
    }
}

pub(super) fn assert_outputs_match_cpu(
    fixture: &ShapeFixture,
    relations: &Relations,
    outputs: ExactResidentOutputs,
) {
    let mut coordinate_columns = 0usize;
    for (program, actual) in outputs.programs.into_iter().enumerate() {
        let expected = cpu_oracle(program, &fixture.traces[program], relations);
        assert_program_eq(program, actual, expected);
        coordinate_columns += RESIDENT_PROGRAMS[program].secure_columns * 4;
    }
    assert_eq!(coordinate_columns, BASE_COLUMN_COUNT);
}

pub(super) fn force_base_alu_imm_program_access_pole(
    relations: &mut Relations,
    trace: &Trace,
    row: usize,
) {
    let values = base_alu_imm_program_access_values(trace, row);
    let denominator: SecureField = relations.program_access.0.combine(&values);
    relations.program_access.0.z += denominator;
    assert_eq!(
        relations
            .program_access
            .0
            .combine::<BaseField, SecureField>(&values),
        SecureField::from_u32_unchecked(0, 0, 0, 0)
    );
}

fn source_offsets() -> [usize; 10] {
    let mut next = 0usize;
    std::array::from_fn(|program| {
        let offset = next;
        next += RESIDENT_PROGRAMS[program].source_columns.len();
        offset
    })
}

fn shape_log(shape: ResidentShape, program: usize) -> u32 {
    match shape {
        ResidentShape::Sha2K => RESIDENT_PROGRAMS[program].sha_log,
        ResidentShape::Keccak2K => RESIDENT_PROGRAMS[program].keccak_log,
    }
}

fn synthetic_trace(shape: ResidentShape, program: usize, source_offset: usize) -> Trace {
    let manifest = RESIDENT_PROGRAMS[program];
    let rows = 1usize << shape_log(shape, program);
    let columns = manifest.source_columns.iter().copied().max().unwrap() + 1;
    let domain = CanonicCoset::new(rows.ilog2()).circle_domain();
    (0..columns)
        .map(|column| {
            let source_slot = manifest
                .source_columns
                .iter()
                .position(|source| *source == column);
            let values: BaseColumn = match source_slot {
                Some(local_slot) => {
                    let global_slot = source_offset + local_slot;
                    (0..rows)
                        .map(|row| source_word(global_slot, row, rows))
                        .collect()
                }
                None => (0..rows)
                    .map(|_| BaseField::from_u32_unchecked(0))
                    .collect(),
            };
            CircleEvaluation::new(domain, values)
        })
        .collect()
}

fn source_word(global_slot: usize, row: usize, rows: usize) -> BaseField {
    if row == 0 {
        return BaseField::from_u32_unchecked(global_slot as u32 + 1);
    }
    if row == raw_p_row(global_slot, rows) {
        return BaseField::from_u32_unchecked(P);
    }
    let key = 0x7265_7369_6465_6e74u64
        ^ (global_slot as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (row as u64).wrapping_mul(0xd1b5_4a32_d192_ed03);
    BaseField::from_u32_unchecked(pseudo_random_word(key))
}

fn raw_p_row(global_slot: usize, rows: usize) -> usize {
    1 + global_slot.wrapping_mul(131).wrapping_add(17) % (rows - 1)
}

fn pseudo_random_word(mut state: u64) -> u32 {
    state ^= state >> 30;
    state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    state ^= state >> 27;
    state = state.wrapping_mul(0x94d0_49bb_1331_11eb);
    ((state ^ (state >> 31)) % u64::from(P)) as u32
}

fn cpu_oracle(program: usize, trace: &Trace, relations: &Relations) -> (Trace, SecureField) {
    match program {
        0 => components::base_alu_imm::witness::gen_interaction_trace_oracle(trace, relations),
        1 => components::base_alu_reg::witness::gen_interaction_trace_oracle(trace, relations),
        2 => components::branch_eq::witness::gen_interaction_trace_oracle(trace, relations),
        3 => components::branch_lt::witness::gen_interaction_trace_oracle(trace, relations),
        4 => components::load_store::witness::gen_interaction_trace_oracle(trace, relations),
        5 => components::shifts_imm::witness::gen_interaction_trace_oracle(trace, relations),
        6 => components::program::witness::gen_interaction_trace_oracle(trace, relations),
        7 => components::memory::witness::gen_interaction_trace_oracle(trace, relations),
        8 => components::merkle::witness::gen_interaction_trace_oracle(trace, relations),
        // Poseidon2 is the sole custom component and does not expose the generated
        // one-column-at-a-time oracle; its canonical CPU witness is the reference.
        9 => air::poseidon2::component::witness::gen_interaction_trace(trace, relations),
        _ => unreachable!(),
    }
}

fn assert_program_eq(program: usize, actual: ProgramOutput, expected: (Trace, SecureField)) {
    let manifest = RESIDENT_PROGRAMS[program];
    assert_eq!(actual.trace.len(), manifest.secure_columns * 4);
    assert_eq!(expected.0.len(), manifest.secure_columns * 4);
    assert_eq!(actual.claimed_sum, expected.1, "{} claim", manifest.name);
    for coordinate in actual.claimed_sum.to_m31_array() {
        assert!(coordinate.0 < P, "{} noncanonical claim", manifest.name);
    }
    for batch in 0..manifest.secure_columns {
        for coordinate in 0..4 {
            let coordinate_column = batch * 4 + coordinate;
            let actual = &actual.trace[coordinate_column];
            let expected = &expected.0[coordinate_column];
            assert_eq!(actual.domain, expected.domain);
            assert_eq!(actual.values.len(), expected.values.len());
            for row in 0..actual.values.len() {
                let actual_word = actual.values.as_slice()[row].0;
                let expected_word = expected.values.as_slice()[row].0;
                assert!(
                    actual_word < P,
                    "{} column {coordinate_column} row {row}",
                    manifest.name
                );
                assert_eq!(
                    actual_word, expected_word,
                    "{} batch {batch} coordinate {coordinate} row {row}",
                    manifest.name
                );
            }
        }
    }
}

fn base_alu_imm_program_access_values(trace: &Trace, row: usize) -> [BaseField; 5] {
    let value = |column: usize| trace[column].values.as_slice()[row];
    [
        value(1),
        value(25) * BaseField::from_u32_unchecked(10)
            + value(26) * BaseField::from_u32_unchecked(13)
            + value(27) * BaseField::from_u32_unchecked(14)
            + value(28) * BaseField::from_u32_unchecked(15),
        value(2),
        value(12),
        value(22)
            + value(23) * BaseField::from_u32_unchecked(256)
            + value(24) * BaseField::from_u32_unchecked(2048),
    ]
}
