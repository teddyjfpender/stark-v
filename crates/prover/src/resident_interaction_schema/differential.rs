//! Independent Framework EvalAtRow ↔ reachable typed-DAG fraction/batch differential.

use std::collections::BTreeMap;

use stwo::core::Fraction;
use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::{
    EvalAtRow, FrameworkEval, MAX_N_INTERACTIONS, RelationParameterEvaluator,
};

use super::*;
use crate::aot_dag::{DagInterpreterInputs, interpret_fractions};
use crate::components;
use crate::relations::Relations;

#[derive(Default)]
struct FractionOracle {
    column_indices: [usize; MAX_N_INTERACTIONS],
    pending: Vec<Fraction<SecureField, SecureField>>,
    fractions: Vec<Fraction<SecureField, SecureField>>,
    batches: Vec<Fraction<SecureField, SecureField>>,
}

impl EvalAtRow for FractionOracle {
    type F = BaseField;
    type EF = SecureField;

    fn next_interaction_mask<const N: usize>(
        &mut self,
        interaction: usize,
        offsets: [isize; N],
    ) -> [Self::F; N] {
        let column = self.column_indices[interaction];
        self.column_indices[interaction] += 1;
        std::array::from_fn(|index| tagged_base(interaction, column, offsets[index]))
    }

    fn add_constraint<G>(&mut self, _constraint: G)
    where
        Self::EF: core::ops::Mul<G, Output = Self::EF> + From<G>,
    {
    }

    fn combine_ef(values: [Self::F; 4]) -> Self::EF {
        SecureField::from_m31_array(values)
    }

    fn write_logup_frac(&mut self, fraction: Fraction<Self::EF, Self::EF>) {
        self.fractions.push(fraction.clone());
        self.pending.push(fraction);
    }

    fn finalize_logup_batched(&mut self, batch_size: usize) {
        assert!(batch_size > 0 && !self.pending.is_empty());
        self.batches
            .extend(self.pending.chunks(batch_size).map(|batch| {
                let mut values = batch.iter().cloned();
                let first = values.next().unwrap();
                values.fold(first, |sum, value| sum + value)
            }));
        self.pending.clear();
    }

    fn finalize_logup(&mut self) {
        self.finalize_logup_batched(1);
    }

    fn finalize_logup_in_pairs(&mut self) {
        self.finalize_logup_batched(2);
    }
}

fn tagged_base(interaction: usize, column: usize, offset: isize) -> BaseField {
    let key = interaction
        .wrapping_mul(1_009)
        .wrapping_add(column.wrapping_mul(131))
        .wrapping_add(offset.unsigned_abs().wrapping_mul(17));
    if (key + usize::from(offset < 0)).is_multiple_of(23) {
        BaseField::from_u32_unchecked(P)
    } else {
        BaseField::from_u32_unchecked(((key as u64 * 65_537 + 97) % (P as u64 - 1)) as u32 + 1)
    }
}

fn parameters<E: FrameworkEval>(eval: &E) -> BTreeMap<String, SecureField> {
    eval.evaluate(RelationParameterEvaluator::new())
        .into_parameters()
        .into_iter()
        .flat_map(|(relation, parameters)| {
            parameters
                .alphas
                .into_iter()
                .enumerate()
                .map({
                    let relation = relation.clone();
                    move |(index, value)| (format!("{relation}_alpha{index}"), value)
                })
                .chain(std::iter::once((format!("{relation}_z"), parameters.z)))
        })
        .collect()
}

fn canonical(value: SecureField) -> [u32; 4] {
    value
        .to_m31_array()
        .map(|coordinate| if coordinate.0 == P { 0 } else { coordinate.0 })
}

fn assert_fraction_eq(
    component: &str,
    kind: &str,
    actual: &[Fraction<SecureField, SecureField>],
    expected: &[Fraction<SecureField, SecureField>],
) {
    assert_eq!(actual.len(), expected.len(), "{component} {kind} count");
    for (index, (actual, expected)) in actual.iter().zip(expected).enumerate() {
        assert_eq!(
            canonical(actual.numerator),
            canonical(expected.numerator),
            "{component} {kind} {index} numerator"
        );
        assert_eq!(
            canonical(actual.denominator),
            canonical(expected.denominator),
            "{component} {kind} {index} denominator"
        );
    }
}

fn check<E: FrameworkEval>(component: &CapturedResidentComponent, eval: E) {
    let secure_parameters = parameters(&eval);
    let oracle = eval.evaluate(FractionOracle::default());
    assert!(oracle.pending.is_empty());
    let (dag_fractions, dag_batches) = interpret_fractions(
        &component.component.dag,
        &DagInterpreterInputs {
            trace_log: component.component.trace_log,
            claimed_sum: SecureField::from_u32_unchecked(7, 11, 13, 17),
            column: &tagged_base,
            preprocessed: &|_, _| panic!("resident fraction cannot read preprocessed data"),
            secure_parameter: &|name| secure_parameters.get(name).copied(),
        },
    )
    .expect("reachable fraction DAG is interpretable");
    assert_fraction_eq(
        component.name(),
        "fraction",
        &oracle.fractions,
        &dag_fractions,
    );
    assert_fraction_eq(component.name(), "batch", &oracle.batches, &dag_batches);
}

fn run_shape(shape: ResidentShape, relations: &Relations) {
    let captured = capture_resident_shape(shape).unwrap();
    let logs = shape.hot_trace_logs();
    macro_rules! check_component {
        ($slot:expr, $module:ident) => {
            check(
                &captured.components[$slot],
                components::$module::air::Eval {
                    log_size: logs[$slot],
                    relations: relations.clone(),
                },
            );
        };
    }
    check_component!(0, base_alu_imm);
    check_component!(1, base_alu_reg);
    check_component!(2, branch_eq);
    check_component!(3, branch_lt);
    check_component!(4, load_store);
    check_component!(5, shifts_imm);
    check_component!(6, program);
    check_component!(7, memory);
    check_component!(8, merkle);
    check(
        &captured.components[9],
        air::poseidon2::component::air::Eval {
            log_size: logs[9],
            relations: relations.clone(),
        },
    );
}

#[test]
fn framework_and_typed_dag_match_every_fraction_and_batch() {
    for seed in [0x71d3_44a2_88e1_03c5, 0xb9c2_05df_117a_e643] {
        let mut channel = Blake2sChannel::default();
        channel.mix_u64(seed);
        let relations = Relations::draw(&mut channel);
        run_shape(ResidentShape::Sha2K, &relations);
        run_shape(ResidentShape::Keccak2K, &relations);
    }
}
