//! Independent scalar interpreter for bounded typed-DAG differentials.

use stwo::core::Fraction;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;

use super::{BaseNode, DagProgram, ExtNode};

pub(crate) struct DagInterpreterInputs<'a> {
    pub(crate) trace_log: u32,
    pub(crate) claimed_sum: SecureField,
    pub(crate) column: &'a dyn Fn(usize, usize, isize) -> BaseField,
    pub(crate) preprocessed: &'a dyn Fn(&str, usize) -> BaseField,
    pub(crate) secure_parameter: &'a dyn Fn(&str) -> Option<SecureField>,
}

fn base(value: BaseField) -> BaseField {
    BaseField::from_u32_unchecked(if value.0 == P { 0 } else { value.0 })
}

fn secure(value: SecureField) -> SecureField {
    SecureField::from_m31_array(value.to_m31_array().map(base))
}

pub(crate) fn interpret_constraints(
    program: &DagProgram,
    inputs: &DagInterpreterInputs<'_>,
) -> Result<Vec<SecureField>, String> {
    let (_, ext_values) = interpret_values(program, inputs)?;
    program
        .constraints
        .iter()
        .map(|id| {
            ext_values
                .get(id.index())
                .copied()
                .ok_or_else(|| "constraint root is out of bounds".to_owned())
        })
        .collect()
}

pub(crate) fn interpret_fractions(
    program: &DagProgram,
    inputs: &DagInterpreterInputs<'_>,
) -> Result<
    (
        Vec<Fraction<SecureField, SecureField>>,
        Vec<Fraction<SecureField, SecureField>>,
    ),
    String,
> {
    let (_, ext_values) = interpret_values(program, inputs)?;
    let resolve = |fraction: &super::CapturedFraction| {
        let numerator = ext_values
            .get(fraction.numerator.index())
            .copied()
            .ok_or_else(|| "fraction numerator root is out of bounds".to_owned())?;
        let denominator = ext_values
            .get(fraction.denominator.index())
            .copied()
            .ok_or_else(|| "fraction denominator root is out of bounds".to_owned())?;
        Ok::<Fraction<SecureField, SecureField>, String>(Fraction::new(numerator, denominator))
    };
    let fractions = program
        .fractions
        .iter()
        .map(resolve)
        .collect::<Result<Vec<_>, _>>()?;
    let mut batches = Vec::with_capacity(program.batches.len());
    let mut start = 0usize;
    for batch in &program.batches {
        let end = start + batch.fractions.len();
        let mut values = fractions[start..end].iter().cloned();
        let first = values
            .next()
            .ok_or_else(|| "empty captured fraction batch".to_owned())?;
        batches.push(values.fold(first, |sum, value| sum + value));
        start = end;
    }
    if start != fractions.len() {
        return Err("captured batches do not cover all fractions".into());
    }
    Ok((fractions, batches))
}

fn interpret_values(
    program: &DagProgram,
    inputs: &DagInterpreterInputs<'_>,
) -> Result<(Vec<BaseField>, Vec<SecureField>), String> {
    let mut base_values: Vec<BaseField> = Vec::with_capacity(program.arena.base_nodes().len());
    for (index, node) in program.arena.base_nodes().iter().enumerate() {
        let get = |id: super::BaseId| {
            base_values
                .get(id.index())
                .copied()
                .ok_or_else(|| format!("base node {index} references a non-prior node"))
        };
        let value = match node {
            BaseNode::Column {
                interaction,
                column,
                offset,
            } => base((inputs.column)(*interaction, *column, *offset)),
            BaseNode::Preprocessed { id, access } => base((inputs.preprocessed)(id, *access)),
            BaseNode::Const(value) => {
                BaseField::from_u32_unchecked(if *value == P { 0 } else { *value })
            }
            BaseNode::Param(name) if name == "column_size" => {
                BaseField::from_u32_unchecked(1u32 << inputs.trace_log)
            }
            BaseNode::Param(name) => return Err(format!("unknown base parameter {name}")),
            BaseNode::Add(lhs, rhs) => get(*lhs)? + get(*rhs)?,
            BaseNode::Sub(lhs, rhs) => get(*lhs)? - get(*rhs)?,
            BaseNode::Mul(lhs, rhs) => get(*lhs)? * get(*rhs)?,
            BaseNode::Neg(value) => -get(*value)?,
            BaseNode::Inv(value) => {
                if !matches!(
                    program.arena.base_nodes().get(value.index()),
                    Some(BaseNode::Param(name)) if name == "column_size"
                ) {
                    return Err(format!("dynamic inverse at base node {index}"));
                }
                get(*value)?.inverse()
            }
        };
        base_values.push(base(value));
    }

    let mut ext_values: Vec<SecureField> = Vec::with_capacity(program.arena.ext_nodes().len());
    for (index, node) in program.arena.ext_nodes().iter().enumerate() {
        let get = |id: super::ExtId| {
            ext_values
                .get(id.index())
                .copied()
                .ok_or_else(|| format!("extension node {index} references a non-prior node"))
        };
        let value = match node {
            ExtNode::SecureCol(values) => {
                let coordinates = values.map(|id| base_values.get(id.index()).copied());
                let [Some(a), Some(b), Some(c), Some(d)] = coordinates else {
                    return Err(format!(
                        "extension node {index} references a non-prior base node"
                    ));
                };
                SecureField::from_m31_array([a, b, c, d])
            }
            ExtNode::Const(values) => SecureField::from_m31_array(
                values.map(|value| BaseField::from_u32_unchecked(value % P)),
            ),
            ExtNode::Param(name) if name == "claimed_sum" => inputs.claimed_sum,
            ExtNode::Param(name) => (inputs.secure_parameter)(name)
                .ok_or_else(|| format!("unknown secure parameter {name}"))?,
            ExtNode::Add(lhs, rhs) => get(*lhs)? + get(*rhs)?,
            ExtNode::Sub(lhs, rhs) => get(*lhs)? - get(*rhs)?,
            ExtNode::Mul(lhs, rhs) => get(*lhs)? * get(*rhs)?,
            ExtNode::Neg(value) => -get(*value)?,
        };
        ext_values.push(secure(value));
    }
    Ok((base_values, ext_values))
}
