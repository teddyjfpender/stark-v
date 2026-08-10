//! Host-side source and domain bindings shared by exact CSP admission.

use stwo::core::air::Component;
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::m31::BaseField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::utils::bit_reverse;
use stwo::prover::Trace;
use stwo::prover::backend::CpuBackend;
use stwo_constraint_framework::{FrameworkComponent, FrameworkEval};

/// One source in the canonical host serialization consumed by CSP kernels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ComponentSourcePosition {
    Preprocessed {
        access: usize,
        trace_column: usize,
    },
    Trace {
        interaction: usize,
        local_column: usize,
        trace_column: usize,
    },
}

pub(crate) fn exact_component_shape<E: FrameworkEval>(
    component: &FrameworkComponent<E>,
    trace_log: u32,
    constraints: usize,
    sources: usize,
    preprocessed: &[&str],
) -> bool {
    let ids = component.preprocessed_columns();
    component.log_size() == trace_log
        && component.max_constraint_log_degree_bound() == trace_log + 1
        && component.n_constraints() == constraints
        && ids.len() == preprocessed.len()
        && ids
            .iter()
            .zip(preprocessed)
            .all(|(actual, expected)| actual.id == *expected)
        && ids.len() + component.mask_offsets().iter().map(Vec::len).sum::<usize>() == sources
        && component
            .mask_offsets()
            .iter()
            .flatten()
            .flatten()
            .all(|offset| matches!(*offset, -1 | 0))
        && component
            .mask_offsets()
            .iter()
            .flatten()
            .flatten()
            .any(|offset| *offset == -1)
}

pub(crate) fn component_sources<'trace, E: FrameworkEval>(
    component: &FrameworkComponent<E>,
    trace: &'trace Trace<'_, CpuBackend>,
    expected_count: usize,
    expected_rows: usize,
    preprocessed: &[&str],
) -> Option<Vec<&'trace [BaseField]>> {
    if !exact_component_shape(
        component,
        component.log_size(),
        component.n_constraints(),
        expected_count,
        preprocessed,
    ) {
        return None;
    }
    let layout = component_source_layout(component)?;
    let mut sources = Vec::with_capacity(expected_count);
    for position in layout {
        let (interaction, column) = match position {
            ComponentSourcePosition::Preprocessed { trace_column, .. } => (0, trace_column),
            ComponentSourcePosition::Trace {
                interaction,
                trace_column,
                ..
            } => (interaction, trace_column),
        };
        sources.push(
            trace
                .polys
                .get(interaction)?
                .get(column)?
                .evals
                .values
                .as_slice(),
        );
    }
    (sources.len() == expected_count && sources.iter().all(|source| source.len() == expected_rows))
        .then_some(sources)
}

/// Computes the exact source ABI independently of trace values.
pub(crate) fn component_source_layout<E: FrameworkEval>(
    component: &FrameworkComponent<E>,
) -> Option<Vec<ComponentSourcePosition>> {
    let masks = component.mask_offsets();
    if masks.first().is_none_or(|tree| !tree.is_empty())
        || component
            .trace_locations()
            .iter()
            .any(|location| location.tree_index >= masks.len())
    {
        return None;
    }
    let mut original_locations = component
        .trace_locations()
        .iter()
        .filter(|location| location.tree_index == 0);
    let original = original_locations.next()?;
    if original_locations.next().is_some() || original.col_start != original.col_end {
        return None;
    }
    let mut layout = component
        .preprocessed_column_indices()
        .iter()
        .copied()
        .enumerate()
        .map(
            |(access, trace_column)| ComponentSourcePosition::Preprocessed {
                access,
                trace_column,
            },
        )
        .collect::<Vec<_>>();
    for (interaction, columns) in masks.iter().enumerate().skip(1) {
        let mut matches = component
            .trace_locations()
            .iter()
            .filter(|location| location.tree_index == interaction);
        let location = matches.next()?;
        if matches.next().is_some() || location.col_end - location.col_start != columns.len() {
            return None;
        }
        layout.extend(
            (0..columns.len()).map(|local_column| ComponentSourcePosition::Trace {
                interaction,
                local_column,
                trace_column: location.col_start + local_column,
            }),
        );
    }
    Some(layout)
}

pub(crate) fn column_size_inverse(log_size: u32) -> BaseField {
    BaseField::from_u32_unchecked(crate::composition_csp_aot_schema::column_size_inverse(
        log_size,
    ))
}

pub(crate) fn denominator_inverses(trace_log_size: u32) -> [BaseField; 2] {
    let trace_domain = CanonicCoset::new(trace_log_size);
    let eval_domain = CanonicCoset::new(trace_log_size + 1).circle_domain();
    let mut values = [
        coset_vanishing(trace_domain.coset(), eval_domain.at(0)).inverse(),
        coset_vanishing(trace_domain.coset(), eval_domain.at(1)).inverse(),
    ];
    bit_reverse(&mut values);
    values
}
