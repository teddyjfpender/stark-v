//! `EvalAtRow` implementation that records a typed DAG without expression trees.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use num_traits::Zero;
use stwo::core::Fraction;
use stwo::core::fields::FieldExpOps;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{
    EvalAtRow, INTERACTION_TRACE_IDX, MAX_N_INTERACTIONS, ORIGINAL_TRACE_IDX,
};

use super::value::SharedArena;
use super::{Arena, CapturedBatch, CapturedFraction, DagBase, DagExt, DagProgram};

struct FormalLogup {
    pending: Vec<Fraction<DagExt, DagExt>>,
    pending_captured: Vec<CapturedFraction>,
    is_finalized: bool,
    cumsum_shift: DagExt,
}

/// Captures one invocation of a component's generic AIR evaluator.
pub(crate) struct DagEvaluator {
    arena: SharedArena,
    column_indices: [usize; MAX_N_INTERACTIONS],
    preprocessed_columns: Vec<PreProcessedColumnId>,
    constraints: Vec<super::ExtId>,
    fractions: Vec<CapturedFraction>,
    batches: Vec<CapturedBatch>,
    logup: FormalLogup,
}

impl DagEvaluator {
    pub(crate) fn new() -> Self {
        Self::new_with_secure_parameters(BTreeMap::new())
    }

    pub(crate) fn new_with_secure_parameters(
        secure_parameters: BTreeMap<[u32; 4], String>,
    ) -> Self {
        let arena = Rc::new(RefCell::new(Arena::with_secure_parameters(
            secure_parameters,
        )));
        let claimed_sum = DagExt::param(&arena, "claimed_sum");
        let column_size = DagBase::param(&arena, "column_size");
        let cumsum_shift = claimed_sum * column_size.inverse();
        Self {
            arena,
            column_indices: [0; MAX_N_INTERACTIONS],
            preprocessed_columns: Vec::new(),
            constraints: Vec::new(),
            fractions: Vec::new(),
            batches: Vec::new(),
            logup: FormalLogup {
                pending: Vec::new(),
                pending_captured: Vec::new(),
                is_finalized: true,
                cumsum_shift,
            },
        }
    }

    pub(crate) fn finish(self) -> DagProgram {
        assert!(self.logup.is_finalized, "captured LogUp was not finalized");
        assert!(self.logup.pending.is_empty());
        assert!(self.logup.pending_captured.is_empty());
        let Self {
            arena,
            column_indices,
            preprocessed_columns,
            constraints,
            fractions,
            batches,
            logup,
        } = self;
        drop(logup);
        let mut arena = Rc::try_unwrap(arena)
            .unwrap_or_else(|_| panic!("DAG values escaped their capture"))
            .into_inner();
        // Parameter values are a capture-time lowering aid, never part of the
        // deterministic program or its schema identity.
        arena.clear_secure_parameters();
        DagProgram {
            arena,
            constraints,
            column_indices,
            preprocessed_columns,
            fractions,
            batches,
        }
    }

    fn capture_fraction(&self, fraction: &Fraction<DagExt, DagExt>) -> CapturedFraction {
        CapturedFraction {
            numerator: fraction.numerator.clone().materialize(&self.arena),
            denominator: fraction.denominator.clone().materialize(&self.arena),
        }
    }
}

impl Default for DagEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

impl EvalAtRow for DagEvaluator {
    type F = DagBase;
    type EF = DagExt;

    fn next_interaction_mask<const N: usize>(
        &mut self,
        interaction: usize,
        offsets: [isize; N],
    ) -> [Self::F; N] {
        assert!(interaction < MAX_N_INTERACTIONS);
        let column = self.column_indices[interaction];
        self.column_indices[interaction] += 1;
        offsets.map(|offset| DagBase::column(&self.arena, interaction, column, offset))
    }

    fn add_constraint<G>(&mut self, constraint: G)
    where
        Self::EF: core::ops::Mul<G, Output = Self::EF> + From<G>,
    {
        let constraint = Self::EF::from(constraint).materialize(&self.arena);
        self.constraints.push(constraint);
    }

    fn combine_ef(values: [Self::F; 4]) -> Self::EF {
        DagExt::secure_col(values)
    }

    fn get_preprocessed_column(&mut self, column: PreProcessedColumnId) -> Self::F {
        let access = self.preprocessed_columns.len();
        self.preprocessed_columns.push(column.clone());
        DagBase::preprocessed(&self.arena, column.id, access)
    }

    fn write_logup_frac(&mut self, fraction: Fraction<Self::EF, Self::EF>) {
        if self.logup.pending.is_empty() {
            self.logup.is_finalized = false;
        }
        let captured = self.capture_fraction(&fraction);
        self.fractions.push(captured);
        self.logup.pending_captured.push(captured);
        self.logup.pending.push(fraction);
    }

    fn finalize_logup_batched(&mut self, batch_size: usize) {
        assert!(!self.logup.is_finalized, "LogUp was already finalized");
        assert!(batch_size > 0, "batch size must be positive");
        assert!(!self.logup.pending.is_empty(), "no fractions to finalize");
        let pending = std::mem::take(&mut self.logup.pending);
        let pending_captured = std::mem::take(&mut self.logup.pending_captured);
        assert_eq!(pending.len(), pending_captured.len());
        let n_batches = pending.len().div_ceil(batch_size);
        let mut previous_column = DagExt::zero();

        for (batch_index, (fractions, captured)) in pending
            .chunks(batch_size)
            .zip(pending_captured.chunks(batch_size))
            .enumerate()
        {
            self.batches.push(CapturedBatch {
                batch_size,
                fractions: captured.to_vec(),
            });
            let fraction: Fraction<DagExt, DagExt> = fractions.iter().cloned().sum();
            if batch_index + 1 < n_batches {
                let [current] = self.next_extension_interaction_mask(INTERACTION_TRACE_IDX, [0]);
                let difference = current.clone() - previous_column;
                previous_column = current;
                self.add_constraint(difference * fraction.denominator - fraction.numerator);
            } else {
                let [previous_row, current] =
                    self.next_extension_interaction_mask(INTERACTION_TRACE_IDX, [-1, 0]);
                let difference = current - previous_row - previous_column.clone();
                let shifted = difference + self.logup.cumsum_shift.clone();
                self.add_constraint(shifted * fraction.denominator - fraction.numerator);
            }
        }
        self.logup.is_finalized = true;
    }

    fn finalize_logup(&mut self) {
        self.finalize_logup_batched(1);
    }

    fn finalize_logup_in_pairs(&mut self) {
        self.finalize_logup_batched(2);
    }

    fn next_trace_mask(&mut self) -> Self::F {
        let [value] = self.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
        value
    }
}
