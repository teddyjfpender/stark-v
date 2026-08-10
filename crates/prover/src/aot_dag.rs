//! Deterministic typed DAG capture for offline AIR lowering.

mod arena;
mod canonical;
mod evaluator;
#[cfg(test)]
mod interpreter;
mod value;

use std::collections::BTreeMap;
use stwo_constraint_framework::MAX_N_INTERACTIONS;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

pub(crate) use arena::{Arena, BaseNode, ExtNode};
pub(crate) use evaluator::DagEvaluator;
#[cfg(test)]
pub(crate) use interpreter::{DagInterpreterInputs, interpret_constraints, interpret_fractions};
pub(crate) use value::{BaseId, DagBase, DagExt, ExtId};

/// A raw LogUp fraction captured before the framework batches it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CapturedFraction {
    pub(crate) numerator: ExtId,
    pub(crate) denominator: ExtId,
}

/// One call to `finalize_logup_batched`, in live evaluation order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CapturedBatch {
    pub(crate) batch_size: usize,
    pub(crate) fractions: Vec<CapturedFraction>,
}

/// Fully owned, deterministic capture of one component's live AIR evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DagProgram {
    pub(crate) arena: Arena,
    pub(crate) constraints: Vec<ExtId>,
    pub(crate) column_indices: [usize; MAX_N_INTERACTIONS],
    pub(crate) preprocessed_columns: Vec<PreProcessedColumnId>,
    pub(crate) fractions: Vec<CapturedFraction>,
    pub(crate) batches: Vec<CapturedBatch>,
}

impl DagProgram {
    #[cfg(test)]
    pub(crate) fn node_count(&self) -> usize {
        self.arena.base_nodes().len() + self.arena.ext_nodes().len()
    }

    #[cfg(test)]
    pub(crate) fn digest(&self) -> [u32; 8] {
        canonical::digest(self)
    }

    /// Canonical digest with concrete relation constants replaced by formal ABI names.
    pub(crate) fn normalized_digest(&self, parameters: &BTreeMap<[u32; 4], String>) -> [u32; 8] {
        canonical::normalized_digest(self, parameters)
    }
}
