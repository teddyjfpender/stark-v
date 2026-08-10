//! Reachability from raw LogUp numerator/denominator roots only.

use std::collections::BTreeSet;

use stwo_constraint_framework::ORIGINAL_TRACE_IDX;

use crate::aot_dag::{BaseId, BaseNode, DagProgram, ExtId, ExtNode};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum SourceBinding {
    Column { interaction: usize, column: usize },
    Preprocessed { id: String, access: usize },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Reachability {
    base: Vec<bool>,
    extension: Vec<bool>,
    sources: Vec<SourceBinding>,
}

impl Reachability {
    pub(crate) fn from_fraction_roots(program: &DagProgram) -> Result<Self, String> {
        validate_batch_partition(program)?;
        let mut reachable = Self {
            base: vec![false; program.arena.base_nodes().len()],
            extension: vec![false; program.arena.ext_nodes().len()],
            sources: Vec::new(),
        };
        for fraction in &program.fractions {
            reachable.visit_ext(program, fraction.numerator)?;
            reachable.visit_ext(program, fraction.denominator)?;
        }
        reachable.sources = reachable.collect_sources(program)?;
        Ok(reachable)
    }

    pub(crate) fn base_is_reachable(&self, index: usize) -> bool {
        self.base[index]
    }

    pub(crate) fn ext_is_reachable(&self, index: usize) -> bool {
        self.extension[index]
    }

    pub(crate) fn base_count(&self) -> usize {
        self.base.iter().filter(|reachable| **reachable).count()
    }

    pub(crate) fn ext_count(&self) -> usize {
        self.extension
            .iter()
            .filter(|reachable| **reachable)
            .count()
    }

    pub(crate) fn node_count(&self) -> usize {
        self.base_count() + self.ext_count()
    }

    pub(crate) fn sources(&self) -> &[SourceBinding] {
        &self.sources
    }

    #[cfg(test)]
    pub(crate) fn source_slot(&self, interaction: usize, column: usize) -> Option<usize> {
        self.sources
            .binary_search(&SourceBinding::Column {
                interaction,
                column,
            })
            .ok()
    }

    fn visit_base(&mut self, program: &DagProgram, id: BaseId) -> Result<(), String> {
        let index = id.index();
        if index >= self.base.len() {
            return Err(format!("base DAG id {index} is out of bounds"));
        }
        if std::mem::replace(&mut self.base[index], true) {
            return Ok(());
        }
        match &program.arena.base_nodes()[index] {
            BaseNode::Add(lhs, rhs) | BaseNode::Sub(lhs, rhs) | BaseNode::Mul(lhs, rhs) => {
                self.visit_base(program, *lhs)?;
                self.visit_base(program, *rhs)?;
            }
            BaseNode::Neg(value) | BaseNode::Inv(value) => self.visit_base(program, *value)?,
            BaseNode::Column { .. }
            | BaseNode::Preprocessed { .. }
            | BaseNode::Const(_)
            | BaseNode::Param(_) => {}
        }
        Ok(())
    }

    fn visit_ext(&mut self, program: &DagProgram, id: ExtId) -> Result<(), String> {
        let index = id.index();
        if index >= self.extension.len() {
            return Err(format!("extension DAG id {index} is out of bounds"));
        }
        if std::mem::replace(&mut self.extension[index], true) {
            return Ok(());
        }
        match &program.arena.ext_nodes()[index] {
            ExtNode::SecureCol(values) => {
                for value in values {
                    self.visit_base(program, *value)?;
                }
            }
            ExtNode::Add(lhs, rhs) | ExtNode::Sub(lhs, rhs) | ExtNode::Mul(lhs, rhs) => {
                self.visit_ext(program, *lhs)?;
                self.visit_ext(program, *rhs)?;
            }
            ExtNode::Neg(value) => self.visit_ext(program, *value)?,
            ExtNode::Const(_) | ExtNode::Param(_) => {}
        }
        Ok(())
    }

    fn collect_sources(&self, program: &DagProgram) -> Result<Vec<SourceBinding>, String> {
        let mut sources = BTreeSet::new();
        for (index, node) in program.arena.base_nodes().iter().enumerate() {
            if !self.base[index] {
                continue;
            }
            match node {
                BaseNode::Column {
                    interaction,
                    column,
                    offset,
                } => {
                    if *interaction != ORIGINAL_TRACE_IDX || *offset != 0 {
                        return Err(format!(
                            "resident interaction source must be original-trace offset zero; got tree={interaction}, column={column}, offset={offset}"
                        ));
                    }
                    sources.insert(SourceBinding::Column {
                        interaction: *interaction,
                        column: *column,
                    });
                }
                BaseNode::Preprocessed { id, access } => {
                    sources.insert(SourceBinding::Preprocessed {
                        id: id.clone(),
                        access: *access,
                    });
                }
                _ => {}
            }
        }
        if sources
            .iter()
            .any(|source| matches!(source, SourceBinding::Preprocessed { .. }))
        {
            return Err(
                "resident interaction fraction unexpectedly reads preprocessed data".into(),
            );
        }
        Ok(sources.into_iter().collect())
    }
}

fn validate_batch_partition(program: &DagProgram) -> Result<(), String> {
    if program.fractions.is_empty() || program.batches.is_empty() {
        return Err("resident interaction capture has no LogUp fractions".into());
    }
    let mut flattened = Vec::new();
    for (batch_index, batch) in program.batches.iter().enumerate() {
        if batch.batch_size == 0 || batch.fractions.is_empty() {
            return Err(format!("empty LogUp batch {batch_index}"));
        }
        if batch.fractions.len() > batch.batch_size {
            return Err(format!("oversized LogUp batch {batch_index}"));
        }
        flattened.extend_from_slice(&batch.fractions);
    }
    if flattened != program.fractions {
        return Err("LogUp batches do not partition raw fractions in capture order".into());
    }
    Ok(())
}
