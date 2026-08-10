//! Stable byte encoding for typed DAG captures.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use super::{BaseId, BaseNode, DagProgram, ExtId, ExtNode};

struct Canonical(Vec<u8>);

impl Canonical {
    fn tag(&mut self, value: u8) {
        self.0.push(value);
    }

    fn usize(&mut self, value: usize) {
        self.0.extend_from_slice(&(value as u64).to_le_bytes());
    }

    fn isize(&mut self, value: isize) {
        self.0.extend_from_slice(&(value as i64).to_le_bytes());
    }

    fn text(&mut self, value: &str) {
        self.usize(value.len());
        self.0.extend_from_slice(value.as_bytes());
    }

    fn base_id(&mut self, id: BaseId) {
        self.usize(id.index());
    }

    fn ext_id(&mut self, id: ExtId) {
        self.usize(id.index());
    }

    fn base_node(&mut self, node: &BaseNode) {
        match node {
            BaseNode::Column {
                interaction,
                column,
                offset,
            } => {
                self.tag(0);
                self.usize(*interaction);
                self.usize(*column);
                self.isize(*offset);
            }
            BaseNode::Preprocessed { id, access } => {
                self.tag(1);
                self.text(id);
                self.usize(*access);
            }
            BaseNode::Const(value) => {
                self.tag(2);
                self.0.extend_from_slice(&value.to_le_bytes());
            }
            BaseNode::Param(name) => {
                self.tag(3);
                self.text(name);
            }
            BaseNode::Add(lhs, rhs) => self.base_binary(4, *lhs, *rhs),
            BaseNode::Sub(lhs, rhs) => self.base_binary(5, *lhs, *rhs),
            BaseNode::Mul(lhs, rhs) => self.base_binary(6, *lhs, *rhs),
            BaseNode::Neg(value) => {
                self.tag(7);
                self.base_id(*value);
            }
            BaseNode::Inv(value) => {
                self.tag(8);
                self.base_id(*value);
            }
        }
    }

    fn base_binary(&mut self, tag: u8, lhs: BaseId, rhs: BaseId) {
        self.tag(tag);
        self.base_id(lhs);
        self.base_id(rhs);
    }

    fn ext_node(&mut self, node: &ExtNode, parameters: &BTreeMap<[u32; 4], String>) {
        match node {
            ExtNode::SecureCol(values) => {
                self.tag(9);
                for value in values {
                    self.base_id(*value);
                }
            }
            ExtNode::Const(values) => {
                if let Some(name) = parameters.get(values) {
                    self.tag(16);
                    self.text(name);
                } else {
                    self.tag(10);
                    for value in values {
                        self.0.extend_from_slice(&value.to_le_bytes());
                    }
                }
            }
            ExtNode::Param(name) => {
                self.tag(11);
                self.text(name);
            }
            ExtNode::Add(lhs, rhs) => self.ext_binary(12, *lhs, *rhs),
            ExtNode::Sub(lhs, rhs) => self.ext_binary(13, *lhs, *rhs),
            ExtNode::Mul(lhs, rhs) => self.ext_binary(14, *lhs, *rhs),
            ExtNode::Neg(value) => {
                self.tag(15);
                self.ext_id(*value);
            }
        }
    }

    fn ext_binary(&mut self, tag: u8, lhs: ExtId, rhs: ExtId) {
        self.tag(tag);
        self.ext_id(lhs);
        self.ext_id(rhs);
    }
}

#[cfg(test)]
pub(super) fn digest(program: &DagProgram) -> [u32; 8] {
    normalized_digest(program, &BTreeMap::new())
}

pub(super) fn normalized_digest(
    program: &DagProgram,
    parameters: &BTreeMap<[u32; 4], String>,
) -> [u32; 8] {
    let mut canonical = Canonical(Vec::new());
    canonical.text("stark-v/typed-air-dag/v1-sha256");
    canonical.usize(program.arena.base_nodes().len());
    for node in program.arena.base_nodes() {
        canonical.base_node(node);
    }
    canonical.usize(program.arena.ext_nodes().len());
    for node in program.arena.ext_nodes() {
        canonical.ext_node(node, parameters);
    }
    canonical.usize(program.constraints.len());
    for constraint in &program.constraints {
        canonical.ext_id(*constraint);
    }
    for count in program.column_indices {
        canonical.usize(count);
    }
    canonical.usize(program.preprocessed_columns.len());
    for column in &program.preprocessed_columns {
        canonical.text(&column.id);
    }
    canonical.usize(program.fractions.len());
    for fraction in &program.fractions {
        canonical.ext_id(fraction.numerator);
        canonical.ext_id(fraction.denominator);
    }
    canonical.usize(program.batches.len());
    for batch in &program.batches {
        canonical.usize(batch.batch_size);
        canonical.usize(batch.fractions.len());
        for fraction in &batch.fractions {
            canonical.ext_id(fraction.numerator);
            canonical.ext_id(fraction.denominator);
        }
    }
    let digest: [u8; 32] = Sha256::digest(&canonical.0).into();
    std::array::from_fn(|index| {
        u32::from_le_bytes(digest[index * 4..index * 4 + 4].try_into().unwrap())
    })
}
