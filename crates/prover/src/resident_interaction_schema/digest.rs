//! Canonical 256-bit identity for the reachable resident-interaction program.

use sha2::{Digest, Sha256};

use crate::aot_dag::{BaseId, BaseNode, ExtId, ExtNode};
use crate::composition_csp_aot_schema::{RELATION_ABI, RELATION_ALPHA0_SLOTS};

use super::{CapturedResidentComponent, CapturedResidentShape, LOWERING_CONTRACT, SourceBinding};

struct Canonical(Vec<u8>);

impl Canonical {
    fn byte(&mut self, value: u8) {
        self.0.push(value);
    }

    fn usize(&mut self, value: usize) {
        self.0.extend_from_slice(&(value as u64).to_le_bytes());
    }

    fn isize(&mut self, value: isize) {
        self.0.extend_from_slice(&(value as i64).to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn text(&mut self, value: &str) {
        self.usize(value.len());
        self.0.extend_from_slice(value.as_bytes());
    }
}

pub(crate) fn shape_digest(shape: &CapturedResidentShape) -> [u32; 8] {
    let mut canonical = Canonical(Vec::new());
    canonical.text("stark-v/resident-interaction-hot10-shape/v1-sha256");
    for contract in LOWERING_CONTRACT {
        canonical.text(contract);
    }
    canonical.text(shape.shape.label());
    for (name, arity) in RELATION_ABI {
        canonical.text(name);
        canonical.usize(arity);
    }
    canonical.usize(shape.relation_parameters.len());
    for parameter in &shape.relation_parameters {
        canonical.usize(parameter.abi_index);
        canonical.text(&parameter.name);
        canonical.byte(u8::from(parameter.is_literal_alpha0));
        if parameter.is_literal_alpha0 {
            for word in parameter.words {
                canonical.u32(word);
            }
        }
    }
    for slot in RELATION_ALPHA0_SLOTS {
        canonical.usize(slot);
    }
    canonical.usize(shape.components.len());
    for component in &shape.components {
        canonical.u32(component.component.trace_log);
        encode_component(&mut canonical, component);
    }
    canonical.usize(shape.fraction_count());
    canonical.usize(shape.secure_column_count());
    canonical.usize(shape.secure_column_count() * 4);
    digest_words(Sha256::digest(&canonical.0).into())
}

pub(crate) fn component_digest(component: &CapturedResidentComponent) -> [u32; 8] {
    let mut canonical = Canonical(Vec::new());
    canonical.text("stark-v/resident-interaction-hot10-component/v1-sha256");
    encode_component(&mut canonical, component);
    digest_words(Sha256::digest(&canonical.0).into())
}

fn encode_component(canonical: &mut Canonical, component: &CapturedResidentComponent) {
    let program = &component.component.dag;
    let reachable = &component.reachable;
    canonical.usize(component.index());
    canonical.text(component.name());
    canonical.usize(reachable.base_count());
    canonical.usize(reachable.ext_count());

    canonical.usize(reachable.sources().len());
    for source in reachable.sources() {
        match source {
            SourceBinding::Column {
                interaction,
                column,
            } => {
                canonical.byte(0);
                canonical.usize(*interaction);
                canonical.usize(*column);
            }
            SourceBinding::Preprocessed { id, access } => {
                canonical.byte(1);
                canonical.text(id);
                canonical.usize(*access);
            }
        }
    }

    let base_remap = dense_remap(program.arena.base_nodes().len(), |index| {
        reachable.base_is_reachable(index)
    });
    for (index, node) in program.arena.base_nodes().iter().enumerate() {
        if reachable.base_is_reachable(index) {
            encode_base(canonical, node, &base_remap);
        }
    }
    let ext_remap = dense_remap(program.arena.ext_nodes().len(), |index| {
        reachable.ext_is_reachable(index)
    });
    for (index, node) in program.arena.ext_nodes().iter().enumerate() {
        if reachable.ext_is_reachable(index) {
            encode_ext(canonical, node, &base_remap, &ext_remap);
        }
    }

    canonical.usize(program.fractions.len());
    for fraction in &program.fractions {
        canonical.usize(remap_ext(fraction.numerator, &ext_remap));
        canonical.usize(remap_ext(fraction.denominator, &ext_remap));
    }
    canonical.usize(program.batches.len());
    for batch in &program.batches {
        canonical.usize(batch.batch_size);
        canonical.usize(batch.fractions.len());
        for fraction in &batch.fractions {
            canonical.usize(remap_ext(fraction.numerator, &ext_remap));
            canonical.usize(remap_ext(fraction.denominator, &ext_remap));
        }
    }
    canonical.usize(program.batches.len() * 4);
}

fn encode_base(canonical: &mut Canonical, node: &BaseNode, remap: &[Option<usize>]) {
    match node {
        BaseNode::Column {
            interaction,
            column,
            offset,
        } => {
            canonical.byte(0);
            canonical.usize(*interaction);
            canonical.usize(*column);
            canonical.isize(*offset);
        }
        BaseNode::Preprocessed { id, access } => {
            canonical.byte(1);
            canonical.text(id);
            canonical.usize(*access);
        }
        BaseNode::Const(value) => {
            canonical.byte(2);
            canonical.u32(*value);
        }
        BaseNode::Param(name) => {
            canonical.byte(3);
            canonical.text(name);
        }
        BaseNode::Add(lhs, rhs) => base_binary(canonical, 4, *lhs, *rhs, remap),
        BaseNode::Sub(lhs, rhs) => base_binary(canonical, 5, *lhs, *rhs, remap),
        BaseNode::Mul(lhs, rhs) => base_binary(canonical, 6, *lhs, *rhs, remap),
        BaseNode::Neg(value) => {
            canonical.byte(7);
            canonical.usize(remap_base(*value, remap));
        }
        BaseNode::Inv(value) => {
            canonical.byte(8);
            canonical.usize(remap_base(*value, remap));
        }
    }
}

fn encode_ext(
    canonical: &mut Canonical,
    node: &ExtNode,
    base_remap: &[Option<usize>],
    ext_remap: &[Option<usize>],
) {
    match node {
        ExtNode::SecureCol(values) => {
            canonical.byte(9);
            for value in values {
                canonical.usize(remap_base(*value, base_remap));
            }
        }
        ExtNode::Const(words) => {
            canonical.byte(10);
            for word in words {
                canonical.u32(*word);
            }
        }
        ExtNode::Param(name) => {
            canonical.byte(11);
            canonical.text(name);
        }
        ExtNode::Add(lhs, rhs) => ext_binary(canonical, 12, *lhs, *rhs, ext_remap),
        ExtNode::Sub(lhs, rhs) => ext_binary(canonical, 13, *lhs, *rhs, ext_remap),
        ExtNode::Mul(lhs, rhs) => ext_binary(canonical, 14, *lhs, *rhs, ext_remap),
        ExtNode::Neg(value) => {
            canonical.byte(15);
            canonical.usize(remap_ext(*value, ext_remap));
        }
    }
}

fn base_binary(
    canonical: &mut Canonical,
    tag: u8,
    lhs: BaseId,
    rhs: BaseId,
    remap: &[Option<usize>],
) {
    canonical.byte(tag);
    canonical.usize(remap_base(lhs, remap));
    canonical.usize(remap_base(rhs, remap));
}

fn ext_binary(canonical: &mut Canonical, tag: u8, lhs: ExtId, rhs: ExtId, remap: &[Option<usize>]) {
    canonical.byte(tag);
    canonical.usize(remap_ext(lhs, remap));
    canonical.usize(remap_ext(rhs, remap));
}

fn dense_remap(count: usize, reachable: impl Fn(usize) -> bool) -> Vec<Option<usize>> {
    let mut next = 0usize;
    (0..count)
        .map(|index| {
            reachable(index).then(|| {
                let mapped = next;
                next += 1;
                mapped
            })
        })
        .collect()
}

fn remap_base(id: BaseId, remap: &[Option<usize>]) -> usize {
    remap[id.index()].expect("reachable base node depends only on reachable nodes")
}

fn remap_ext(id: ExtId, remap: &[Option<usize>]) -> usize {
    remap[id.index()].expect("reachable extension node depends only on reachable nodes")
}

fn digest_words(bytes: [u8; 32]) -> [u32; 8] {
    std::array::from_fn(|index| {
        u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap())
    })
}
