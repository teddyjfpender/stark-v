//! Deferred extension-field literals retain relation-parameter provenance.

use std::rc::Rc;

use stwo::core::fields::qm31::SecureField;

use super::{SharedArena, secure, secure_words};
use crate::aot_dag::{ExtId, ExtNode};

#[derive(Clone, Debug)]
pub(super) enum DeferredExt {
    Const([u32; 4]),
    Add(Rc<Self>, Rc<Self>),
    Sub(Rc<Self>, Rc<Self>),
    Mul(Rc<Self>, Rc<Self>),
    Neg(Rc<Self>),
}

impl DeferredExt {
    pub(super) fn lower(&self, arena: &SharedArena) -> LoweredExt {
        let lower_binary = |lhs: &Rc<Self>,
                            rhs: &Rc<Self>,
                            fold: fn(SecureField, SecureField) -> SecureField,
                            node: fn(ExtId, ExtId) -> ExtNode| {
            let lhs = lhs.lower(arena);
            let rhs = rhs.lower(arena);
            match (lhs, rhs) {
                (LoweredExt::Literal(lhs), LoweredExt::Literal(rhs)) => {
                    LoweredExt::Literal(secure_words(fold(secure(lhs), secure(rhs))))
                }
                (lhs, rhs) => {
                    let lhs = lhs.materialize(arena);
                    let rhs = rhs.materialize(arena);
                    LoweredExt::Node(arena.borrow_mut().intern_ext(node(lhs, rhs)))
                }
            }
        };
        match self {
            Self::Const(words) => {
                let parameter = arena.borrow().secure_parameter(words).map(str::to_owned);
                parameter.map_or(LoweredExt::Literal(*words), |name| {
                    LoweredExt::Node(arena.borrow_mut().intern_ext(ExtNode::Param(name)))
                })
            }
            Self::Add(lhs, rhs) => lower_binary(lhs, rhs, |a, b| a + b, ExtNode::Add),
            Self::Sub(lhs, rhs) => lower_binary(lhs, rhs, |a, b| a - b, ExtNode::Sub),
            Self::Mul(lhs, rhs) => lower_binary(lhs, rhs, |a, b| a * b, ExtNode::Mul),
            Self::Neg(value) => match value.lower(arena) {
                LoweredExt::Literal(value) => LoweredExt::Literal(secure_words(-secure(value))),
                LoweredExt::Node(value) => {
                    LoweredExt::Node(arena.borrow_mut().intern_ext(ExtNode::Neg(value)))
                }
            },
        }
    }
}

pub(super) enum LoweredExt {
    Literal([u32; 4]),
    Node(ExtId),
}

impl LoweredExt {
    pub(super) fn materialize(self, arena: &SharedArena) -> ExtId {
        match self {
            Self::Literal(words) => arena.borrow_mut().intern_ext(ExtNode::Const(words)),
            Self::Node(id) => id,
        }
    }
}
