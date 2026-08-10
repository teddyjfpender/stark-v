//! Cheap typed expression handles used while a live AIR evaluates.

use std::cell::RefCell;
use std::fmt;
use std::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub};
use std::rc::Rc;

use num_traits::{One, Zero};
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;

use super::{Arena, BaseNode, ExtNode};

mod deferred;
use deferred::DeferredExt;

pub(super) type SharedArena = Rc<RefCell<Arena>>;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct BaseId(u32);

impl BaseId {
    pub(super) fn new(index: usize) -> Self {
        Self(index.try_into().expect("base DAG exceeds u32 nodes"))
    }

    pub(crate) const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ExtId(u32);

impl ExtId {
    pub(super) fn new(index: usize) -> Self {
        Self(index.try_into().expect("extension DAG exceeds u32 nodes"))
    }

    pub(crate) const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone)]
enum BaseValue {
    Literal(u32),
    Node(SharedArena, BaseId),
}

#[derive(Clone)]
pub(crate) struct DagBase(BaseValue);

#[derive(Clone)]
enum ExtValue {
    Deferred(Rc<DeferredExt>),
    Node(SharedArena, ExtId),
}

#[derive(Clone)]
pub(crate) struct DagExt(ExtValue);

impl fmt::Debug for DagBase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            BaseValue::Literal(value) => formatter.debug_tuple("M31").field(value).finish(),
            BaseValue::Node(_, id) => formatter.debug_tuple("BaseNode").field(id).finish(),
        }
    }
}

impl fmt::Debug for DagExt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            ExtValue::Deferred(value) => {
                formatter.debug_tuple("DeferredQM31").field(value).finish()
            }
            ExtValue::Node(_, id) => formatter.debug_tuple("ExtNode").field(id).finish(),
        }
    }
}

fn canonical(value: u32) -> u32 {
    value % P
}

fn base(value: u32) -> BaseField {
    BaseField::from_u32_unchecked(canonical(value))
}

fn secure(values: [u32; 4]) -> SecureField {
    SecureField::from_m31_array(values.map(|value| BaseField::from_u32_unchecked(canonical(value))))
}

fn secure_words(value: SecureField) -> [u32; 4] {
    value.to_m31_array().map(|coordinate| coordinate.0)
}

fn same_arena(lhs: &SharedArena, rhs: &SharedArena) {
    assert!(
        Rc::ptr_eq(lhs, rhs),
        "typed DAG values from distinct captures cannot be combined"
    );
}

impl DagBase {
    pub(super) fn column(
        arena: &SharedArena,
        interaction: usize,
        column: usize,
        offset: isize,
    ) -> Self {
        Self::node(
            arena,
            BaseNode::Column {
                interaction,
                column,
                offset,
            },
        )
    }

    pub(super) fn preprocessed(arena: &SharedArena, id: String, access: usize) -> Self {
        Self::node(arena, BaseNode::Preprocessed { id, access })
    }

    pub(super) fn param(arena: &SharedArena, name: impl Into<String>) -> Self {
        Self::node(arena, BaseNode::Param(name.into()))
    }

    fn node(arena: &SharedArena, node: BaseNode) -> Self {
        let id = arena.borrow_mut().intern_base(node);
        Self(BaseValue::Node(arena.clone(), id))
    }

    pub(super) fn materialize(self, arena: &SharedArena) -> BaseId {
        match self.0 {
            BaseValue::Literal(value) => arena.borrow_mut().intern_base(BaseNode::Const(value)),
            BaseValue::Node(value_arena, id) => {
                same_arena(&value_arena, arena);
                id
            }
        }
    }

    fn binary(
        self,
        rhs: Self,
        fold: impl FnOnce(BaseField, BaseField) -> BaseField,
        node: impl FnOnce(BaseId, BaseId) -> BaseNode,
    ) -> Self {
        match (self.0, rhs.0) {
            (BaseValue::Literal(lhs), BaseValue::Literal(rhs)) => {
                Self(BaseValue::Literal(fold(base(lhs), base(rhs)).0))
            }
            (lhs, rhs) => {
                let arena = match (&lhs, &rhs) {
                    (BaseValue::Node(arena, _), BaseValue::Node(other, _)) => {
                        same_arena(arena, other);
                        arena.clone()
                    }
                    (BaseValue::Node(arena, _), BaseValue::Literal(_))
                    | (BaseValue::Literal(_), BaseValue::Node(arena, _)) => arena.clone(),
                    (BaseValue::Literal(_), BaseValue::Literal(_)) => unreachable!(),
                };
                let lhs = Self(lhs).materialize(&arena);
                let rhs = Self(rhs).materialize(&arena);
                Self::node(&arena, node(lhs, rhs))
            }
        }
    }
}

impl DagExt {
    pub(super) fn secure_col(values: [DagBase; 4]) -> Self {
        let arena = values.iter().find_map(|value| match &value.0 {
            BaseValue::Literal(_) => None,
            BaseValue::Node(arena, _) => Some(arena.clone()),
        });
        let Some(arena) = arena else {
            let words = values.map(|value| match value.0 {
                BaseValue::Literal(word) => word,
                BaseValue::Node(_, _) => unreachable!(),
            });
            return Self::constant(words);
        };
        let values = values.map(|value| value.materialize(&arena));
        Self::node(&arena, ExtNode::SecureCol(values))
    }

    pub(super) fn param(arena: &SharedArena, name: impl Into<String>) -> Self {
        Self::node(arena, ExtNode::Param(name.into()))
    }

    fn node(arena: &SharedArena, node: ExtNode) -> Self {
        let id = arena.borrow_mut().intern_ext(node);
        Self(ExtValue::Node(arena.clone(), id))
    }

    fn constant(words: [u32; 4]) -> Self {
        Self(ExtValue::Deferred(Rc::new(DeferredExt::Const(words))))
    }

    pub(super) fn materialize(self, arena: &SharedArena) -> ExtId {
        match self.0 {
            ExtValue::Deferred(value) => value.lower(arena).materialize(arena),
            ExtValue::Node(value_arena, id) => {
                same_arena(&value_arena, arena);
                id
            }
        }
    }

    fn binary(
        self,
        rhs: Self,
        deferred: impl FnOnce(Rc<DeferredExt>, Rc<DeferredExt>) -> DeferredExt,
        node: impl FnOnce(ExtId, ExtId) -> ExtNode,
    ) -> Self {
        match (self.0, rhs.0) {
            (ExtValue::Deferred(lhs), ExtValue::Deferred(rhs)) => {
                Self(ExtValue::Deferred(Rc::new(deferred(lhs, rhs))))
            }
            (lhs, rhs) => {
                let arena = match (&lhs, &rhs) {
                    (ExtValue::Node(arena, _), ExtValue::Node(other, _)) => {
                        same_arena(arena, other);
                        arena.clone()
                    }
                    (ExtValue::Node(arena, _), ExtValue::Deferred(_))
                    | (ExtValue::Deferred(_), ExtValue::Node(arena, _)) => arena.clone(),
                    (ExtValue::Deferred(_), ExtValue::Deferred(_)) => unreachable!(),
                };
                let lhs = Self(lhs).materialize(&arena);
                let rhs = Self(rhs).materialize(&arena);
                Self::node(&arena, node(lhs, rhs))
            }
        }
    }
}

impl From<BaseField> for DagBase {
    fn from(value: BaseField) -> Self {
        Self(BaseValue::Literal(value.0))
    }
}

impl From<BaseField> for DagExt {
    fn from(value: BaseField) -> Self {
        Self::constant([value.0, 0, 0, 0])
    }
}

impl From<SecureField> for DagExt {
    fn from(value: SecureField) -> Self {
        Self::constant(secure_words(value))
    }
}

impl From<DagBase> for DagExt {
    fn from(value: DagBase) -> Self {
        match value.0 {
            BaseValue::Literal(value) => Self::constant([value, 0, 0, 0]),
            BaseValue::Node(arena, id) => {
                let zero = DagBase::from(BaseField::zero()).materialize(&arena);
                Self::node(&arena, ExtNode::SecureCol([id, zero, zero, zero]))
            }
        }
    }
}

impl Add for DagBase {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        self.binary(rhs, |lhs, rhs| lhs + rhs, BaseNode::Add)
    }
}

impl Sub for DagBase {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        self.binary(rhs, |lhs, rhs| lhs - rhs, BaseNode::Sub)
    }
}

impl Mul for DagBase {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        self.binary(rhs, |lhs, rhs| lhs * rhs, BaseNode::Mul)
    }
}

impl Neg for DagBase {
    type Output = Self;
    fn neg(self) -> Self {
        match self.0 {
            BaseValue::Literal(value) => Self(BaseValue::Literal((-base(value)).0)),
            BaseValue::Node(arena, id) => Self::node(&arena, BaseNode::Neg(id)),
        }
    }
}

impl AddAssign for DagBase {
    fn add_assign(&mut self, rhs: Self) {
        *self = self.clone() + rhs;
    }
}

impl MulAssign for DagBase {
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.clone() * rhs;
    }
}

impl Zero for DagBase {
    fn zero() -> Self {
        BaseField::zero().into()
    }
    fn is_zero(&self) -> bool {
        panic!("cannot branch on a captured DAG expression")
    }
}

impl One for DagBase {
    fn one() -> Self {
        BaseField::one().into()
    }
}

impl FieldExpOps for DagBase {
    fn inverse(&self) -> Self {
        match &self.0 {
            BaseValue::Literal(value) => {
                assert_ne!(canonical(*value), 0, "cannot capture inverse of zero");
                BaseField::from_u32_unchecked(canonical(*value))
                    .inverse()
                    .into()
            }
            BaseValue::Node(arena, id) => Self::node(arena, BaseNode::Inv(*id)),
        }
    }
}

impl Add<BaseField> for DagBase {
    type Output = Self;
    fn add(self, rhs: BaseField) -> Self {
        self + Self::from(rhs)
    }
}

impl AddAssign<BaseField> for DagBase {
    fn add_assign(&mut self, rhs: BaseField) {
        *self = self.clone() + rhs;
    }
}

impl Mul<BaseField> for DagBase {
    type Output = Self;
    fn mul(self, rhs: BaseField) -> Self {
        self * Self::from(rhs)
    }
}

impl Add for DagExt {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        self.binary(rhs, DeferredExt::Add, ExtNode::Add)
    }
}

impl Sub for DagExt {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        self.binary(rhs, DeferredExt::Sub, ExtNode::Sub)
    }
}

impl Mul for DagExt {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        self.binary(rhs, DeferredExt::Mul, ExtNode::Mul)
    }
}

impl Neg for DagExt {
    type Output = Self;
    fn neg(self) -> Self {
        match self.0 {
            ExtValue::Deferred(value) => Self(ExtValue::Deferred(Rc::new(DeferredExt::Neg(value)))),
            ExtValue::Node(arena, id) => Self::node(&arena, ExtNode::Neg(id)),
        }
    }
}

impl AddAssign for DagExt {
    fn add_assign(&mut self, rhs: Self) {
        *self = self.clone() + rhs;
    }
}

impl MulAssign for DagExt {
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.clone() * rhs;
    }
}

impl Zero for DagExt {
    fn zero() -> Self {
        BaseField::zero().into()
    }
    fn is_zero(&self) -> bool {
        panic!("cannot branch on a captured DAG expression")
    }
}

impl One for DagExt {
    fn one() -> Self {
        BaseField::one().into()
    }
}

macro_rules! ext_scalar_op {
    ($trait:ident, $method:ident, $scalar:ty, $convert:expr) => {
        impl $trait<$scalar> for DagExt {
            type Output = Self;
            fn $method(self, rhs: $scalar) -> Self {
                self.$method(($convert)(rhs))
            }
        }
    };
}

ext_scalar_op!(Add, add, BaseField, DagExt::from);
ext_scalar_op!(Mul, mul, BaseField, DagExt::from);
ext_scalar_op!(Add, add, SecureField, DagExt::from);
ext_scalar_op!(Sub, sub, SecureField, DagExt::from);
ext_scalar_op!(Mul, mul, SecureField, DagExt::from);

impl AddAssign<BaseField> for DagExt {
    fn add_assign(&mut self, rhs: BaseField) {
        *self = self.clone() + rhs;
    }
}

impl Add<DagBase> for DagExt {
    type Output = Self;
    fn add(self, rhs: DagBase) -> Self {
        self + Self::from(rhs)
    }
}

impl Sub<DagBase> for DagExt {
    type Output = Self;
    fn sub(self, rhs: DagBase) -> Self {
        self - Self::from(rhs)
    }
}

impl Mul<DagBase> for DagExt {
    type Output = Self;
    fn mul(self, rhs: DagBase) -> Self {
        self * Self::from(rhs)
    }
}

impl Add<SecureField> for DagBase {
    type Output = DagExt;
    fn add(self, rhs: SecureField) -> DagExt {
        DagExt::from(self) + rhs
    }
}

impl Sub<SecureField> for DagBase {
    type Output = DagExt;
    fn sub(self, rhs: SecureField) -> DagExt {
        DagExt::from(self) - rhs
    }
}

impl Mul<SecureField> for DagBase {
    type Output = DagExt;
    fn mul(self, rhs: SecureField) -> DagExt {
        DagExt::from(self) * rhs
    }
}

impl Mul<DagExt> for DagBase {
    type Output = DagExt;
    fn mul(self, rhs: DagExt) -> DagExt {
        DagExt::from(self) * rhs
    }
}
