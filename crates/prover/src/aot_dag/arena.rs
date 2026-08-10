//! Typed node storage and deterministic structural interning.

use std::collections::BTreeMap;

use super::{BaseId, ExtId};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum BaseNode {
    Column {
        interaction: usize,
        column: usize,
        offset: isize,
    },
    Preprocessed {
        id: String,
        access: usize,
    },
    Const(u32),
    Param(String),
    Add(BaseId, BaseId),
    Sub(BaseId, BaseId),
    Mul(BaseId, BaseId),
    Neg(BaseId),
    Inv(BaseId),
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum ExtNode {
    SecureCol([BaseId; 4]),
    Const([u32; 4]),
    Param(String),
    Add(ExtId, ExtId),
    Sub(ExtId, ExtId),
    Mul(ExtId, ExtId),
    Neg(ExtId),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Arena {
    base_nodes: Vec<BaseNode>,
    ext_nodes: Vec<ExtNode>,
    base_ids: BTreeMap<BaseNode, BaseId>,
    ext_ids: BTreeMap<ExtNode, ExtId>,
    secure_parameters: BTreeMap<[u32; 4], String>,
}

impl Arena {
    pub(crate) fn with_secure_parameters(secure_parameters: BTreeMap<[u32; 4], String>) -> Self {
        Self {
            secure_parameters,
            ..Self::default()
        }
    }

    pub(crate) fn intern_base(&mut self, node: BaseNode) -> BaseId {
        if let Some(id) = self.base_ids.get(&node) {
            return *id;
        }
        let id = BaseId::new(self.base_nodes.len());
        self.base_nodes.push(node.clone());
        self.base_ids.insert(node, id);
        id
    }

    pub(crate) fn intern_ext(&mut self, node: ExtNode) -> ExtId {
        if let Some(id) = self.ext_ids.get(&node) {
            return *id;
        }
        let id = ExtId::new(self.ext_nodes.len());
        self.ext_nodes.push(node.clone());
        self.ext_ids.insert(node, id);
        id
    }

    pub(crate) fn base_nodes(&self) -> &[BaseNode] {
        &self.base_nodes
    }

    pub(crate) fn ext_nodes(&self) -> &[ExtNode] {
        &self.ext_nodes
    }

    pub(crate) fn secure_parameter(&self, words: &[u32; 4]) -> Option<&str> {
        self.secure_parameters.get(words).map(String::as_str)
    }

    pub(crate) fn clear_secure_parameters(&mut self) {
        self.secure_parameters.clear();
    }
}
