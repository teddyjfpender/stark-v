use super::{KECCAK2K_TRACE_LOGS, SHA2K_TRACE_LOGS};
use crate::composition_schedule::COMPONENT_COUNT;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CspShape {
    Sha2K,
    Keccak2K,
}

impl CspShape {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Sha2K => "sha2k",
            Self::Keccak2K => "keccak2k",
        }
    }

    pub(crate) const fn trace_logs(self) -> &'static [u32; COMPONENT_COUNT] {
        match self {
            Self::Sha2K => &SHA2K_TRACE_LOGS,
            Self::Keccak2K => &KECCAK2K_TRACE_LOGS,
        }
    }

    pub(crate) fn from_trace_logs(logs: &[u32; COMPONENT_COUNT]) -> Option<Self> {
        match *logs {
            SHA2K_TRACE_LOGS => Some(Self::Sha2K),
            KECCAK2K_TRACE_LOGS => Some(Self::Keccak2K),
            _ => None,
        }
    }
}
