//! In-memory manifest used by the deterministic source-budget probe.

use crate::composition_csp_aot_schema::{RELATION_ABI, RELATION_ALPHA0_SLOTS};
use crate::composition_schedule::COMPONENT_NAMES;
use crate::resident_interaction_schema::{
    BASE_COLUMN_COUNT, COMPONENT_BASE_NODE_COUNTS, COMPONENT_DAG_DIGESTS,
    COMPONENT_EXT_NODE_COUNTS, COMPONENT_FRACTION_COUNTS, COMPONENT_SECURE_COLUMN_COUNTS,
    COMPONENT_SOURCE_COUNTS, FRACTION_COUNT, HOT_COMPONENT_INDICES, KECCAK2K_HOT_TRACE_LOGS,
    KECCAK2K_SCHEMA_DIGEST, RELATION_PARAM_COUNT, SECURE_COLUMN_COUNT, SHA2K_HOT_TRACE_LOGS,
    SHA2K_SCHEMA_DIGEST,
};

use super::GeneratedResidentBundle;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ResidentProbeManifest {
    pub(crate) version: &'static str,
    pub(crate) cohort: [usize; 10],
    pub(crate) component_names: [&'static str; 10],
    pub(crate) sha_trace_logs: [u32; 10],
    pub(crate) keccak_trace_logs: [u32; 10],
    pub(crate) fractions: usize,
    pub(crate) secure_columns: usize,
    pub(crate) base_columns: usize,
    pub(crate) relation_params: usize,
    pub(crate) relation_abi: [(&'static str, usize); 12],
    pub(crate) alpha0_slots: [usize; 12],
    pub(crate) component_fraction_counts: [usize; 10],
    pub(crate) component_secure_column_counts: [usize; 10],
    pub(crate) component_base_node_counts: [usize; 10],
    pub(crate) component_ext_node_counts: [usize; 10],
    pub(crate) component_source_counts: [usize; 10],
    pub(crate) component_dag_digests: [[u32; 8]; 10],
    pub(crate) sha_schema_digest: [u32; 8],
    pub(crate) keccak_schema_digest: [u32; 8],
    pub(crate) source_digest: [u32; 8],
    pub(crate) source_files: usize,
    pub(crate) source_bytes: usize,
    pub(crate) largest_shard_name: String,
    pub(crate) largest_shard_bytes: usize,
}

pub(crate) fn probe_manifest(bundle: &GeneratedResidentBundle) -> ResidentProbeManifest {
    let (largest_shard_name, largest_shard_bytes) = bundle.largest_shard();
    ResidentProbeManifest {
        version: "resident-interaction-hot10-phase1-manifest-v1",
        cohort: HOT_COMPONENT_INDICES,
        component_names: std::array::from_fn(|slot| COMPONENT_NAMES[HOT_COMPONENT_INDICES[slot]]),
        sha_trace_logs: SHA2K_HOT_TRACE_LOGS,
        keccak_trace_logs: KECCAK2K_HOT_TRACE_LOGS,
        fractions: FRACTION_COUNT,
        secure_columns: SECURE_COLUMN_COUNT,
        base_columns: BASE_COLUMN_COUNT,
        relation_params: RELATION_PARAM_COUNT,
        relation_abi: RELATION_ABI,
        alpha0_slots: RELATION_ALPHA0_SLOTS,
        component_fraction_counts: COMPONENT_FRACTION_COUNTS,
        component_secure_column_counts: COMPONENT_SECURE_COLUMN_COUNTS,
        component_base_node_counts: COMPONENT_BASE_NODE_COUNTS,
        component_ext_node_counts: COMPONENT_EXT_NODE_COUNTS,
        component_source_counts: COMPONENT_SOURCE_COUNTS,
        component_dag_digests: COMPONENT_DAG_DIGESTS,
        sha_schema_digest: SHA2K_SCHEMA_DIGEST,
        keccak_schema_digest: KECCAK2K_SCHEMA_DIGEST,
        source_digest: bundle.source_digest(),
        source_files: bundle.files.len(),
        source_bytes: bundle.total_bytes(),
        largest_shard_name: largest_shard_name.to_owned(),
        largest_shard_bytes,
    }
}
