#![allow(non_camel_case_types)]
#![feature(
    allocator_api,
    portable_simd,
    iter_array_chunks,
    macro_metavar_expr_concat
)]

// Allocator configuration via features
#[cfg(feature = "smalloc")]
use smalloc::Smalloc;
#[cfg(feature = "smalloc")]
#[global_allocator]
static GLOBAL: Smalloc = Smalloc::new();

#[cfg(feature = "smalloc")]
#[ctor::ctor]
unsafe fn init_smalloc() {
    GLOBAL.init();
}

#[cfg(feature = "peak-alloc")]
use peak_alloc::PeakAlloc;
#[cfg(feature = "peak-alloc")]
#[global_allocator]
pub static PEAK_ALLOC: PeakAlloc = PeakAlloc;

#[cfg(feature = "jemalloc")]
use tikv_jemallocator::Jemalloc;
#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[cfg(feature = "mimalloc")]
use mimalloc::MiMalloc;
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

/// Print all enabled features for debugging/benchmarking.
pub fn print_enabled_features() {
    use tracing::info;

    let features: Vec<&str> = vec![
        #[cfg(feature = "parallel")]
        "parallel",
        #[cfg(not(feature = "parallel"))]
        "non-parallel",
        #[cfg(feature = "metal")]
        "metal",
        #[cfg(feature = "peak-alloc")]
        "peak-alloc",
        #[cfg(feature = "jemalloc")]
        "jemalloc",
        #[cfg(feature = "mimalloc")]
        "mimalloc",
        #[cfg(feature = "smalloc")]
        "smalloc",
    ];

    if features.is_empty() {
        info!("Features: (none)");
    } else {
        info!("Features: {}", features.join(", "));
    }
}

pub mod backend_selection;
pub mod components;
pub mod errors;
pub mod poseidon2_channel;
pub mod preprocessed;
pub mod prover;
pub mod public_data;
pub mod recursion;
pub mod relations;
pub mod verifier;

#[cfg(all(feature = "metal", target_os = "macos"))]
mod riscv_composition_stage;

#[cfg(any(test, all(feature = "metal", target_os = "macos")))]
mod aot_dag;
#[cfg(test)]
mod aot_msl;
mod backend_bridge;
#[cfg(all(feature = "metal", target_os = "macos"))]
pub mod composition_aot_metal;
#[cfg(test)]
mod composition_csp_aot_codegen;
#[cfg(any(test, all(feature = "metal", target_os = "macos")))]
#[allow(dead_code)]
#[path = "../generated/composition-csp-manifest.rs"]
mod composition_csp_aot_manifest;
#[cfg(any(test, all(feature = "metal", target_os = "macos")))]
#[cfg_attr(not(all(feature = "metal", target_os = "macos")), allow(dead_code))]
mod composition_csp_aot_schema;
#[cfg(any(test, all(feature = "metal", target_os = "macos")))]
#[cfg_attr(not(all(feature = "metal", target_os = "macos")), allow(dead_code))]
mod composition_schedule;
#[cfg(test)]
mod lookup_interaction_aot_codegen;
#[cfg(any(test, all(feature = "metal", target_os = "macos")))]
#[allow(dead_code)]
#[path = "../generated/interaction-lookup-manifest.rs"]
mod lookup_interaction_aot_manifest;
#[cfg(all(feature = "metal", target_os = "macos"))]
pub mod lookup_interaction_aot_metal;
#[cfg(any(test, all(feature = "metal", target_os = "macos")))]
#[cfg_attr(not(all(feature = "metal", target_os = "macos")), allow(dead_code))]
mod lookup_interaction_aot_schema;
#[cfg(any(test, all(feature = "metal", target_os = "macos")))]
#[allow(dead_code, unused_imports)]
#[path = "../generated/interaction-hot10-manifest.rs"]
mod resident_interaction_aot_manifest;
#[cfg(all(feature = "metal", target_os = "macos"))]
mod resident_interaction_aot_metal;
#[cfg(test)]
mod resident_interaction_codegen;
#[cfg(any(test, all(feature = "metal", target_os = "macos")))]
mod resident_interaction_schema;

pub use backend_selection::{
    ActualProverBackend, BackendReport, BackendSelectionError, ProveOutcome, ProverBackend,
    prove_rv32im_with_backend,
};
pub use errors::VerificationError;
pub use preprocessed::{Preprocessing, preprocess, preprocess_with_channel};
pub use prover::{prove_rv32im, prove_rv32im_cpu, prove_rv32im_with_channel};
pub use public_data::PublicData;
pub use verifier::{verify_rv32im, verify_rv32im_with_channel};

// Re-export stwo types needed by external consumers
pub use stwo::core::fri::FriConfig;
pub use stwo::core::pcs::PcsConfig;

/// E2E test infrastructure (building and running guest binaries).
#[doc(hidden)]
pub mod e2e;

use serde::{Deserialize, Serialize};
use stwo::core::channel::Channel;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::MerkleHasherLifted;

use crate::components::ClaimedSum;

/// Interaction claim for LogUp (claimed sums + interaction trace log sizes).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InteractionClaim {
    pub claimed_sum: ClaimedSum,
    pub log_sizes: Vec<u32>,
}

impl InteractionClaim {
    pub fn mix_into(&self, channel: &mut impl Channel) {
        self.claimed_sum.mix_into(channel);
        channel.mix_u64(self.log_sizes.len() as u64);
        for log_size in &self.log_sizes {
            channel.mix_u64(*log_size as u64);
        }
    }
}

/// RV32IM proof bundle.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof<H: MerkleHasherLifted> {
    pub claim: components::Claim,
    pub interaction_claim: InteractionClaim,
    pub public_data: PublicData,
    pub stark_proof: StarkProof<H>,
    pub interaction_pow: u64,
}
