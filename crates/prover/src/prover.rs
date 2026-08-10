//! Main proving function for RV32IM execution traces.

mod interaction_overrides;
#[cfg(all(feature = "metal", target_os = "macos"))]
mod resident_interaction;

#[cfg(feature = "track-relations")]
use crate::relations::PreProcessedTrace;
#[cfg(feature = "track-relations")]
use num_traits::Zero;
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::fields::m31::BaseField;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof_of_work::GrindOps;
use stwo::core::vcs_lifted::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::{BackendForChannel, CpuBackend};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;
use stwo::prover::vcs_lifted::prover::MerkleProverLifted;
use stwo::prover::{
    CommitmentSchemeProver, CommitmentTreeProver, ComponentProver, CompositionPolynomialStage,
    Poly, prove_with_composition_stage,
};
use stwo_constraint_framework::TraceLocationAllocator;
use tracing::{Level, info, span};

use crate::components::{
    Components, InteractionTraceOverrides, Traces, gen_interaction_trace_with_overrides, gen_trace,
};
use crate::public_data::PublicData;
use crate::relations::{INTERACTION_POW_BITS, Relations};
use crate::{InteractionClaim, Preprocessing, Proof};

type BaseEvaluation<B> = CircleEvaluation<B, BaseField, BitReversedOrder>;
type EvaluationConverter<B> = fn(Vec<BaseEvaluation<SimdBackend>>) -> Vec<BaseEvaluation<B>>;
type CachedCommitment<B, H> = (Vec<Poly<B>>, MerkleProverLifted<B, H>);
type PreprocessingReconstructor<B, MC> =
    fn(&Preprocessing<<MC as MerkleChannel>::H>) -> CachedCommitment<B, <MC as MerkleChannel>::H>;
type CompositionStageFactory<B> =
    for<'a> fn(&'a Components) -> Option<Box<dyn CompositionPolynomialStage<B> + 'a>>;
type CompositionPrewarmFactory = fn(&Traces) -> Option<std::thread::JoinHandle<bool>>;
type InteractionPrewarmFactory = fn(&Traces) -> Option<std::thread::JoinHandle<bool>>;
type InteractionTraceOverrideFactory = fn(&Traces, &Relations) -> InteractionTraceOverrides;

use interaction_overrides::{cpu_interaction_trace_overrides, no_interaction_trace_overrides};

fn no_composition_prewarm(_traces: &Traces) -> Option<std::thread::JoinHandle<bool>> {
    None
}

fn no_interaction_prewarm(_traces: &Traces) -> Option<std::thread::JoinHandle<bool>> {
    None
}

#[cfg(all(feature = "metal", target_os = "macos"))]
const fn resident_interaction_shape(
    shape: Option<crate::composition_csp_aot_schema::CspShape>,
) -> Option<crate::resident_interaction_schema::ResidentShape> {
    match shape {
        Some(crate::composition_csp_aot_schema::CspShape::Sha2K) => {
            Some(crate::resident_interaction_schema::ResidentShape::Sha2K)
        }
        Some(crate::composition_csp_aot_schema::CspShape::Keccak2K) => {
            Some(crate::resident_interaction_schema::ResidentShape::Keccak2K)
        }
        None => None,
    }
}

#[cfg(all(feature = "metal", target_os = "macos"))]
fn spawn_interaction_prewarm_if_exact(
    shape: Option<crate::resident_interaction_schema::ResidentShape>,
    prewarm: fn() -> bool,
) -> Option<std::thread::JoinHandle<bool>> {
    shape.map(|_| std::thread::spawn(prewarm))
}

#[cfg(all(feature = "metal", target_os = "macos"))]
fn cpu_interaction_prewarm(traces: &Traces) -> Option<std::thread::JoinHandle<bool>> {
    let shape = resident_interaction_shape(crate::riscv_composition_stage::trace_csp_shape(traces));
    spawn_interaction_prewarm_if_exact(shape, crate::resident_interaction_aot_metal::prewarm)
}

#[cfg(not(all(feature = "metal", target_os = "macos")))]
fn cpu_interaction_prewarm(_traces: &Traces) -> Option<std::thread::JoinHandle<bool>> {
    None
}

#[cfg(all(feature = "metal", target_os = "macos"))]
fn cpu_composition_prewarm(traces: &Traces) -> Option<std::thread::JoinHandle<bool>> {
    let shape = crate::riscv_composition_stage::trace_csp_shape(traces)?;
    Some(std::thread::spawn(move || {
        crate::composition_aot_metal::prewarm_csp(shape)
    }))
}

#[cfg(not(all(feature = "metal", target_os = "macos")))]
fn cpu_composition_prewarm(_traces: &Traces) -> Option<std::thread::JoinHandle<bool>> {
    None
}

fn no_simd_composition_stage(
    _components: &Components,
) -> Option<Box<dyn CompositionPolynomialStage<SimdBackend> + '_>> {
    None
}

#[cfg(all(feature = "metal", target_os = "macos"))]
fn cpu_composition_stage(
    components: &Components,
) -> Option<Box<dyn CompositionPolynomialStage<CpuBackend> + '_>> {
    Some(Box::new(
        crate::riscv_composition_stage::RiscvCompositionStage::new(components),
    ))
}

#[cfg(not(all(feature = "metal", target_os = "macos")))]
fn cpu_composition_stage(
    _components: &Components,
) -> Option<Box<dyn CompositionPolynomialStage<CpuBackend> + '_>> {
    None
}

/// Prove execution of an RV32IM program.
///
/// Takes a `RunResult` from the runner and generates a STARK proof.
/// The `preprocessing` parameter contains cached commitment tree data
/// that is injected directly, skipping the expensive tree rebuild.
///
/// # Panics
///
/// Panics if proof generation fails or if the logup sum is non-zero
/// (indicating unbalanced lookups).
pub fn prove_rv32im(
    run_result: runner::RunResult,
    config: PcsConfig,
    preprocessing: &Preprocessing,
) -> Proof<Blake2sMerkleHasher> {
    prove_rv32im_with_channel::<Blake2sMerkleChannel>(run_result, config, preprocessing)
}

/// Prove an RV32IM execution with the scalar CPU backend.
///
/// This entry point is explicit so the backend is fixed before the Fiat-Shamir
/// transcript is initialized. [`prove_rv32im`] remains the default SIMD path.
pub fn prove_rv32im_cpu(
    run_result: runner::RunResult,
    config: PcsConfig,
    preprocessing: &Preprocessing,
) -> Proof<Blake2sMerkleHasher> {
    #[cfg(all(feature = "metal", target_os = "macos"))]
    let lookup_aot_prewarm = std::thread::spawn(crate::lookup_interaction_aot_metal::prewarm);

    let proof = prove_rv32im_backend::<CpuBackend, Blake2sMerkleChannel>(
        run_result,
        config,
        preprocessing,
        crate::backend_bridge::simd_circle_evaluations_to_cpu,
        Preprocessing::to_cpu_commitment_tree,
        Components::cpu_provers,
        cpu_composition_stage,
        cpu_composition_prewarm,
        cpu_interaction_prewarm,
        cpu_interaction_trace_overrides,
    );

    #[cfg(all(feature = "metal", target_os = "macos"))]
    let _ = lookup_aot_prewarm.join();
    proof
}

/// Prove an RV32IM execution with any Merkle channel — in particular the
/// Poseidon2-M31 channel whose hash the recursion verifier AIR proves.
pub fn prove_rv32im_with_channel<MC: MerkleChannel>(
    run_result: runner::RunResult,
    config: PcsConfig,
    preprocessing: &Preprocessing<MC::H>,
) -> Proof<MC::H>
where
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>
        + stwo::prover::backend::ColumnOps<
            <MC::H as stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted>::Hash,
            Column = Vec<
                <MC::H as stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted>::Hash,
            >,
        >,
{
    prove_rv32im_backend::<SimdBackend, MC>(
        run_result,
        config,
        preprocessing,
        |evaluations| evaluations,
        Preprocessing::to_commitment_tree,
        Components::provers,
        no_simd_composition_stage,
        no_composition_prewarm,
        no_interaction_prewarm,
        no_interaction_trace_overrides,
    )
}

fn prove_rv32im_backend<B, MC>(
    run_result: runner::RunResult,
    config: PcsConfig,
    preprocessing: &Preprocessing<MC::H>,
    convert_evaluations: EvaluationConverter<B>,
    reconstruct_preprocessing: PreprocessingReconstructor<B, MC>,
    component_provers: for<'a> fn(&'a Components) -> Vec<&'a dyn ComponentProver<B>>,
    composition_stage_factory: CompositionStageFactory<B>,
    composition_prewarm_factory: CompositionPrewarmFactory,
    interaction_prewarm_factory: InteractionPrewarmFactory,
    interaction_trace_override_factory: InteractionTraceOverrideFactory,
) -> Proof<MC::H>
where
    B: BackendForChannel<MC>,
    MC: MerkleChannel,
    SimdBackend: GrindOps<MC::C>,
{
    let public_data = PublicData::new(&run_result);

    // 1. Generate traces from execution
    let span = span!(Level::INFO, "Generate traces").entered();
    let tracer = run_result.tracer;
    info!("Tracer total_traces: {}", tracer.total_traces());
    let traces = gen_trace(tracer);
    let composition_aot_prewarm = composition_prewarm_factory(&traces);
    let interaction_aot_prewarm = interaction_prewarm_factory(&traces);
    let log_size = traces.max_log_size();
    info!("Max trace log_size: {log_size}");
    span.exit();

    // 2. Precompute twiddles (need enough for largest domain + blowup)
    let span = span!(Level::INFO, "Precompute twiddles").entered();
    let max_preprocessed_log_size = preprocessing
        .domain_log_sizes
        .iter()
        .copied()
        .max()
        .unwrap_or(0);
    let twiddles_log_size = log_size.max(max_preprocessed_log_size);
    let twiddles = B::precompute_twiddles(
        // See https://github.com/starkware-libs/stwo-cairo/blob/main/stwo_cairo_prover/crates/prover/src/prover.rs#L46-L47
        CanonicCoset::new(twiddles_log_size + 2 + config.fri_config.log_blowup_factor)
            .circle_domain()
            .half_coset,
    );
    span.exit();

    // 3. Setup protocol
    let channel = &mut <MC::C as Default>::default();
    let mut commitment_scheme = CommitmentSchemeProver::<_, MC>::new(config, &twiddles);

    // 4. Public data
    public_data.mix_into(channel);

    // 5. Load preprocessed trace — reconstruct from cached data and inject directly
    //    (skips interpolation, extension, and Merkle tree building)
    let span = span!(Level::INFO, "Load preprocessed trace").entered();
    let preprocessed_ids = preprocessing.column_ids();
    info!("Preprocessed trace ids len: {}", preprocessed_ids.len());

    let (polynomials, merkle_prover) = reconstruct_preprocessing(preprocessing);
    let root = stwo::prover::backend::Column::at(&merkle_prover.layers[0], 0);
    commitment_scheme
        .trees
        .push(stwo::core::utils::MaybeOwned::Owned(CommitmentTreeProver {
            polynomials,
            commitment: merkle_prover,
        }));
    MC::mix_root(channel, root);
    span.exit();

    // 6. Main execution trace (opcode + multiplicity columns)
    let span = span!(Level::INFO, "Main trace").entered();
    let claim: crate::components::Claim = (&traces).into();
    let columns = convert_evaluations(traces.columns_cloned());
    info!("Main trace columns committed: {}", columns.len());

    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(columns);
    tree_builder.commit(channel);
    span.exit();

    // 7. Mix claim into channel
    claim.mix_into(channel);

    // 8. Proof of work before drawing lookup elements
    info!("proof of work with {} bits", INTERACTION_POW_BITS);
    let interaction_pow = SimdBackend::grind(channel, INTERACTION_POW_BITS);
    channel.mix_u64(interaction_pow);

    // 9. Draw lookup elements
    let relations = Relations::draw(channel);
    #[cfg(feature = "track-relations")]
    let public_logup_sum = public_data.logup_sum(&relations);

    // 10. Interaction trace (LogUp fractions) - only commit if non-empty
    let span = span!(Level::INFO, "Interaction trace").entered();
    if let Some(prewarm) = interaction_aot_prewarm {
        let ready = prewarm.join().unwrap_or(false);
        info!("RV32IM exact-shape interaction AOT prewarm complete: ready={ready}");
    }
    let interaction_overrides = interaction_trace_override_factory(&traces, &relations);
    let (interaction_trace, claimed_sum) =
        gen_interaction_trace_with_overrides(&traces, &relations, interaction_overrides);
    let interaction_log_sizes = interaction_trace
        .iter()
        .map(|col| col.domain.log_size())
        .collect::<Vec<_>>();
    let interaction_claim = InteractionClaim {
        claimed_sum,
        log_sizes: interaction_log_sizes,
    };
    interaction_claim.mix_into(channel);
    if !interaction_trace.is_empty() {
        let mut tree_builder = commitment_scheme.tree_builder();
        tree_builder.extend_evals(convert_evaluations(interaction_trace));
        tree_builder.commit(channel);
    }
    span.exit();

    // 11. Create components
    let span = span!(Level::INFO, "Create components").entered();
    let mut location_allocator =
        TraceLocationAllocator::new_with_preprocessed_columns(&preprocessed_ids);
    let components = Components::new(
        &claim,
        &mut location_allocator,
        relations,
        &interaction_claim.claimed_sum,
    );
    span.exit();

    #[cfg(feature = "track-relations")]
    info!(
        "Trace log degree bounds: {:?}",
        components.trace_log_degree_bounds()
    );

    // 12. Verify claimed sum is zero (all lookups balanced)
    // Only enabled with track-relations feature until all components are implemented
    #[cfg(feature = "track-relations")]
    {
        let total_sum = interaction_claim.claimed_sum.total() + public_logup_sum;
        info!("Claimed sum: {total_sum:?}");
        if !total_sum.is_zero() {
            let preprocessed_trace = PreProcessedTrace::new();
            info!(
                "Relation summary: {:?}",
                components.track_relations(&preprocessed_trace.trace, &traces)
            );
            panic!("Relation sum must be zero, got {total_sum:?}");
        }
    }

    // Main-trace evaluations are no longer needed after interaction generation
    // and the optional relation audit. Releasing them here bounds peak RSS.
    drop(traces);

    // 13. Generate proof
    let span = span!(Level::INFO, "Prove").entered();
    if let Some(prewarm) = composition_aot_prewarm {
        let ready = prewarm.join().unwrap_or(false);
        info!("RV32IM exact-shape composition AOT prewarm complete: ready={ready}");
    }
    let component_provers = component_provers(&components);
    let composition_stage = composition_stage_factory(&components);
    let proof = prove_with_composition_stage(
        &component_provers,
        channel,
        commitment_scheme,
        composition_stage.as_deref(),
    )
    .expect("Proof generation failed");
    span.exit();

    Proof {
        claim,
        interaction_claim,
        public_data,
        stark_proof: proof,
        interaction_pow,
    }
}

#[cfg(all(test, feature = "metal", target_os = "macos"))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{resident_interaction_shape, spawn_interaction_prewarm_if_exact};
    use crate::composition_csp_aot_schema::CspShape;
    use crate::resident_interaction_schema::ResidentShape;

    static PREWARM_CALLS: AtomicUsize = AtomicUsize::new(0);

    fn counted_prewarm() -> bool {
        PREWARM_CALLS.fetch_add(1, Ordering::SeqCst);
        true
    }

    #[test]
    fn interaction_prewarm_selects_only_exact_csp_shapes() {
        assert_eq!(resident_interaction_shape(None), None);
        assert_eq!(
            resident_interaction_shape(Some(CspShape::Sha2K)),
            Some(ResidentShape::Sha2K)
        );
        assert_eq!(
            resident_interaction_shape(Some(CspShape::Keccak2K)),
            Some(ResidentShape::Keccak2K)
        );

        PREWARM_CALLS.store(0, Ordering::SeqCst);
        for shape in [CspShape::Sha2K, CspShape::Keccak2K] {
            for index in 0..shape.trace_logs().len() {
                let mut mutated = *shape.trace_logs();
                mutated[index] ^= 1;
                let resident = resident_interaction_shape(CspShape::from_trace_logs(&mutated));
                assert_eq!(resident, None);
                assert!(spawn_interaction_prewarm_if_exact(resident, counted_prewarm).is_none());
            }
        }
        assert_eq!(PREWARM_CALLS.load(Ordering::SeqCst), 0);

        assert!(spawn_interaction_prewarm_if_exact(None, counted_prewarm).is_none());
        assert_eq!(PREWARM_CALLS.load(Ordering::SeqCst), 0);
        assert!(
            spawn_interaction_prewarm_if_exact(Some(ResidentShape::Sha2K), counted_prewarm)
                .unwrap()
                .join()
                .unwrap()
        );
        assert_eq!(PREWARM_CALLS.load(Ordering::SeqCst), 1);
    }
}
