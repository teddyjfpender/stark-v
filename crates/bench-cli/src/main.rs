//! CLI for benchmarking stark-v proving and verification.
//!
//! This binary provides commands for:
//! - Running guest programs and generating proofs
//! - Verifying proofs (in the same process)
//! - Measuring proof and preprocessing sizes

use clap::{Args, Parser, Subcommand, ValueEnum};
use prover::{prove_rv32im_with_backend, verify_rv32im, BackendReport, PcsConfig, ProverBackend};
use runner::run_with_input;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Instant;
use tracing::{error, info};

/// stark-v benchmark CLI
#[derive(Parser)]
#[command(name = "stark-v-bench", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a guest program, generate a proof, and verify it
    Prove {
        /// Path to the ELF file to execute
        #[arg(long)]
        elf: PathBuf,

        #[command(flatten)]
        input: ProvingInput,

        /// Maximum number of cycles before aborting
        #[arg(long, default_value_t = 100_000_000)]
        max_cycles: u64,

        /// Output path for metrics JSON
        #[arg(long)]
        metrics_out: Option<PathBuf>,

        /// Skip verification after proving
        #[arg(long)]
        skip_verify: bool,

        /// Proving backend policy
        #[arg(long, value_enum, default_value_t = BackendArg::Simd)]
        backend: BackendArg,
    },

    /// Just run the VM without proving (for timing VM execution separately)
    Run {
        /// Path to the ELF file to execute
        #[arg(long)]
        elf: PathBuf,

        /// Path to input data file (raw bytes, optional)
        #[arg(long)]
        input: Option<PathBuf>,

        /// Maximum number of cycles before aborting
        #[arg(long, default_value_t = 100_000_000)]
        max_cycles: u64,

        /// Output path for metrics JSON
        #[arg(long)]
        metrics_out: Option<PathBuf>,
    },

    /// Run guest program, prove, and verify (full benchmark)
    Bench {
        /// Path to the ELF file to execute
        #[arg(long)]
        elf: PathBuf,

        #[command(flatten)]
        input: ProvingInput,

        /// Maximum number of cycles before aborting
        #[arg(long, default_value_t = 100_000_000)]
        max_cycles: u64,

        /// Output path for metrics JSON
        #[arg(long)]
        metrics_out: Option<PathBuf>,

        /// Proving backend policy
        #[arg(long, value_enum, default_value_t = BackendArg::Simd)]
        backend: BackendArg,
    },

    /// Measure sizes (ELF as preprocessing size)
    Measure {
        /// Path to the ELF file (for preprocessing size)
        #[arg(long)]
        elf: PathBuf,

        /// Proof size in bytes (passed as argument since we can't serialize proofs)
        #[arg(long, default_value_t = 0)]
        proof_size: usize,

        /// Output path for sizes JSON
        #[arg(long)]
        output: PathBuf,
    },
}

/// Mutually exclusive input sources for proving benchmarks.
#[derive(Args, Debug, Default)]
struct ProvingInput {
    /// Path to input data file (raw bytes)
    #[arg(long, conflicts_with_all = ["input_u32", "input_pattern_len"])]
    input: Option<PathBuf>,

    /// Encode one unsigned 32-bit integer as four little-endian bytes (Fib)
    #[arg(long, conflicts_with_all = ["input", "input_pattern_len"])]
    input_u32: Option<u32>,

    /// Encode a four-byte LE length followed by bytes `i % 256` (SHA/Keccak)
    #[arg(long, conflicts_with_all = ["input", "input_u32"])]
    input_pattern_len: Option<u32>,
}

impl ProvingInput {
    fn load(&self) -> io::Result<Vec<u8>> {
        match (&self.input, self.input_u32, self.input_pattern_len) {
            (Some(path), None, None) => fs::read(path),
            (None, Some(value), None) => Ok(value.to_le_bytes().to_vec()),
            (None, None, Some(length)) => {
                let length = length as usize;
                let mut input = Vec::with_capacity(4 + length);
                input.extend_from_slice(&(length as u32).to_le_bytes());
                input.extend((0..length).map(|index| (index & 0xff) as u8));
                Ok(input)
            }
            (None, None, None) => Ok(vec![]),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "benchmark input sources are mutually exclusive",
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum BackendArg {
    Simd,
    MetalPrefer,
    #[value(name = "metal-required")]
    MetalRequired,
}

impl From<BackendArg> for ProverBackend {
    fn from(backend: BackendArg) -> Self {
        match backend {
            BackendArg::Simd => Self::Simd,
            BackendArg::MetalPrefer => Self::MetalPrefer,
            BackendArg::MetalRequired => Self::MetalParticipationRequired,
        }
    }
}

/// Metrics collected during proving
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProveMetrics {
    /// Number of VM cycles executed
    cycles: u64,
    /// Exact postcard-serialized proof size in bytes
    proof_size_bytes: usize,
    /// SHA-256 of the exact postcard-serialized proof bytes
    proof_sha256: String,
    /// Whether verification succeeded
    verified: bool,
    /// Guest execution wall time
    run_seconds: f64,
    /// Preprocessing wall time
    preprocess_seconds: f64,
    /// Proof generation wall time
    prove_seconds: f64,
    /// Verification wall time, or exactly zero when verification was skipped
    verify_seconds: f64,
    /// End-to-end wall time from guest execution through verification
    total_seconds: f64,
    /// Requested backend and observed dispatch evidence
    backend: BackendReport,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Metrics collected during VM run only
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunMetrics {
    /// Number of VM cycles executed
    cycles: u64,
    /// Output length in bytes (if any)
    output_len: Option<usize>,
}

/// Size measurements
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SizeMetrics {
    /// Proof size in bytes
    proof_size: usize,
    /// Preprocessing size in bytes (ELF size for zkVM)
    preprocessing_size: usize,
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Command::Prove {
            elf,
            input,
            max_cycles,
            metrics_out,
            skip_verify,
            backend,
        } => {
            run_prove(
                &elf,
                &input,
                max_cycles,
                metrics_out.as_ref(),
                skip_verify,
                backend,
            );
        }

        Command::Run {
            elf,
            input,
            max_cycles,
            metrics_out,
        } => {
            run_only(&elf, input.as_ref(), max_cycles, metrics_out.as_ref());
        }

        Command::Bench {
            elf,
            input,
            max_cycles,
            metrics_out,
            backend,
        } => {
            run_prove(
                &elf,
                &input,
                max_cycles,
                metrics_out.as_ref(),
                false,
                backend,
            );
        }

        Command::Measure {
            elf,
            proof_size,
            output,
        } => {
            // Measure ELF size as preprocessing size
            let elf_bytes = match fs::read(&elf) {
                Ok(bytes) => bytes,
                Err(e) => {
                    error!(path = ?elf, "Failed to read ELF file: {e}");
                    std::process::exit(1);
                }
            };
            let preprocessing_size = elf_bytes.len();
            info!("ELF (preprocessing) size: {} bytes", preprocessing_size);

            let sizes = SizeMetrics {
                proof_size,
                preprocessing_size,
            };

            let json = serde_json::to_string_pretty(&sizes).expect("Failed to serialize sizes");
            fs::write(&output, json).expect("Failed to write sizes");
            info!("Sizes saved to {:?}", output);
        }
    }
}

fn run_only(
    elf: &PathBuf,
    input: Option<&PathBuf>,
    max_cycles: u64,
    metrics_out: Option<&PathBuf>,
) {
    // Load ELF
    let elf_bytes = match fs::read(elf) {
        Ok(bytes) => bytes,
        Err(e) => {
            error!(path = ?elf, "Failed to read ELF file: {e}");
            std::process::exit(1);
        }
    };

    // Load input if provided
    let input_bytes = match input {
        Some(path) => match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) => {
                error!(path = ?path, "Failed to read input file: {e}");
                std::process::exit(1);
            }
        },
        None => vec![],
    };

    // Run the guest program
    info!("Running guest program...");
    let run_result = match run_with_input(&elf_bytes, &input_bytes, max_cycles) {
        Ok(result) => result,
        Err(e) => {
            error!("Failed to run guest program: {e}");
            std::process::exit(1);
        }
    };

    let cycles = run_result.cycles;
    let output_len = run_result.output.as_ref().map(|o| o.len());
    info!("Guest program completed with {} cycles", cycles);

    let metrics = RunMetrics { cycles, output_len };

    if let Some(metrics_path) = metrics_out {
        let json = serde_json::to_string_pretty(&metrics).expect("Failed to serialize metrics");
        fs::write(metrics_path, json).expect("Failed to write metrics");
        info!("Metrics saved to {:?}", metrics_path);
    } else {
        println!("{}", serde_json::to_string_pretty(&metrics).unwrap());
    }
}

fn run_prove(
    elf: &PathBuf,
    input: &ProvingInput,
    max_cycles: u64,
    metrics_out: Option<&PathBuf>,
    skip_verify: bool,
    backend: BackendArg,
) {
    // Load ELF
    let elf_bytes = match fs::read(elf) {
        Ok(bytes) => bytes,
        Err(e) => {
            error!(path = ?elf, "Failed to read ELF file: {e}");
            std::process::exit(1);
        }
    };

    let input_bytes = match input.load() {
        Ok(bytes) => bytes,
        Err(e) => {
            error!(path = ?input.input.as_ref(), "Failed to prepare guest input: {e}");
            std::process::exit(1);
        }
    };

    let total_started = Instant::now();

    // Run the guest program
    info!("Running guest program...");
    let run_started = Instant::now();
    let run_result = match run_with_input(&elf_bytes, &input_bytes, max_cycles) {
        Ok(result) => result,
        Err(e) => {
            error!("Failed to run guest program: {e}");
            std::process::exit(1);
        }
    };
    let run_seconds = run_started.elapsed().as_secs_f64();

    let cycles = run_result.cycles;
    info!("Guest program completed with {} cycles", cycles);

    // Generate proof
    let config = PcsConfig::default();

    info!("Preprocessing...");
    let preprocess_started = Instant::now();
    let preprocessed = prover::preprocess(config);
    let preprocess_seconds = preprocess_started.elapsed().as_secs_f64();

    info!("Generating proof...");
    let prove_started = Instant::now();
    let outcome = match prove_rv32im_with_backend(run_result, config, &preprocessed, backend.into())
    {
        Ok(outcome) => outcome,
        Err(error) => {
            error!("Proof generation failed: {error}");
            std::process::exit(1);
        }
    };
    let prove_seconds = prove_started.elapsed().as_secs_f64();
    let proof_bytes =
        postcard::to_allocvec(&outcome.proof).expect("postcard proof serialization must succeed");
    let proof_size_bytes = proof_bytes.len();
    let proof_sha256 = sha256_hex(&proof_bytes);
    let backend_report = outcome.backend_report;
    let proof = outcome.proof;

    // Verify if not skipped
    let (verified, verify_seconds) = if !skip_verify {
        info!("Verifying proof...");
        let verify_started = Instant::now();
        let verified = match verify_rv32im(proof, config, &preprocessed) {
            Ok(()) => {
                info!("Proof verified successfully");
                true
            }
            Err(e) => {
                error!("Proof verification failed: {e}");
                false
            }
        };
        (verified, verify_started.elapsed().as_secs_f64())
    } else {
        info!("Skipping verification (--skip-verify): verified=false, verify_seconds=0");
        (false, 0.0)
    };
    let total_seconds = total_started.elapsed().as_secs_f64();

    // Output metrics
    let metrics = ProveMetrics {
        cycles,
        proof_size_bytes,
        proof_sha256,
        verified,
        run_seconds,
        preprocess_seconds,
        prove_seconds,
        verify_seconds,
        total_seconds,
        backend: backend_report,
    };

    if let Some(metrics_path) = metrics_out {
        let json = serde_json::to_string_pretty(&metrics).expect("Failed to serialize metrics");
        fs::write(metrics_path, json).expect("Failed to write metrics");
        info!("Metrics saved to {:?}", metrics_path);
    } else {
        println!("{}", serde_json::to_string_pretty(&metrics).unwrap());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selected_backend(args: &[&str]) -> BackendArg {
        let cli = Cli::try_parse_from(args).expect("CLI should parse");
        match cli.command {
            Command::Prove { backend, .. } | Command::Bench { backend, .. } => backend,
            _ => panic!("expected proving command"),
        }
    }

    fn selected_input(args: &[&str]) -> ProvingInput {
        let cli = Cli::try_parse_from(args).expect("CLI should parse");
        match cli.command {
            Command::Prove { input, .. } | Command::Bench { input, .. } => input,
            _ => panic!("expected proving command"),
        }
    }

    fn backend_report() -> BackendReport {
        BackendReport {
            requested: ProverBackend::MetalPrefer,
            actual: prover::ActualProverBackend::CpuHybridMetal,
            fallback_reason: None,
            device_name: Some("Test GPU".to_owned()),
            successful_submissions: 7,
            failed_submissions: 0,
        }
    }

    #[test]
    fn prove_backend_defaults_to_simd() {
        assert_eq!(
            selected_backend(&["stark-v-bench", "prove", "--elf", "guest.elf"]),
            BackendArg::Simd
        );
        assert_eq!(
            selected_backend(&["stark-v-bench", "bench", "--elf", "guest.elf"]),
            BackendArg::Simd
        );
    }

    #[test]
    fn prove_backend_parses_all_policies() {
        for (argument, expected) in [
            ("simd", BackendArg::Simd),
            ("metal-prefer", BackendArg::MetalPrefer),
            ("metal-required", BackendArg::MetalRequired),
        ] {
            assert_eq!(
                selected_backend(&[
                    "stark-v-bench",
                    "prove",
                    "--elf",
                    "guest.elf",
                    "--backend",
                    argument,
                ]),
                expected
            );
            assert_eq!(
                selected_backend(&[
                    "stark-v-bench",
                    "bench",
                    "--elf",
                    "guest.elf",
                    "--backend",
                    argument,
                ]),
                expected
            );
        }
    }

    #[test]
    fn backend_arguments_map_to_core_policy() {
        assert_eq!(ProverBackend::from(BackendArg::Simd), ProverBackend::Simd);
        assert_eq!(
            ProverBackend::from(BackendArg::MetalPrefer),
            ProverBackend::MetalPrefer
        );
        assert_eq!(
            ProverBackend::from(BackendArg::MetalRequired),
            ProverBackend::MetalParticipationRequired
        );
    }

    #[test]
    fn deterministic_u32_input_is_little_endian_for_prove_and_bench() {
        for command in ["prove", "bench"] {
            let input = selected_input(&[
                "stark-v-bench",
                command,
                "--elf",
                "guest.elf",
                "--input-u32",
                "305419896",
            ]);
            assert_eq!(input.load().unwrap(), [0x78, 0x56, 0x34, 0x12]);
        }
    }

    #[test]
    fn deterministic_pattern_input_has_length_prefix_and_wrapping_bytes() {
        let input = selected_input(&[
            "stark-v-bench",
            "bench",
            "--elf",
            "guest.elf",
            "--input-pattern-len",
            "260",
        ])
        .load()
        .unwrap();
        assert_eq!(&input[..4], &260u32.to_le_bytes());
        assert_eq!(input.len(), 264);
        assert_eq!(&input[4..8], &[0, 1, 2, 3]);
        assert_eq!(&input[4 + 255..4 + 260], &[255, 0, 1, 2, 3]);
    }

    #[test]
    fn proving_input_sources_are_mutually_exclusive() {
        for command in ["prove", "bench"] {
            for conflicting in [
                vec!["--input", "input.bin", "--input-u32", "7"],
                vec!["--input", "input.bin", "--input-pattern-len", "7"],
                vec!["--input-u32", "7", "--input-pattern-len", "7"],
            ] {
                let mut args = vec!["stark-v-bench", command, "--elf", "guest.elf"];
                args.extend(conflicting);
                assert!(
                    Cli::try_parse_from(args).is_err(),
                    "{command} accepted conflicting input sources"
                );
            }
        }
    }

    #[test]
    fn proof_sha256_hashes_exact_serialized_bytes() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn prove_metrics_serialize_phases_hash_and_backend_evidence() {
        let metrics = ProveMetrics {
            cycles: 42,
            proof_size_bytes: 1234,
            proof_sha256: "ab".repeat(32),
            verified: true,
            run_seconds: 0.125,
            preprocess_seconds: 0.25,
            prove_seconds: 0.5,
            verify_seconds: 0.0625,
            total_seconds: 1.0,
            backend: backend_report(),
        };

        let json = serde_json::to_value(metrics).expect("metrics should serialize");
        assert_eq!(json["cycles"], 42);
        assert_eq!(json["proof_size_bytes"], 1234);
        assert_eq!(json["proof_sha256"], "ab".repeat(32));
        assert_eq!(json["verified"], true);
        assert_eq!(json["run_seconds"], 0.125);
        assert_eq!(json["preprocess_seconds"], 0.25);
        assert_eq!(json["prove_seconds"], 0.5);
        assert_eq!(json["verify_seconds"], 0.0625);
        assert_eq!(json["total_seconds"], 1.0);
        assert_eq!(json["backend"]["requested"], "MetalPrefer");
        assert_eq!(json["backend"]["actual"], "CpuHybridMetal");
        assert_eq!(json["backend"]["device_name"], "Test GPU");
        assert_eq!(json["backend"]["successful_submissions"], 7);
        assert_eq!(json["backend"]["failed_submissions"], 0);
    }

    #[test]
    fn skipped_verification_metrics_are_explicit() {
        let metrics = ProveMetrics {
            cycles: 1,
            proof_size_bytes: 2,
            proof_sha256: "00".repeat(32),
            verified: false,
            run_seconds: 0.1,
            preprocess_seconds: 0.2,
            prove_seconds: 0.3,
            verify_seconds: 0.0,
            total_seconds: 0.6,
            backend: backend_report(),
        };

        let json = serde_json::to_value(metrics).expect("metrics should serialize");
        assert_eq!(json["verified"], false);
        assert_eq!(json["verify_seconds"], 0.0);
    }
}
