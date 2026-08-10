use metal::ComputePipelineDescriptor;
use std::time::Instant;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;

use super::*;

mod differential;

#[test]
fn exact_shape_manifests_are_total_and_disjoint() {
    for shape in [CspShape::Sha2K, CspShape::Keccak2K] {
        let (kernels, digest, logs) = manifest(shape);
        let mut seen = [false; CSP_COMPONENT_COUNT];
        let mut constraints = 0;
        for kernel in kernels {
            assert_eq!(kernel.eval_log - 1, logs[kernel.components[0]]);
            assert!(
                kernel
                    .components
                    .iter()
                    .all(|index| logs[*index] + 1 == kernel.eval_log)
            );
            for index in kernel.components {
                assert!(!std::mem::replace(&mut seen[*index], true));
            }
            constraints += kernel.constraints;
        }
        assert!(seen.into_iter().all(|value| value));
        assert_eq!(constraints, CSP_WEIGHT_COUNT);
        assert!(live_schema_matches(shape, digest));
    }
}

#[test]
fn scalar_canonicality_rejects_raw_modulus() {
    let zero = SecureField::from_u32_unchecked(0, 0, 0, 0);
    assert!(canonical_secure(&[zero]));
    let raw = SecureField::from_u32_unchecked(P, 0, 0, 0);
    assert!(!canonical_secure(&[raw]));
    assert!(!canonical_base(&[BaseField::from_u32_unchecked(P)]));
}

#[test]
fn literal_alpha0_slots_are_exact_and_fail_closed() {
    let zero = SecureField::from_u32_unchecked(0, 0, 0, 0);
    let one = SecureField::from_u32_unchecked(1, 0, 0, 0);
    let mut values = vec![zero; CSP_SECURE_PARAM_COUNT];
    for &slot in &CSP_ALPHA0_SLOTS {
        values[slot] = one;
    }
    assert!(exact_literal_alpha0(&values));
    for &slot in &CSP_ALPHA0_SLOTS {
        values[slot] = zero;
        assert!(!exact_literal_alpha0(&values), "alpha0 slot {slot}");
        values[slot] = one;
    }
    values[CSP_ALPHA0_SLOTS[0]] = SecureField::from_u32_unchecked(1, P, 0, 0);
    assert!(!exact_literal_alpha0(&values));
}

#[test]
fn denominator_schedule_is_exact_and_canonical() {
    for trace_log in 4..=20 {
        let values = expected_denominators(trace_log);
        assert!(canonical_base(&values));
        assert_ne!(values[0], values[1]);
    }
}

fn measure_isolated_context(shape: CspShape) {
    let directory = std::env::var_os("STARKV_METAL_CACHE_DIR")
        .expect("cold-context test requires an isolated cache directory");
    let entries = std::fs::read_dir(&directory)
        .expect("isolated cache directory must exist")
        .count();
    let cache_state = std::env::var("STARKV_METAL_CACHE_EXPECT")
        .expect("isolated context test requires an expected cache state");
    match cache_state.as_str() {
        "empty" => assert_eq!(entries, 0, "cold-context cache must start empty"),
        "archive" => assert!(entries > 0, "warm-context cache must contain an archive"),
        _ => panic!("unknown expected cache state {cache_state}"),
    }
    let pipeline_count = manifest(shape).0.len();
    let started = Instant::now();
    assert!(prewarm_csp(shape), "exact CSP context must initialize");
    eprintln!(
        "CSP_CONTEXT shape={} cache={cache_state} pipelines={pipeline_count} elapsed_seconds={:.6}",
        shape.label(),
        started.elapsed().as_secs_f64()
    );
}

#[test]
#[ignore = "isolated empty-cache Metal pipeline creation timing"]
fn cold_context_sha2k() {
    measure_isolated_context(CspShape::Sha2K);
}

#[test]
#[ignore = "isolated empty-cache Metal pipeline creation timing"]
fn cold_context_keccak2k() {
    measure_isolated_context(CspShape::Keccak2K);
}

#[test]
#[ignore = "isolated empty-cache SHA pipeline phase breakdown"]
fn cold_context_sha2k_breakdown() {
    metal::objc::rc::autoreleasepool(|| {
        let directory = std::env::var_os("STARKV_METAL_CACHE_DIR")
            .expect("breakdown requires an isolated cache directory");
        assert_eq!(
            std::fs::read_dir(&directory)
                .expect("isolated cache directory must exist")
                .count(),
            0,
            "breakdown cache must start empty"
        );
        let total_started = Instant::now();
        let started = Instant::now();
        let device = Device::system_default().expect("Metal device is required");
        let device_seconds = started.elapsed().as_secs_f64();
        let started = Instant::now();
        let library = device
            .new_library_with_data(CSP_METALLIB)
            .expect("embedded CSP metallib must load");
        let library_seconds = started.elapsed().as_secs_f64();
        let started = Instant::now();
        let (archive, path, populate) = binary_archive(
            &device,
            &format!("csp-{}", CspShape::Sha2K.label()),
            CSP_METALLIB,
        )
        .expect("isolated binary archive must be available");
        let archive_create_seconds = started.elapsed().as_secs_f64();
        assert!(populate, "isolated archive must require population");

        let mut lookup_total = 0.0;
        let mut add_total = 0.0;
        let mut state_total = 0.0;
        let mut pipelines = Vec::new();
        for (index, kernel) in CSP_SHA2K_KERNELS.iter().enumerate() {
            let started = Instant::now();
            let function = library
                .get_function(kernel.name, None)
                .expect("generated CSP kernel must exist");
            let lookup_seconds = started.elapsed().as_secs_f64();
            lookup_total += lookup_seconds;
            let descriptor = ComputePipelineDescriptor::new();
            descriptor.set_label(kernel.name);
            descriptor.set_compute_function(Some(&function));
            descriptor.set_binary_archives(&[&archive]);
            let started = Instant::now();
            archive
                .add_compute_pipeline_functions_with_descriptor(&descriptor)
                .expect("cold archive population must succeed");
            let add_seconds = started.elapsed().as_secs_f64();
            add_total += add_seconds;
            let started = Instant::now();
            pipelines.push(
                device
                    .new_compute_pipeline_state(&descriptor)
                    .expect("cold pipeline creation must succeed"),
            );
            let state_seconds = started.elapsed().as_secs_f64();
            state_total += state_seconds;
            eprintln!(
                "CSP_PIPELINE_BREAKDOWN index={index} name={} lookup_seconds={lookup_seconds:.6} add_seconds={add_seconds:.6} state_seconds={state_seconds:.6}",
                kernel.name
            );
        }
        assert_eq!(pipelines.len(), CSP_SHA2K_KERNELS.len());
        let started = Instant::now();
        persist_archive(&archive, &path);
        let serialize_seconds = started.elapsed().as_secs_f64();
        eprintln!(
            "CSP_CONTEXT_BREAKDOWN shape=sha2k pipelines={} device_seconds={device_seconds:.6} library_seconds={library_seconds:.6} archive_create_seconds={archive_create_seconds:.6} lookup_total_seconds={lookup_total:.6} add_total_seconds={add_total:.6} state_total_seconds={state_total:.6} serialize_seconds={serialize_seconds:.6} total_seconds={:.6} archive={}",
            pipelines.len(),
            total_started.elapsed().as_secs_f64(),
            path.display()
        );
    });
}
