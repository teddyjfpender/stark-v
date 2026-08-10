#[cfg(all(feature = "metal", target_os = "macos"))]
use std::fs;
#[cfg(all(feature = "metal", target_os = "macos"))]
use std::path::{Path, PathBuf};
#[cfg(all(feature = "metal", target_os = "macos"))]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::composition_csp_aot_schema::RELATION_ALPHA0_SLOTS;
use crate::resident_interaction_schema::*;

use super::*;

#[test]
fn source_probe_is_deterministic_and_within_budget() {
    let first = generate_bundle().expect("resident interaction typed DAG must lower");
    let second = generate_bundle().expect("repeated resident interaction lowering");
    assert_eq!(first.files, second.files);
    assert_eq!(first.shape_digests, second.shape_digests);
    assert_eq!(first.shape_digests["sha2k"], SHA2K_SCHEMA_DIGEST);
    assert_eq!(first.shape_digests["keccak2k"], KECCAK2K_SCHEMA_DIGEST);
    assert_eq!(first.source_digest(), second.source_digest());
    assert_eq!(first.source_digest(), EXPECTED_SOURCE_DIGEST);
    assert_eq!(first.files.len(), EXPECTED_SOURCE_FILES);
    assert_eq!(first.total_bytes(), EXPECTED_SOURCE_BYTES);
    assert_eq!(first.largest_shard(), EXPECTED_LARGEST_SHARD);
    assert_eq!(probe_manifest(&first), probe_manifest(&second));
    assert!(first.files.contains_key(ROOT_SOURCE));
    assert_eq!(
        first
            .files
            .values()
            .map(|source| source.matches("inline void resident_component_").count())
            .sum::<usize>(),
        HOT_COMPONENT_INDICES.len()
    );
    let source = first.files.values().cloned().collect::<String>();
    for slot in RELATION_ALPHA0_SLOTS {
        assert!(
            !source.contains(&format!("load_qm31(params, {slot}u)")),
            "literal alpha0 slot {slot} must never be loaded"
        );
    }
    let (largest_name, largest_bytes) = first.largest_shard();
    let manifest = probe_manifest(&first);
    assert_eq!(
        manifest.version,
        "resident-interaction-hot10-phase1-manifest-v1"
    );
    assert_eq!(manifest.cohort, HOT_COMPONENT_INDICES);
    assert_eq!(
        manifest.component_names,
        HOT_COMPONENT_INDICES.map(|index| crate::composition_schedule::COMPONENT_NAMES[index])
    );
    assert_eq!(manifest.sha_trace_logs, SHA2K_HOT_TRACE_LOGS);
    assert_eq!(manifest.keccak_trace_logs, KECCAK2K_HOT_TRACE_LOGS);
    assert_eq!(manifest.fractions, FRACTION_COUNT);
    assert_eq!(manifest.secure_columns, SECURE_COLUMN_COUNT);
    assert_eq!(manifest.base_columns, BASE_COLUMN_COUNT);
    assert_eq!(manifest.relation_params, RELATION_PARAM_COUNT);
    assert_eq!(
        manifest.relation_abi,
        crate::composition_csp_aot_schema::RELATION_ABI
    );
    assert_eq!(manifest.alpha0_slots, RELATION_ALPHA0_SLOTS);
    assert_eq!(
        manifest.component_fraction_counts,
        COMPONENT_FRACTION_COUNTS
    );
    assert_eq!(
        manifest.component_secure_column_counts,
        COMPONENT_SECURE_COLUMN_COUNTS
    );
    assert_eq!(
        manifest.component_base_node_counts,
        COMPONENT_BASE_NODE_COUNTS
    );
    assert_eq!(
        manifest.component_ext_node_counts,
        COMPONENT_EXT_NODE_COUNTS
    );
    assert_eq!(manifest.component_source_counts, COMPONENT_SOURCE_COUNTS);
    assert_eq!(manifest.component_dag_digests, COMPONENT_DAG_DIGESTS);
    assert_eq!(manifest.sha_schema_digest, SHA2K_SCHEMA_DIGEST);
    assert_eq!(manifest.keccak_schema_digest, KECCAK2K_SCHEMA_DIGEST);
    assert_eq!(manifest.source_digest, first.source_digest());
    assert_eq!(manifest.source_files, first.files.len());
    assert_eq!(manifest.source_bytes, first.total_bytes());
    assert_eq!(manifest.largest_shard_name, largest_name);
    assert_eq!(manifest.largest_shard_bytes, largest_bytes);
    eprintln!(
        "resident_hot10 source files={} total_bytes={} largest={largest_name}:{largest_bytes} digest={:08x?} sha_schema={:08x?} keccak_schema={:08x?}",
        first.files.len(),
        first.total_bytes(),
        first.source_digest(),
        first.shape_digests["sha2k"],
        first.shape_digests["keccak2k"],
    );
}

#[test]
fn emitted_binding_order_and_output_schedule_are_exact() {
    let shape = capture_resident_shape(ResidentShape::Sha2K).unwrap();
    assert_eq!(shape.fraction_count(), FRACTION_COUNT);
    assert_eq!(shape.secure_column_count(), SECURE_COLUMN_COUNT);
    assert!(shape.reachable_binding_count() <= REACHABLE_BINDING_BUDGET);
    for component in &shape.components {
        let emitted = render::emitted_source_bindings(component);
        assert_eq!(emitted, component.reachable.sources());
        assert!(emitted.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(
            component
                .component
                .dag
                .batches
                .iter()
                .map(|batch| batch.fractions.len())
                .sum::<usize>(),
            component.fraction_count()
        );
    }
}

#[test]
fn production_generated_artifacts_are_current() {
    artifacts::assert_current();
}

#[test]
#[ignore = "manual generated-artifact update only"]
fn regenerate_production_artifacts() {
    artifacts::write_current();
}

#[cfg(all(feature = "metal", target_os = "macos"))]
#[test]
fn generated_source_compiles_within_resident_budget() {
    let bundle = generate_bundle().expect("resident interaction typed DAG must lower");
    let temp = TempSources::new(&bundle);
    let air = temp.path.join("resident_interaction_probe.air");
    let metallib = temp.path.join("resident_interaction_probe.metallib");
    let total_started = Instant::now();
    let compile_started = Instant::now();
    run_xcrun(&[
        "-sdk",
        "macosx",
        "metal",
        "-c",
        path_text(&temp.path.join(ROOT_SOURCE)),
        "-I",
        path_text(&temp.path),
        "-o",
        path_text(&air),
    ]);
    let compile_seconds = compile_started.elapsed().as_secs_f64();
    assert!(
        compile_seconds <= MAX_COMPILE_SECONDS,
        "resident Metal compile took {compile_seconds:.3}s"
    );
    let link_started = Instant::now();
    run_xcrun(&[
        "-sdk",
        "macosx",
        "metallib",
        path_text(&air),
        "-o",
        path_text(&metallib),
    ]);
    let link_seconds = link_started.elapsed().as_secs_f64();
    let total_seconds = total_started.elapsed().as_secs_f64();
    assert!(
        total_seconds <= MAX_COMPILE_SECONDS,
        "resident Metal compile+link took {total_seconds:.3}s"
    );
    let metallib_bytes = fs::metadata(&metallib).unwrap().len();
    assert!(
        metallib_bytes <= MAX_METALLIB_BYTES,
        "resident metallib is {metallib_bytes} bytes"
    );
    eprintln!(
        "resident_hot10 compile_seconds={compile_seconds:.3} link_seconds={link_seconds:.3} total_seconds={total_seconds:.3} metallib_bytes={metallib_bytes} total_source_bytes={} largest_shard_bytes={} temp={}",
        bundle.total_bytes(),
        bundle.largest_shard().1,
        temp.path.display(),
    );
}

#[cfg(all(feature = "metal", target_os = "macos"))]
struct TempSources {
    path: PathBuf,
}

#[cfg(all(feature = "metal", target_os = "macos"))]
impl TempSources {
    fn new(bundle: &GeneratedResidentBundle) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "stark-v-resident-hot10-probe-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        for (name, source) in &bundle.files {
            fs::write(path.join(name), source).unwrap();
        }
        Self { path }
    }
}

#[cfg(all(feature = "metal", target_os = "macos"))]
impl Drop for TempSources {
    fn drop(&mut self) {
        let Some(name) = self.path.file_name() else {
            panic!("resident probe path has no basename")
        };
        assert!(
            name.to_string_lossy()
                .starts_with("stark-v-resident-hot10-probe-")
        );
        assert_eq!(self.path.parent(), Some(std::env::temp_dir().as_path()));
        fs::remove_dir_all(&self.path).unwrap();
    }
}

#[cfg(all(feature = "metal", target_os = "macos"))]
fn path_text(path: &Path) -> &str {
    path.to_str().expect("temporary source path is UTF-8")
}

#[cfg(all(feature = "metal", target_os = "macos"))]
fn run_xcrun(arguments: &[&str]) {
    let output = std::process::Command::new("xcrun")
        .args(arguments)
        .output()
        .expect("xcrun is required for the resident Metal source gate");
    assert!(
        output.status.success(),
        "xcrun {} failed with {}\nstdout:\n{}\nstderr:\n{}",
        arguments.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
