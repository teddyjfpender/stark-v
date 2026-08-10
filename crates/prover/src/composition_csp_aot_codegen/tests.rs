#[cfg(all(feature = "metal", target_os = "macos"))]
use std::fs;
#[cfg(all(feature = "metal", target_os = "macos"))]
use std::path::{Path, PathBuf};
#[cfg(all(feature = "metal", target_os = "macos"))]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use super::*;

#[test]
fn generated_source_is_deterministic_and_within_budget() {
    let first = generate_bundle().expect("typed CSP DAG must lower");
    let second = generate_bundle().expect("repeated typed CSP DAG must lower");
    assert_eq!(first.files, second.files);
    assert_eq!(first.shape_digests, second.shape_digests);
    assert_eq!(first.source_digest(), second.source_digest());
    assert_eq!(
        first.source_digest(),
        crate::composition_csp_aot_manifest::CSP_SOURCE_DIGEST
    );
    let total = first.total_bytes();
    let (largest_name, largest) = first.largest_shard();
    eprintln!(
        "CSP MSL budget: files={} total_bytes={total} largest_shard={largest_name}:{largest} source_sha256={:08x?}",
        first.files.len(),
        first.source_digest(),
    );
    assert!(total <= MAX_TOTAL_BYTES);
    assert!(largest <= MAX_SHARD_BYTES);
    assert!(first.files.contains_key(ROOT_SOURCE));
    assert_eq!(
        first
            .files
            .values()
            .map(|source| source.matches("kernel void composition_csp_").count())
            .sum::<usize>(),
        29
    );
    let all_source = first.files.values().cloned().collect::<String>();
    for slot in crate::composition_csp_aot_schema::RELATION_ALPHA0_SLOTS {
        assert!(
            !all_source.contains(&format!("load_qm31(secure_params, {slot}u)")),
            "literal alpha0 slot {slot} must not be loaded by a kernel"
        );
    }
}

#[test]
fn committed_artifacts_are_reproducible() {
    artifacts::assert_current();
}

#[test]
#[ignore = "set UPDATE_CSP_AOT=1 to refresh reviewed generated artifacts"]
fn regenerate_committed_artifacts() {
    assert_eq!(std::env::var("UPDATE_CSP_AOT").as_deref(), Ok("1"));
    artifacts::write_current();
}

#[cfg(all(feature = "metal", target_os = "macos"))]
#[test]
fn generated_source_compiles_within_budget() {
    let bundle = generate_bundle().expect("typed CSP DAG must lower");
    let temp = TempSources::new(&bundle);
    let air = temp.path.join("composition_csp_aot.air");
    let metallib = temp.path.join("composition_csp_aot.metallib");
    let started = Instant::now();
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
    let compile_seconds = started.elapsed().as_secs_f64();
    assert!(
        compile_seconds <= 60.0,
        "Metal compile gate failed: {compile_seconds:.3}s"
    );
    run_xcrun(&[
        "-sdk",
        "macosx",
        "metallib",
        path_text(&air),
        "-o",
        path_text(&metallib),
    ]);
    let metallib_bytes = fs::metadata(&metallib).unwrap().len();
    eprintln!(
        "CSP Metal compile budget: compile_seconds={compile_seconds:.3} metallib_bytes={metallib_bytes} total_source_bytes={} largest_shard_bytes={}",
        bundle.total_bytes(),
        bundle.largest_shard().1,
    );
    assert!(metallib_bytes <= 16 * 1024 * 1024);
}

#[cfg(all(feature = "metal", target_os = "macos"))]
struct TempSources {
    path: PathBuf,
}

#[cfg(all(feature = "metal", target_os = "macos"))]
impl TempSources {
    fn new(bundle: &GeneratedBundle) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "stark-v-csp-aot-probe-{}-{nonce}",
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
        let expected_prefix = std::env::temp_dir().join("stark-v-csp-aot-probe-");
        assert!(
            self.path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("stark-v-csp-aot-probe-"))
                && self.path.parent() == expected_prefix.parent()
        );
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
        .expect("xcrun must be available for the Metal source gate");
    assert!(
        output.status.success(),
        "xcrun {} failed with {}\nstdout:\n{}\nstderr:\n{}",
        arguments.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
