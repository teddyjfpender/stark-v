use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    const CSP_COMPOSITION_SOURCE: &str = "generated/composition-csp/composition_csp_aot.metal";
    const LOOKUP_INTERACTION_SOURCE: &str =
        "generated/interaction-lookup/lookup_interaction_aot.metal";
    const RESIDENT_INTERACTION_SOURCE: &str =
        "generated/interaction-hot10/resident_interaction_aot.metal";
    println!("cargo:rerun-if-changed=src/lookup_interaction_aot_core.metal");
    for entry in std::fs::read_dir("generated/composition-csp")
        .expect("generated CSP composition sources are present")
    {
        let path = entry
            .expect("generated CSP source entry is readable")
            .path();
        println!("cargo:rerun-if-changed={}", path.display());
    }
    for entry in std::fs::read_dir("generated/interaction-hot10")
        .expect("generated resident interaction sources are present")
    {
        let path = entry
            .expect("generated resident interaction source entry is readable")
            .path();
        println!("cargo:rerun-if-changed={}", path.display());
    }
    for entry in std::fs::read_dir("generated/interaction-lookup")
        .expect("generated lookup interaction sources are present")
    {
        let path = entry
            .expect("generated lookup interaction source entry is readable")
            .path();
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_METAL");

    if env::var_os("CARGO_FEATURE_METAL").is_none()
        || env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos")
    {
        return;
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    compile_metallib(CSP_COMPOSITION_SOURCE, "composition_csp_aot", &out_dir);
    compile_metallib(
        LOOKUP_INTERACTION_SOURCE,
        "lookup_interaction_aot",
        &out_dir,
    );
    compile_metallib(
        RESIDENT_INTERACTION_SOURCE,
        "resident_interaction_aot",
        &out_dir,
    );
}

fn compile_metallib(source: &str, name: &str, out_dir: &Path) {
    let source = Path::new(source);
    let source_dir = source
        .parent()
        .expect("AOT Metal source has a parent directory");
    let air = out_dir.join(format!("{name}.air"));
    let metallib = out_dir.join(format!("{name}.metallib"));
    run_xcrun(&[
        "-sdk".as_ref(),
        "macosx".as_ref(),
        "metal".as_ref(),
        "-c".as_ref(),
        source,
        "-I".as_ref(),
        source_dir,
        "-I".as_ref(),
        Path::new("src"),
        "-o".as_ref(),
        &air,
    ]);
    run_xcrun(&[
        "-sdk".as_ref(),
        "macosx".as_ref(),
        "metallib".as_ref(),
        &air,
        "-o".as_ref(),
        &metallib,
    ]);
}

fn run_xcrun(args: &[&Path]) {
    let output = Command::new("xcrun")
        .args(args)
        .output()
        .expect("failed to invoke xcrun for AOT metallib");
    if !output.status.success() {
        panic!(
            "xcrun {} failed with {}\nstdout:\n{}\nstderr:\n{}",
            args.iter()
                .map(|arg| arg.display().to_string())
                .collect::<Vec<_>>()
                .join(" "),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}
