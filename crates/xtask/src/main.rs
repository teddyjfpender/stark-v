use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const VERIFY_TESTS: &[&str] = &[
    "composition_csp_aot_codegen::tests::committed_artifacts_are_reproducible",
    "resident_interaction_codegen::tests::production_generated_artifacts_are_current",
    "lookup_interaction_aot_codegen::checked_in_lookup_aot_artifacts_are_current",
];

const GENERATE_TESTS: &[(&str, Option<(&str, &str)>)] = &[
    (
        "composition_csp_aot_codegen::tests::regenerate_committed_artifacts",
        Some(("UPDATE_CSP_AOT", "1")),
    ),
    (
        "resident_interaction_codegen::tests::regenerate_production_artifacts",
        None,
    ),
    (
        "lookup_interaction_aot_codegen::regenerate_lookup_aot_artifacts",
        None,
    ),
];

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let result = match args.as_slice() {
        [area, command] if area == "aot" && command == "verify" => verify(false),
        [area, command, profile]
            if area == "aot" && command == "verify" && profile == "--release" =>
        {
            verify(true)
        }
        [area, command, consent]
            if area == "aot" && command == "generate" && consent == "--accept-generated-diff" =>
        {
            generate()
        }
        [flag] if flag == "-h" || flag == "--help" => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        _ => {
            print_usage();
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn verify(release: bool) -> Result<(), String> {
    for test in VERIFY_TESTS {
        run_test(test, false, release, None)?;
    }
    println!("AOT generated artifacts are current.");
    Ok(())
}

fn generate() -> Result<(), String> {
    for (test, environment) in GENERATE_TESTS {
        run_test(test, true, false, *environment)?;
    }
    verify(false)
}

fn run_test(
    test: &str,
    ignored: bool,
    release: bool,
    environment: Option<(&str, &str)>,
) -> Result<(), String> {
    let root = workspace_root();
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .current_dir(&root)
        .args(["test", "-p", "prover", "--lib", "--no-default-features"]);
    if release {
        command.arg("--release");
    }
    command.args([test, "--", "--exact", "--test-threads=1"]);
    if ignored {
        command.arg("--ignored");
    }
    if let Some((name, value)) = environment {
        command.env(name, value);
    }

    eprintln!("$ {}", display_command(&command));
    let status = command
        .status()
        .map_err(|error| format!("failed to run Cargo: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("AOT artifact test `{test}` failed with {status}"))
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("xtask lives at <workspace>/crates/xtask")
        .to_owned()
}

fn display_command(command: &Command) -> String {
    std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|argument| argument.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

fn print_usage() {
    eprintln!(
        "Usage:\n  cargo xtask aot verify [--release]\n  \
         cargo xtask aot generate --accept-generated-diff"
    );
}
