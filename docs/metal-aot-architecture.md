# Metal AOT architecture

Status: draft design record

## Context

The first Metal integration proved that exact SHA-256 and Keccak workloads can
benefit materially from GPU placement without changing the AIR, transcript,
proof format, or verifier. It also accumulated several independent AOT paths
while exploring the performance envelope:

- dominant opcode interaction generation;
- fixed lookup interaction generation;
- exact hot-component interaction generation;
- large, tiny, lookup-only, and full-shape composition generation.

Those experiments established useful invariants, but their combined review
surface is not an acceptable production architecture. Generated sources were
committed beside handwritten runtime code, similar binding and failure logic
was repeated across paths, and one pull request combined unrelated guest,
macro, backend, code-generation, and benchmarking work.

## Decision

The mergeable implementation will optimize only shapes with measured,
end-to-end proof wins. Initially those are SHA-256/2 KiB and Keccak/2 KiB.
Every other shape uses the unchanged CPU/SIMD path.

The production design has four layers:

1. `AotDag` captures the live AIR into one typed, deterministic IR.
2. Workload specifications select components, trace geometry, constraint or
   fraction roots, and the global relation/weight ABI.
3. One code generator lowers those specifications to Metal source and a host
   manifest.
4. One checked Metal executor owns admission, resource binding, command
   submission, canonical-output validation, and terminal error handling.

Composition and interaction remain distinct protocols, but they share the IR,
manifest primitives, binding planner, resource ownership rules, cache, and
command-completion policy. Workload differences are data, not parallel runtime
frameworks.

The exact-shape policy is deliberate. A pre-submit shape mismatch returns to
the existing CPU path. Once a Metal command is submitted, every failure is
terminal and no implementation may replay the operation on CPU.

## Generated artifact policy

Generated Rust/MSL is not handwritten source and must not dominate code review.
The target layout is:

```text
crates/aot-codegen/          pure host-side capture and lowering
crates/prover/src/aot/       runtime, admission, and checked execution
crates/prover/aot/           small reviewed workload specifications
$OUT_DIR/stark-v-aot/        generated MSL, manifests, and metallibs
```

The generator must be deterministic on every supported host. CI records the
source digest and rejects drift through `cargo xtask aot verify`. Regeneration
is deliberately explicit: `cargo xtask aot generate
--accept-generated-diff`. The repository keeps reviewed workload
specifications and expected SHA-256 digests, not thousands of generated
statements.

There is one temporary exception: until AIR capture is extracted from the
`prover` crate without a Cargo build-dependency cycle, existing generated AOT
files remain checked in under `crates/prover/generated`. They are isolated from
runtime source, carry generated headers, are marked `linguist-generated`, and
are verified byte-for-byte by CI. This is a migration boundary, not the final
design.

Precompiled device-specific metallibs are not committed. Metal compilation
continues to occur locally from deterministic generated source.

## Scope reduction

The first cleanup removes paths that do not contribute to the accepted
SHA/Keccak matrix:

- the legacy three-component interaction AOT fallback;
- large, tiny, and lookup-only composition AOT modes;
- their dedicated schemas, generators, manifests, kernels, tests, and runtime
  adapters.

The exact hot-component interaction path, fixed lookup interaction path, and
full-shape composition path remain. The fixed lookup path is folded into the
shared executor in a follow-up rather than rewritten during deletion.

Optimizations for tiny or other generic workloads may return later as separate
workload specifications after they demonstrate an end-to-end win and require
no new executor architecture.

## Review and pull-request policy

No mergeable pull request may combine all layers. The work is submitted as a
stack in which each change is independently testable:

1. backend primitives, backend selection, and proof-scoped fail-closed
   telemetry;
2. guest input handling and Keccak changes;
3. the mechanical generated composition bundle;
4. exact SHA/Keccak composition AOT, with no generated files in its diff;
5. generated interaction plumbing, with no Metal runtime;
6. the mechanical generated interaction bundles;
7. interaction workload specifications, with no generated files in their
   diff;
8. checked interaction executors and exact SHA/Keccak placement;
9. benchmark tooling and the final evidence report.

Generated-only changes are isolated from generator changes. A generator PR
contains a compact representative fixture and semantic differential tests; its
bulk output, while temporarily committed, is a distinct generated commit.

## Evidence policy

Performance comments must link artifacts accessible to reviewers. A benchmark
record contains:

- the exact repository and dependency commits;
- build and execution commands;
- hardware and operating-system identity;
- per-run structured metrics and process exit status;
- proof hashes, sizes, verification results, and Metal submission counts;
- median and stated percentile calculations with no silent outlier removal.

Local `/tmp` paths and unnamed confidence percentages are not review evidence.
Soundness-sensitive placement changes require a checked-in invariant note and
human review in addition to automated differential tests.

## Acceptance criteria

The cleanup is complete when:

- generated files are absent from the normal handwritten diff by default;
- exact SHA/Keccak admissions use one interaction executor and one composition
  executor sharing common AOT infrastructure;
- unsupported shapes create no AOT context or prewarm thread;
- pre-submit decline and post-submit terminal behavior remain covered by tests;
- SIMD and Metal proofs remain byte-identical and verify;
- the cooled benchmark advantage and memory ceiling do not regress materially;
- each pull request has one architectural purpose and a reviewable handwritten
  diff.
