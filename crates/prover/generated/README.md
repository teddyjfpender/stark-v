# Generated Metal artifacts

Everything below this directory except this README is generated. Do not edit
the MSL fragments or Rust manifests directly.

The checked-in bundles are a temporary bootstrap boundary: the generator
currently evaluates live AIR implemented in the `prover` crate, while Cargo
must compile the Metal source before it can compile that crate with the `metal`
feature. The intended architecture extracts capture and lowering into a build
dependency and emits these files into `OUT_DIR`.

Until that extraction is complete, use the repository task instead of invoking
individual generator tests:

```bash
cargo xtask aot verify
cargo xtask aot generate --accept-generated-diff
```

Regeneration requires the explicit consent flag and should be isolated in a
generated-only commit after its generator or workload specification changes.
