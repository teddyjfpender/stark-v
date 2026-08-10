//! Offline lowering and deterministic artifacts for the approved resident-interaction Hot-10.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::resident_interaction_schema::{ResidentShape, capture_resident_shape};

mod artifacts;
mod manifest;
mod render;
pub(crate) use manifest::probe_manifest;

pub(crate) const ROOT_SOURCE: &str = "resident_interaction_aot.metal";
pub(crate) const MAX_TOTAL_BYTES: usize = 768 * 1024;
pub(crate) const MAX_SHARD_BYTES: usize = 96 * 1024;
pub(crate) const EXPECTED_SOURCE_FILES: usize = 24;
pub(crate) const EXPECTED_SOURCE_BYTES: usize = 102_642;
pub(crate) const EXPECTED_LARGEST_SHARD: (&str, usize) = ("resident_interaction_aot.metal", 16_690);
pub(crate) const EXPECTED_SOURCE_DIGEST: [u32; 8] = [
    0x96eb3b1b, 0xf2c635a1, 0xae70159e, 0xac55838b, 0x10605172, 0xfec5ceec, 0x61918604, 0xda47a19c,
];
#[cfg(all(feature = "metal", target_os = "macos"))]
pub(crate) const MAX_METALLIB_BYTES: u64 = 8 * 1024 * 1024;
#[cfg(all(feature = "metal", target_os = "macos"))]
pub(crate) const MAX_COMPILE_SECONDS: f64 = 60.0;

#[derive(Debug)]
pub(crate) struct GeneratedResidentBundle {
    pub(crate) files: BTreeMap<String, String>,
    pub(crate) shape_digests: BTreeMap<&'static str, [u32; 8]>,
}

impl GeneratedResidentBundle {
    pub(crate) fn total_bytes(&self) -> usize {
        self.files.values().map(String::len).sum()
    }

    pub(crate) fn largest_shard(&self) -> (&str, usize) {
        self.files
            .iter()
            .map(|(name, source)| (name.as_str(), source.len()))
            .max_by_key(|(_, bytes)| *bytes)
            .expect("resident interaction bundle is nonempty")
    }

    pub(crate) fn source_digest(&self) -> [u32; 8] {
        let mut hash = Sha256::new();
        hash.update(b"stark-v/resident-interaction-hot10-msl/v1\0");
        for (name, source) in &self.files {
            hash.update((name.len() as u64).to_le_bytes());
            hash.update(name.as_bytes());
            hash.update((source.len() as u64).to_le_bytes());
            hash.update(source.as_bytes());
        }
        digest_words(hash.finalize().into())
    }
}

pub(crate) fn generate_bundle() -> Result<GeneratedResidentBundle, String> {
    let sha = capture_resident_shape(ResidentShape::Sha2K)?;
    let keccak = capture_resident_shape(ResidentShape::Keccak2K)?;
    render::generate(&sha, &keccak)
}

fn ensure_budget(bundle: &GeneratedResidentBundle) -> Result<(), String> {
    if bundle.total_bytes() > MAX_TOTAL_BYTES {
        return Err(format!(
            "resident interaction source is {} bytes, exceeds {MAX_TOTAL_BYTES}",
            bundle.total_bytes()
        ));
    }
    let (name, bytes) = bundle.largest_shard();
    if bytes > MAX_SHARD_BYTES {
        return Err(format!(
            "resident interaction shard {name} is {bytes} bytes, exceeds {MAX_SHARD_BYTES}"
        ));
    }
    Ok(())
}

fn digest_words(bytes: [u8; 32]) -> [u32; 8] {
    std::array::from_fn(|index| {
        u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap())
    })
}

#[cfg(test)]
#[path = "resident_interaction_codegen/tests.rs"]
mod tests;
