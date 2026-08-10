//! Offline deterministic lowering of exact CSP AIR shapes to sharded MSL.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::composition_csp_aot_schema::{CspShape, capture_shape};

mod artifacts;
mod render;

const ROOT_SOURCE: &str = "composition_csp_aot.metal";
const MAX_SHARD_BYTES: usize = 256 * 1024;
const MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct GeneratedBundle {
    pub(crate) files: BTreeMap<String, String>,
    pub(crate) shape_digests: BTreeMap<&'static str, [u32; 8]>,
}

impl GeneratedBundle {
    pub(crate) fn total_bytes(&self) -> usize {
        self.files.values().map(String::len).sum()
    }

    pub(crate) fn largest_shard(&self) -> (&str, usize) {
        self.files
            .iter()
            .map(|(name, source)| (name.as_str(), source.len()))
            .max_by_key(|(_, bytes)| *bytes)
            .expect("generated bundle is nonempty")
    }

    pub(crate) fn source_digest(&self) -> [u32; 8] {
        let mut hash = Sha256::new();
        hash.update(b"stark-v/csp-aot-msl-bundle/v1\0");
        for (name, source) in &self.files {
            hash.update((name.len() as u64).to_le_bytes());
            hash.update(name.as_bytes());
            hash.update((source.len() as u64).to_le_bytes());
            hash.update(source.as_bytes());
        }
        digest_words(hash.finalize().into())
    }
}

pub(crate) fn generate_bundle() -> Result<GeneratedBundle, String> {
    let sha = capture_shape(CspShape::Sha2K);
    let keccak = capture_shape(CspShape::Keccak2K);
    render::generate(&sha, &keccak)
}

fn digest_words(bytes: [u8; 32]) -> [u32; 8] {
    std::array::from_fn(|index| {
        u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap())
    })
}

#[cfg(test)]
mod tests;
