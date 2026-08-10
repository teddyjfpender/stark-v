//! Namespaced persistent Metal pipeline archives for composition shapes.

use std::fs;
use std::path::{Path, PathBuf};

use metal::{
    BinaryArchive, BinaryArchiveDescriptor, ComputePipelineDescriptor, ComputePipelineState,
    Device, Library, URL,
};
use tracing::info;

fn metallib_cache_key(metallib: &[u8]) -> u64 {
    metallib.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

fn archive_path(device: &Device, namespace: &str, metallib: &[u8]) -> Option<PathBuf> {
    let directory = std::env::var_os("STARKV_METAL_CACHE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("stark-v-metal"));
    fs::create_dir_all(&directory).ok()?;
    Some(directory.join(format!(
        "composition-{namespace}-{:016x}-{:016x}.metallibarchive",
        device.registry_id(),
        metallib_cache_key(metallib),
    )))
}

fn file_url(path: &Path) -> URL {
    // metal 0.33 incorrectly owns Foundation's autoreleased URLWithString result.
    let autoreleased = URL::new_with_string(&format!("file://{}", path.display()));
    let owned = autoreleased.clone();
    std::mem::forget(autoreleased);
    owned
}

pub(super) fn binary_archive(
    device: &Device,
    namespace: &str,
    metallib: &[u8],
) -> Option<(BinaryArchive, PathBuf, bool)> {
    let path = archive_path(device, namespace, metallib)?;
    if path.is_file() {
        let descriptor = BinaryArchiveDescriptor::new();
        descriptor.set_url(&file_url(&path));
        match device.new_binary_archive_with_descriptor(&descriptor) {
            Ok(archive) => {
                info!("AOT composition binary archive hit: {}", path.display());
                return Some((archive, path, false));
            }
            Err(error) => tracing::warn!(
                "AOT composition binary archive {} is unusable ({error}); rebuilding",
                path.display()
            ),
        }
    }
    let descriptor = BinaryArchiveDescriptor::new();
    let archive = device
        .new_binary_archive_with_descriptor(&descriptor)
        .inspect_err(|error| tracing::warn!("AOT composition archive unavailable: {error}"))
        .ok()?;
    Some((archive, path, true))
}

pub(super) fn pipeline(
    device: &Device,
    library: &Library,
    name: &str,
    archive: Option<(&BinaryArchive, bool)>,
) -> Option<ComputePipelineState> {
    let function = library.get_function(name, None).ok()?;
    let Some((archive, populate)) = archive else {
        return device
            .new_compute_pipeline_state_with_function(&function)
            .ok();
    };
    let descriptor = ComputePipelineDescriptor::new();
    descriptor.set_label(name);
    descriptor.set_compute_function(Some(&function));
    descriptor.set_binary_archives(&[archive]);
    if populate {
        archive
            .add_compute_pipeline_functions_with_descriptor(&descriptor)
            .ok()?;
    }
    device
        .new_compute_pipeline_state(&descriptor)
        .or_else(|error| {
            tracing::warn!("AOT composition archived pipeline {name} failed: {error}");
            device.new_compute_pipeline_state_with_function(&function)
        })
        .ok()
}

pub(super) fn persist_archive(archive: &BinaryArchive, path: &Path) {
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    if archive
        .serialize_to_url(&file_url(&temporary))
        .unwrap_or(false)
    {
        if let Err(error) = fs::rename(&temporary, path) {
            tracing::warn!("could not install AOT composition archive: {error}");
            let _ = fs::remove_file(&temporary);
        } else {
            info!("AOT composition binary archive stored: {}", path.display());
        }
    } else {
        let _ = fs::remove_file(&temporary);
    }
}
