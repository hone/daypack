use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::{DaypackError, Result};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static STAGE_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn io_err(path: impl Into<PathBuf>) -> impl FnOnce(io::Error) -> DaypackError {
    let path = path.into();
    move |source| DaypackError::Io {
        path: Some(path),
        source,
    }
}

pub(crate) fn read_toml<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let raw = fs::read_to_string(path).map_err(io_err(path))?;
    toml::from_str::<T>(&raw).map_err(|err| DaypackError::Toml {
        context: path.display().to_string(),
        detail: err.to_string(),
    })
}

pub(crate) fn write_toml_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let rendered = toml::to_string_pretty(value).map_err(|err| DaypackError::Toml {
        context: path.display().to_string(),
        detail: err.to_string(),
    })?;
    atomic_write(path, rendered.as_bytes())
}

// Replaces `path` atomically against concurrent readers and process crashes using a unique
// same-directory temp file + POSIX `rename(2)`. Intentionally omits `fsync` (local dev cache).
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(io_err(parent))?;
    }
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{seq}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, bytes).map_err(io_err(&tmp_path))?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err(path)(err));
    }
    Ok(())
}

pub(crate) fn sorted_dir_entries_if_exists(dir: &Path) -> Result<Vec<fs::DirEntry>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir).map_err(io_err(dir))? {
        entries.push(entry.map_err(io_err(dir))?);
    }
    entries.sort_by_key(|e| e.file_name());
    Ok(entries)
}

pub(crate) fn unique_sibling_stage_dir(parent: &Path, label: &str) -> PathBuf {
    let seq = STAGE_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{label}.stage.{}.{seq}", std::process::id()))
}

pub(crate) fn move_dir_staged(src: &Path, stage_dst: &Path) -> Result<()> {
    match fs::rename(src, stage_dst) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::CrossesDevices => {
            if let Err(copy_err) = copy_dir_recursive(src, stage_dst) {
                let _ = fs::remove_dir_all(stage_dst);
                return Err(copy_err);
            }
            fs::remove_dir_all(src).map_err(io_err(src))?;
            Ok(())
        }
        Err(err) => Err(io_err(stage_dst)(err)),
    }
}

pub(crate) fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    let src_meta = fs::symlink_metadata(src).map_err(io_err(src))?;
    fs::create_dir_all(dst).map_err(io_err(dst))?;

    for entry in sorted_dir_entries_if_exists(src)? {
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path).map_err(io_err(&src_path))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&src_path).map_err(io_err(&src_path))?;
            std::os::unix::fs::symlink(&target, &dst_path).map_err(io_err(&dst_path))?;
        } else if ft.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path).map_err(io_err(&dst_path))?;
            fs::set_permissions(&dst_path, meta.permissions()).map_err(io_err(&dst_path))?;
        } else {
            return Err(DaypackError::InvalidConfig(format!(
                "unsupported special file in layer directory: {}",
                src_path.display()
            )));
        }
    }

    // Apply directory mode after populating children so read-only directories copy cleanly.
    fs::set_permissions(dst, src_meta.permissions()).map_err(io_err(dst))?;
    Ok(())
}

/// Copies every `<layer>.sbom.<ext>` file from `src_dir` into `dst_dir` (atomically).
pub(crate) fn copy_layer_sboms(src_dir: &Path, dst_dir: &Path, layer: &str) -> Result<()> {
    let prefix = format!("{layer}.sbom.");
    for entry in sorted_dir_entries_if_exists(src_dir)? {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(&prefix) {
            let bytes = fs::read(&path).map_err(io_err(&path))?;
            atomic_write(&dst_dir.join(&name), &bytes)?;
        }
    }
    Ok(())
}

/// Removes every `<layer>.sbom.<ext>` file in `dir`.
pub(crate) fn remove_layer_sboms(dir: &Path, layer: &str) -> Result<()> {
    let prefix = format!("{layer}.sbom.");
    for entry in sorted_dir_entries_if_exists(dir)? {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(&prefix) {
            fs::remove_file(&path).map_err(io_err(&path))?;
        }
    }
    Ok(())
}
