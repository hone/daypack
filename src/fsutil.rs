use std::fs;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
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
// same-directory temp file (`O_CREAT | O_EXCL` so planted symlinks are never followed) +
// POSIX `rename(2)`. Intentionally omits `fsync` (local dev cache).
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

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
    let write_res = (|| -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)
    })();
    if let Err(err) = write_res {
        // Only remove if we created a regular file (never unlink a pre-existing target on AlreadyExists).
        if err.kind() != io::ErrorKind::AlreadyExists {
            let _ = fs::remove_file(&tmp_path);
        }
        return Err(io_err(&tmp_path)(err));
    }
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

/// Extracts a numeric exit code from a process [`ExitStatus`] (using `128 + signal` on Unix signals).
pub(crate) fn status_exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        1
    }
}

/// Extracts `<layer>` from a `<layer>.toml` filename, ignoring CNB reserved files (`store`, `launch`, `build`).
pub(crate) fn layer_name_from_toml(file_name: &str) -> Option<&str> {
    let stem = file_name.strip_suffix(".toml")?;
    if matches!(stem, "store" | "launch" | "build") {
        return None;
    }
    Some(stem)
}

/// Returns `true` if `dir` contains at least one `<layer>.sbom.<ext>` file.
pub(crate) fn has_layer_sboms(dir: &Path, layer: &str) -> Result<bool> {
    let prefix = format!("{layer}.sbom.");
    for entry in sorted_dir_entries_if_exists(dir)? {
        let path = entry.path();
        if path.is_file() && entry.file_name().to_string_lossy().starts_with(&prefix) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Copies every `<layer>.sbom.<ext>` file from `src_dir` into standard CNB launch SBOM staging
/// (`<sbom_launch_root>/<escaped_bp>/<layer>/sbom.<ext>`).
pub(crate) fn stage_layer_sboms_to_launch(
    src_dir: &Path,
    sbom_launch_root: &Path,
    escaped_bp: &str,
    layer: &str,
) -> Result<()> {
    let prefix = format!("{layer}.sbom.");
    for entry in sorted_dir_entries_if_exists(src_dir)? {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(ext) = name.strip_prefix(&prefix) {
            let dst = sbom_launch_root
                .join(escaped_bp)
                .join(layer)
                .join(format!("sbom.{ext}"));
            let bytes = fs::read(&path).map_err(io_err(&path))?;
            atomic_write(&dst, &bytes)?;
        }
    }
    Ok(())
}

/// Copies every `sbom.<ext>` file from CNB launch SBOM staging (`staging_dir`) into
/// `<bp_dir>/<layer>.sbom.<ext>`.
pub(crate) fn restore_launch_sboms(staging_dir: &Path, bp_dir: &Path, layer: &str) -> Result<()> {
    for entry in sorted_dir_entries_if_exists(staging_dir)? {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(ext) = name.strip_prefix("sbom.") {
            let bytes = fs::read(&path).map_err(io_err(&path))?;
            let dst = bp_dir.join(format!("{layer}.sbom.{ext}"));
            atomic_write(&dst, &bytes)?;
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_refuses_planted_temp_symlink() {
        let dir = std::env::temp_dir().join(format!("daypack-atomic-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        fs::write(&victim, b"original").unwrap();

        let target = dir.join("analyzed.toml");
        let base_seq = ATOMIC_TMP_SEQ.load(Ordering::Relaxed);
        let pid = std::process::id();
        for seq in base_seq..base_seq + 8 {
            let planted = dir.join(format!(".analyzed.toml.tmp.{pid}.{seq}"));
            std::os::unix::fs::symlink(&victim, &planted).unwrap();
        }

        let err = atomic_write(&target, b"pwned").unwrap_err();
        assert!(matches!(err, DaypackError::Io { .. }));
        assert_eq!(fs::read(&victim).unwrap(), b"original");
        assert!(!target.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
