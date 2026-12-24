use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::error::{DaypackError, Result};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static STAGE_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Result of cloning a layer directory into or out of `shared/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneOutcome {
    /// Cloned via CoW reflink without byte-copy fallback (also covers empty/symlink-only trees).
    Reflinked,
    /// CoW reflink was unavailable (`EOPNOTSUPP` / `EXDEV`) and regular files fell back to byte copy.
    Copied,
    /// Write-once destination already existed on disk, so no clone or copy was performed.
    AlreadyPresent,
}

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

/// Atomically publishes a directory at `dst` using write-once semantics via a unique sibling stage dir.
///
/// Returns `Ok(None)` if `dst` already exists (or a concurrent writer won the rename race),
/// leaving the existing directory untouched.
pub(crate) fn publish_dir_write_once<T, F>(
    dst: &Path,
    label: &str,
    populate: F,
) -> Result<Option<T>>
where
    F: FnOnce(&Path) -> Result<T>,
{
    let parent = dst.parent().ok_or_else(|| {
        DaypackError::InvalidConfig(format!("destination path has no parent: {}", dst.display()))
    })?;
    fs::create_dir_all(parent).map_err(io_err(parent))?;
    if dst.exists() {
        return Ok(None);
    }

    let stage_dir = unique_sibling_stage_dir(parent, label);
    let value = match populate(&stage_dir) {
        Ok(val) => val,
        Err(err) => {
            let _ = remove_dir_all_writable(&stage_dir);
            return Err(err);
        }
    };

    if let Err(err) = fs::rename(&stage_dir, dst) {
        let _ = remove_dir_all_writable(&stage_dir);
        if dst.is_dir() {
            return Ok(None);
        }
        return Err(io_err(dst)(err));
    }

    Ok(Some(value))
}

#[derive(Clone, Copy)]
enum ExpectedKind {
    Dir,
    File,
}

fn lstat_no_symlink(path: &Path, allow_missing: bool, label: &str) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(DaypackError::InvalidConfig(format!(
            "refusing to access symlink {label}: {}",
            path.display()
        ))),
        Ok(meta) => Ok(Some(meta)),
        Err(err) if allow_missing && err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(io_err(path)(err)),
    }
}

fn lstat_expect(
    path: &Path,
    kind: ExpectedKind,
    allow_missing: bool,
    label: &str,
) -> Result<Option<fs::Metadata>> {
    let Some(meta) = lstat_no_symlink(path, allow_missing, label)? else {
        return Ok(None);
    };
    let ft = meta.file_type();
    let (ok, want) = match kind {
        ExpectedKind::Dir => (ft.is_dir(), "directory"),
        ExpectedKind::File => (ft.is_file(), "regular file"),
    };
    if !ok {
        return Err(DaypackError::InvalidConfig(format!(
            "expected {want} for {label}: {}",
            path.display()
        )));
    }
    Ok(Some(meta))
}

pub(crate) fn ensure_real_dir_or_missing(path: &Path) -> Result<()> {
    lstat_expect(path, ExpectedKind::Dir, true, "directory")?;
    Ok(())
}

pub(crate) fn ensure_real_file_or_missing(path: &Path) -> Result<()> {
    lstat_expect(path, ExpectedKind::File, true, "file")?;
    Ok(())
}

pub(crate) fn remove_dir_all_writable(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            make_dirs_owner_rwx(path);
            fs::remove_dir_all(path).map_err(io_err(path))
        }
        Err(err) => Err(io_err(path)(err)),
    }
}

fn make_dirs_owner_rwx(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;

    if let Ok(meta) = fs::symlink_metadata(dir)
        && meta.file_type().is_dir()
    {
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o700) != 0o700 {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700));
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                make_dirs_owner_rwx(&entry.path());
            }
        }
    }
}

pub(crate) fn read_toml_no_follow<T: DeserializeOwned>(path: &Path) -> Result<T> {
    lstat_expect(path, ExpectedKind::File, false, "TOML file")?;
    read_toml(path)
}

pub(crate) fn remove_entry_no_follow(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            fs::remove_file(path).map_err(io_err(path))
        }
        Ok(_) => remove_dir_all_writable(path),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err(path)(err)),
    }
}

pub(crate) fn move_dir_staged(src: &Path, stage_dst: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let orig_ro_mode = match fs::symlink_metadata(src) {
        Ok(meta) if meta.file_type().is_dir() => {
            let mode = meta.permissions().mode() & 0o7777;
            if (mode & 0o200) == 0 {
                fs::set_permissions(src, fs::Permissions::from_mode(mode | 0o200))
                    .map_err(io_err(src))?;
                Some(mode)
            } else {
                None
            }
        }
        Ok(_) => None,
        Err(err) => return Err(io_err(src)(err)),
    };

    match fs::rename(src, stage_dst) {
        Ok(()) => {
            if let Some(mode) = orig_ro_mode {
                fs::set_permissions(stage_dst, fs::Permissions::from_mode(mode))
                    .map_err(io_err(stage_dst))?;
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::CrossesDevices => {
            if let Err(copy_err) = clone_dir_cow(src, stage_dst) {
                if let Some(mode) = orig_ro_mode {
                    let _ = fs::set_permissions(src, fs::Permissions::from_mode(mode));
                }
                let _ = remove_dir_all_writable(stage_dst);
                return Err(copy_err);
            }
            if let Some(mode) = orig_ro_mode {
                fs::set_permissions(stage_dst, fs::Permissions::from_mode(mode))
                    .map_err(io_err(stage_dst))?;
            }
            remove_dir_all_writable(src)?;
            Ok(())
        }
        Err(err) => {
            if let Some(mode) = orig_ro_mode {
                let _ = fs::set_permissions(src, fs::Permissions::from_mode(mode));
            }
            Err(io_err(stage_dst)(err))
        }
    }
}

fn copy_tree_with<F>(src: &Path, dst: &Path, copy_file: &mut F) -> Result<()>
where
    F: FnMut(&Path, &Path) -> Result<()>,
{
    use std::os::unix::fs::PermissionsExt;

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
            copy_tree_with(&src_path, &dst_path, copy_file)?;
        } else if ft.is_file() {
            copy_file(&src_path, &dst_path)?;
            let modified = meta.modified().map_err(io_err(&src_path))?;
            // `std::fs::copy` preserves read-only source modes (e.g. 0o444) on `dst_path`;
            // ensure owner-write before opening to restore `mtime`, then apply final mode.
            let mode = meta.permissions().mode();
            if mode & 0o200 == 0 {
                fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode | 0o200))
                    .map_err(io_err(&dst_path))?;
            }
            let dst_file = fs::File::options()
                .write(true)
                .open(&dst_path)
                .map_err(io_err(&dst_path))?;
            dst_file.set_modified(modified).map_err(io_err(&dst_path))?;
            fs::set_permissions(&dst_path, meta.permissions()).map_err(io_err(&dst_path))?;
        } else {
            return Err(DaypackError::InvalidConfig(format!(
                "unsupported special file in layer directory: {}",
                src_path.display()
            )));
        }
    }

    // Apply directory mode after populating children so read-only directories clone cleanly.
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

/// Validates that `name` is a non-empty single normal path component (no `/`, `..`, `.`, or absolute prefix).
pub(crate) fn validate_single_component(label: &str, name: &str) -> Result<()> {
    use std::path::Component;

    if name.is_empty() {
        return Err(DaypackError::InvalidConfig(format!(
            "invalid {label}: must not be empty"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(part)), None) if part == std::ffi::OsStr::new(name) => Ok(()),
        _ => Err(DaypackError::InvalidConfig(format!(
            "invalid {label} `{name}`: expected a single normal path component"
        ))),
    }
}

/// Validates that a CNB layer name is a single normal path component and not a reserved stem.
pub(crate) fn validate_layer_name(name: &str) -> Result<()> {
    validate_single_component("layer name", name)?;
    if matches!(name, "store" | "launch" | "build") {
        return Err(DaypackError::InvalidConfig(format!(
            "invalid layer name `{name}`: reserved CNB filename"
        )));
    }
    Ok(())
}

/// Extracts `<layer>` from a `<layer>.toml` filename, ignoring CNB reserved files (`store`, `launch`, `build`).
pub(crate) fn layer_name_from_toml(file_name: &str) -> Option<&str> {
    let stem = file_name.strip_suffix(".toml")?;
    if matches!(stem, "store" | "launch" | "build") {
        return None;
    }
    Some(stem)
}

fn read_real_file_no_follow(path: &Path) -> Result<Option<Vec<u8>>> {
    let Some(meta) = lstat_no_symlink(path, false, "SBOM file")? else {
        return Ok(None);
    };
    if !meta.file_type().is_file() {
        return Ok(None);
    }
    fs::read(path).map(Some).map_err(io_err(path))
}

fn list_layer_sbom_paths_no_follow(dir: &Path, layer: &str) -> Result<Vec<(String, PathBuf)>> {
    let prefix = format!("{layer}.sbom.");
    let mut out = Vec::new();
    for entry in sorted_dir_entries_if_exists(dir)? {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(&prefix) {
            continue;
        }
        let path = entry.path();
        lstat_expect(&path, ExpectedKind::File, false, "SBOM file")?;
        out.push((name, path));
    }
    Ok(out)
}

/// Returns `true` if `dir` contains at least one real `<layer>.sbom.<ext>` file.
/// Rejects symlinked or non-regular SBOM entries.
pub(crate) fn has_layer_sboms(dir: &Path, layer: &str) -> Result<bool> {
    Ok(!list_layer_sbom_paths_no_follow(dir, layer)?.is_empty())
}

/// Copies every `<layer>.sbom.<ext>` file from `src_dir` into standard CNB launch SBOM staging
/// (`<sbom_launch_root>/<escaped_bp>/<layer>/sbom.<ext>`). Rejects symlinked SBOM files.
pub(crate) fn stage_layer_sboms_to_launch(
    src_dir: &Path,
    sbom_launch_root: &Path,
    escaped_bp: &str,
    layer: &str,
) -> Result<()> {
    let prefix = format!("{layer}.sbom.");
    for entry in sorted_dir_entries_if_exists(src_dir)? {
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(ext) = name.strip_prefix(&prefix) else {
            continue;
        };
        let path = entry.path();
        let Some(bytes) = read_real_file_no_follow(&path)? else {
            continue;
        };
        let dst = sbom_launch_root
            .join(escaped_bp)
            .join(layer)
            .join(format!("sbom.{ext}"));
        atomic_write(&dst, &bytes)?;
    }
    Ok(())
}

/// Copies every `sbom.<ext>` file from CNB launch SBOM staging (`staging_dir`) into
/// `<bp_dir>/<layer>.sbom.<ext>`. Rejects symlinked SBOM files.
pub(crate) fn restore_launch_sboms(staging_dir: &Path, bp_dir: &Path, layer: &str) -> Result<()> {
    for entry in sorted_dir_entries_if_exists(staging_dir)? {
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(ext) = name.strip_prefix("sbom.") else {
            continue;
        };
        let path = entry.path();
        let Some(bytes) = read_real_file_no_follow(&path)? else {
            continue;
        };
        let dst = bp_dir.join(format!("{layer}.sbom.{ext}"));
        atomic_write(&dst, &bytes)?;
    }
    Ok(())
}

/// Reads every `<layer>.sbom.<ext>` file from `dir` into memory, rejecting symlinks.
pub(crate) fn read_layer_sboms_no_follow(
    dir: &Path,
    layer: &str,
) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for (name, path) in list_layer_sbom_paths_no_follow(dir, layer)? {
        let bytes = fs::read(&path).map_err(io_err(&path))?;
        out.push((name, bytes));
    }
    Ok(out)
}

/// Copies every `<layer>.sbom.<ext>` file from `src_dir` into `dst_dir` (atomically).
/// Rejects symlinked SBOM files.
pub(crate) fn copy_layer_sboms(src_dir: &Path, dst_dir: &Path, layer: &str) -> Result<()> {
    for (name, bytes) in read_layer_sboms_no_follow(src_dir, layer)? {
        atomic_write(&dst_dir.join(&name), &bytes)?;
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

/// Clones `src` into `dst` using platform copy-on-write reflinks (`clonefile` on macOS,
/// `FICLONE` ioctl per regular file on Linux), falling back seamlessly to byte copy when
/// reflinks are unsupported by the underlying filesystem.
pub(crate) fn clone_dir_cow(src: &Path, dst: &Path) -> Result<CloneOutcome> {
    #[cfg(target_os = "macos")]
    {
        clone_dir_macos(src, dst)
    }
    #[cfg(target_os = "linux")]
    {
        let mut used_copy = false;
        copy_tree_with(src, dst, &mut |src_file, dst_file| {
            if used_copy {
                fs::copy(src_file, dst_file).map_err(io_err(dst_file))?;
            } else if !reflink_file_linux(src_file, dst_file)? {
                used_copy = true;
                fs::copy(src_file, dst_file).map_err(io_err(dst_file))?;
            }
            Ok(())
        })?;
        Ok(if used_copy {
            CloneOutcome::Copied
        } else {
            CloneOutcome::Reflinked
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        copy_tree_with(src, dst, &mut |src_file, dst_file| {
            fs::copy(src_file, dst_file).map_err(io_err(dst_file))?;
            Ok(())
        })?;
        Ok(CloneOutcome::Copied)
    }
}

#[cfg(target_os = "macos")]
fn clone_dir_macos(src: &Path, dst: &Path) -> Result<CloneOutcome> {
    use std::ffi::CString;

    let src_c = CString::new(src.as_os_str().as_bytes()).map_err(|_| {
        DaypackError::InvalidConfig(format!(
            "path contains interior NUL byte: {}",
            src.display()
        ))
    })?;
    let dst_c = CString::new(dst.as_os_str().as_bytes()).map_err(|_| {
        DaypackError::InvalidConfig(format!(
            "path contains interior NUL byte: {}",
            dst.display()
        ))
    })?;

    // SAFETY: `src_c` and `dst_c` are valid NUL-terminated C strings alive for the duration of the call.
    let rc = unsafe { libc::clonefile(src_c.as_ptr(), dst_c.as_ptr(), 0) };
    if rc == 0 {
        return Ok(CloneOutcome::Reflinked);
    }

    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOTSUP | libc::EXDEV | libc::ENOSYS)
    ) {
        copy_tree_with(src, dst, &mut |src_file, dst_file| {
            fs::copy(src_file, dst_file).map_err(io_err(dst_file))?;
            Ok(())
        })?;
        return Ok(CloneOutcome::Copied);
    }
    Err(io_err(dst)(err))
}

// Attempts a Linux `FICLONE` ioctl from `src_path` to `dst_path`.
// Returns `Ok(true)` on reflink success, `Ok(false)` when unsupported (caller falls back to copy).
#[cfg(target_os = "linux")]
fn reflink_file_linux(src_path: &Path, dst_path: &Path) -> Result<bool> {
    use std::os::unix::io::AsRawFd;

    // Linux `FICLONE` ioctl (`_IOW(0x94, 9, int)`).
    const FICLONE: libc::Ioctl = 0x4004_9409;

    let src_file = fs::File::open(src_path).map_err(io_err(src_path))?;
    let dst_file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst_path)
        .map_err(io_err(dst_path))?;

    // SAFETY: Both file descriptors are valid, open regular files owned by `src_file` and `dst_file`.
    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
    if rc == 0 {
        return Ok(true);
    }

    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(
            libc::EOPNOTSUPP
                | libc::EXDEV
                | libc::EINVAL
                | libc::ENOSYS
                | libc::ENOTTY
                | libc::EPERM
        )
    ) {
        return Ok(false);
    }
    Err(io_err(dst_path)(err))
}

/// Computes a deterministic SHA-256 hex fingerprint over `dir` using only `lstat` metadata
/// (never follows symlinks, never opens regular files, and excludes `atime`).
pub(crate) fn fingerprint_dir_lstat(dir: &Path) -> Result<String> {
    let root_meta = fs::symlink_metadata(dir).map_err(io_err(dir))?;
    if !root_meta.file_type().is_dir() {
        return Err(DaypackError::InvalidConfig(format!(
            "layer path is not a directory: {}",
            dir.display()
        )));
    }
    let mut hasher = Sha256::new();
    feed_lstat_entry(&mut hasher, b"D", b"", &root_meta);
    fingerprint_dir_recursive(dir, Path::new(""), &mut hasher)?;
    Ok(hex_encode(&hasher.finalize()))
}

fn fingerprint_dir_recursive(root: &Path, rel: &Path, hasher: &mut Sha256) -> Result<()> {
    let current = if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    for entry in sorted_dir_entries_if_exists(&current)? {
        let entry_rel = rel.join(entry.file_name());
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path).map_err(io_err(&entry_path))?;
        let ft = meta.file_type();
        let rel_bytes = entry_rel.as_os_str().as_bytes();

        if ft.is_symlink() {
            feed_lstat_entry(hasher, b"L", rel_bytes, &meta);
            let target = fs::read_link(&entry_path).map_err(io_err(&entry_path))?;
            feed_bytes(hasher, target.as_os_str().as_bytes());
        } else if ft.is_dir() {
            feed_lstat_entry(hasher, b"D", rel_bytes, &meta);
            fingerprint_dir_recursive(root, &entry_rel, hasher)?;
        } else if ft.is_file() {
            feed_lstat_entry(hasher, b"F", rel_bytes, &meta);
        } else {
            return Err(DaypackError::InvalidConfig(format!(
                "unsupported special file in layer directory: {}",
                entry_path.display()
            )));
        }
    }
    Ok(())
}

fn feed_lstat_entry(hasher: &mut Sha256, tag: &[u8; 1], rel_bytes: &[u8], meta: &fs::Metadata) {
    hasher.update(tag);
    feed_bytes(hasher, rel_bytes);
    hasher.update(meta.size().to_le_bytes());
    hasher.update(meta.mode().to_le_bytes());
    hasher.update(meta.mtime().to_le_bytes());
    hasher.update(meta.mtime_nsec().to_le_bytes());
    hasher.update(meta.ctime().to_le_bytes());
    hasher.update(meta.ctime_nsec().to_le_bytes());
    hasher.update(meta.ino().to_le_bytes());
}

fn feed_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::fs::PermissionsExt;
    use std::thread;
    use std::time::Duration;

    static FSUTIL_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(tag: &str) -> Self {
            let id = FSUTIL_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "daypack-fsutil-unit-{tag}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = remove_dir_all_writable(&self.0);
        }
    }

    fn create_fifo(path: &Path) {
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) };
        assert_eq!(rc, 0, "mkfifo failed: {}", io::Error::last_os_error());
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn clone_dir_cow_preserves_tree_modes_symlinks_and_isolates_mutations() {
        let tmp = TestTempDir::new("clone-cow");
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");

        let bin_dir = src.join("bin");
        let ro_dir = src.join("ro");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&ro_dir).unwrap();

        let script = bin_dir.join("tool");
        fs::write(&script, b"#!/bin/sh\necho ok\n").unwrap();
        set_mode(&script, 0o755);

        let ro_file = ro_dir.join("locked.txt");
        fs::write(&ro_file, b"immutable-content").unwrap();
        set_mode(&ro_file, 0o444);
        set_mode(&ro_dir, 0o555);

        let data_file = src.join("data.txt");
        fs::write(&data_file, b"original-data").unwrap();
        set_mode(&data_file, 0o640);

        std::os::unix::fs::symlink("bin/tool", src.join("tool-link")).unwrap();
        std::os::unix::fs::symlink("does/not/exist", src.join("dangling-link")).unwrap();

        let outcome = clone_dir_cow(&src, &dst).unwrap();
        assert!(matches!(
            outcome,
            CloneOutcome::Reflinked | CloneOutcome::Copied
        ));

        assert_eq!(
            fs::read(dst.join("bin/tool")).unwrap(),
            b"#!/bin/sh\necho ok\n"
        );
        assert_eq!(
            fs::symlink_metadata(dst.join("bin/tool"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            fs::read(dst.join("ro/locked.txt")).unwrap(),
            b"immutable-content"
        );
        assert_eq!(
            fs::symlink_metadata(dst.join("ro/locked.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o444
        );
        assert_eq!(
            fs::symlink_metadata(dst.join("ro"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(dst.join("data.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o640
        );
        assert_eq!(
            fs::read_link(dst.join("tool-link")).unwrap(),
            PathBuf::from("bin/tool")
        );
        assert_eq!(
            fs::read_link(dst.join("dangling-link")).unwrap(),
            PathBuf::from("does/not/exist")
        );

        // Mutations in `dst` must never affect `src`.
        fs::write(dst.join("data.txt"), b"mutated-data").unwrap();
        fs::write(dst.join("extra.txt"), b"only-in-dst").unwrap();
        assert_eq!(fs::read(src.join("data.txt")).unwrap(), b"original-data");
        assert!(!src.join("extra.txt").exists());
    }

    // macOS `libc::clonefile` is whole-dir atomic; special-file rejection is enforced by
    // `Store::hash_directory` and `fingerprint_dir_lstat` on all platforms.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn clone_dir_cow_rejects_special_file() {
        let tmp = TestTempDir::new("clone-fifo");
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        create_fifo(&src.join("pipe"));

        let err = clone_dir_cow(&src, &dst).unwrap_err();
        assert!(
            matches!(err, DaypackError::InvalidConfig(ref msg) if msg.contains("special file")),
            "expected InvalidConfig for FIFO, got {err:?}"
        );
    }

    #[test]
    fn fingerprint_dir_lstat_deterministic_and_ignores_atime() {
        let tmp = TestTempDir::new("fp-atime");
        let dir = tmp.path().join("layer");
        fs::create_dir_all(dir.join("sub")).unwrap();
        let file = dir.join("sub/file.txt");
        fs::write(&file, b"hello world").unwrap();
        std::os::unix::fs::symlink("sub/file.txt", dir.join("link")).unwrap();

        let fp1 = fingerprint_dir_lstat(&dir).unwrap();
        assert_eq!(fp1.len(), 64);

        // Reading the file may update `atime` only; fingerprint must remain identical.
        thread::sleep(Duration::from_millis(15));
        assert_eq!(fs::read(&file).unwrap(), b"hello world");
        let fp2 = fingerprint_dir_lstat(&dir).unwrap();
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn fingerprint_dir_lstat_detects_content_add_delete_symlink_and_chmod() {
        let tmp = TestTempDir::new("fp-tamper");
        let dir = tmp.path().join("layer");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.txt");
        fs::write(&file, b"alpha").unwrap();
        set_mode(&file, 0o644);
        let link = dir.join("lnk");
        std::os::unix::fs::symlink("target-a", &link).unwrap();

        let fp_initial = fingerprint_dir_lstat(&dir).unwrap();

        // Content edit (same length, updates mtime/ctime).
        thread::sleep(Duration::from_millis(15));
        fs::write(&file, b"ALPHA").unwrap();
        let fp_edited = fingerprint_dir_lstat(&dir).unwrap();
        assert_ne!(
            fp_initial, fp_edited,
            "content edit must change fingerprint"
        );

        // File addition.
        thread::sleep(Duration::from_millis(15));
        let added = dir.join("b.txt");
        fs::write(&added, b"beta").unwrap();
        let fp_added = fingerprint_dir_lstat(&dir).unwrap();
        assert_ne!(fp_edited, fp_added, "file add must change fingerprint");

        // File deletion.
        thread::sleep(Duration::from_millis(15));
        fs::remove_file(&added).unwrap();
        let fp_deleted = fingerprint_dir_lstat(&dir).unwrap();
        assert_ne!(fp_added, fp_deleted, "file delete must change fingerprint");
        assert_ne!(
            fp_edited, fp_deleted,
            "add+delete must change directory metadata fingerprint"
        );

        // Symlink target change.
        thread::sleep(Duration::from_millis(15));
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("target-b", &link).unwrap();
        let fp_symlink = fingerprint_dir_lstat(&dir).unwrap();
        assert_ne!(
            fp_deleted, fp_symlink,
            "symlink target change must change fingerprint"
        );

        // File chmod.
        thread::sleep(Duration::from_millis(15));
        set_mode(&file, 0o755);
        let fp_chmod = fingerprint_dir_lstat(&dir).unwrap();
        assert_ne!(fp_symlink, fp_chmod, "file chmod must change fingerprint");

        // Root directory chmod.
        thread::sleep(Duration::from_millis(15));
        set_mode(&dir, 0o750);
        let fp_root_chmod = fingerprint_dir_lstat(&dir).unwrap();
        assert_ne!(
            fp_chmod, fp_root_chmod,
            "root directory chmod must change fingerprint"
        );
    }

    #[test]
    fn fingerprint_dir_lstat_rejects_special_file_and_invalid_root() {
        let tmp = TestTempDir::new("fp-errors");
        let missing = tmp.path().join("missing");
        assert!(matches!(
            fingerprint_dir_lstat(&missing).unwrap_err(),
            DaypackError::Io { .. }
        ));

        let regular = tmp.path().join("regular.txt");
        fs::write(&regular, b"not-a-dir").unwrap();
        assert!(matches!(
            fingerprint_dir_lstat(&regular).unwrap_err(),
            DaypackError::InvalidConfig(_)
        ));

        let dir = tmp.path().join("with-fifo");
        fs::create_dir_all(&dir).unwrap();
        create_fifo(&dir.join("pipe"));
        let err = fingerprint_dir_lstat(&dir).unwrap_err();
        assert!(
            matches!(err, DaypackError::InvalidConfig(ref msg) if msg.contains("special file")),
            "expected InvalidConfig for FIFO, got {err:?}"
        );
    }

    #[test]
    fn move_dir_staged_handles_readonly_root_dir() {
        let tmp = TestTempDir::new("move-ro-root");
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("file.txt"), b"hello-ro").unwrap();
        set_mode(&src, 0o555);

        move_dir_staged(&src, &dst).unwrap();
        assert!(!src.exists());
        assert_eq!(fs::read(dst.join("file.txt")).unwrap(), b"hello-ro");
        assert_eq!(
            fs::symlink_metadata(&dst).unwrap().permissions().mode() & 0o7777,
            0o555
        );
    }

    #[test]
    fn clone_dir_cow_preserves_file_mtime_including_readonly() {
        let tmp = TestTempDir::new("clone-mtime");
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        let ro_file = src.join("ro.txt");
        fs::write(&ro_file, b"immutable").unwrap();
        let old_mtime = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        fs::File::options()
            .write(true)
            .open(&ro_file)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();
        set_mode(&ro_file, 0o444);

        clone_dir_cow(&src, &dst).unwrap();
        let dst_ro = dst.join("ro.txt");
        assert_eq!(
            fs::symlink_metadata(&dst_ro).unwrap().permissions().mode() & 0o7777,
            0o444
        );
        assert_eq!(
            fs::symlink_metadata(&dst_ro).unwrap().modified().unwrap(),
            old_mtime
        );
    }

    #[test]
    fn has_layer_sboms_rejects_symlink_sbom() {
        let tmp = TestTempDir::new("has-sbom-sym");
        let bp_dir = tmp.path().join("bp");
        let secret = tmp.path().join("secret");
        fs::create_dir_all(&bp_dir).unwrap();
        fs::write(&secret, b"secret").unwrap();
        std::os::unix::fs::symlink(&secret, bp_dir.join("tool.sbom.cdx.json")).unwrap();

        let err = has_layer_sboms(&bp_dir, "tool").unwrap_err();
        assert!(matches!(err, DaypackError::InvalidConfig(_)));
    }

    #[test]
    fn validate_single_component_rejects_trailing_separators_and_reserved() {
        assert!(validate_layer_name("tool-rust").is_ok());
        for bad in [
            "", ".", "..", "foo/", "foo/.", "store/", "launch/", "build/", "/abs", "a/b",
        ] {
            assert!(
                matches!(
                    validate_layer_name(bad),
                    Err(DaypackError::InvalidConfig(_))
                ),
                "expected InvalidConfig for `{bad}`"
            );
        }
    }

    #[test]
    fn atomic_write_refuses_planted_temp_symlink() {
        let tmp = TestTempDir::new("atomic-sym");
        let dir = tmp.path().join("dir");
        fs::create_dir_all(&dir).unwrap();
        let victim = tmp.path().join("victim");
        fs::write(&victim, b"original").unwrap();

        let target = dir.join("analyzed.toml");
        // Pre-plant symlinks for the next several sequence numbers for this PID.
        let base_seq = ATOMIC_TMP_SEQ.load(Ordering::Relaxed);
        let pid = std::process::id();
        for seq in base_seq..base_seq + 8 {
            let planted = dir.join(format!(".analyzed.toml.tmp.{pid}.{seq}"));
            std::os::unix::fs::symlink(&victim, &planted).unwrap();
        }

        let err = atomic_write(&target, b"pwned").unwrap_err();
        assert!(matches!(err, DaypackError::Io { .. }));
        assert_eq!(
            fs::read(&victim).unwrap(),
            b"original",
            "planted symlink target must never be overwritten"
        );
        assert!(!target.exists());
    }

    mod proptests {
        use super::*;
        use crate::store::Store;
        use proptest::prelude::*;

        #[derive(Debug, Clone)]
        struct FileSpec {
            rel: String,
            bytes: Vec<u8>,
            mode: u32,
        }

        #[derive(Debug, Clone)]
        struct SymlinkSpec {
            rel: String,
            target: String,
        }

        fn arb_mode() -> impl Strategy<Value = u32> {
            prop_oneof![Just(0o644u32), Just(0o755u32), Just(0o600u32)]
        }

        fn arb_file_specs(min: usize, max: usize) -> impl Strategy<Value = Vec<FileSpec>> {
            prop::collection::vec(
                (
                    0u8..3,
                    prop::collection::vec(any::<u8>(), 0..64),
                    arb_mode(),
                ),
                min..max,
            )
            .prop_map(|items| {
                items
                    .into_iter()
                    .enumerate()
                    .map(|(i, (depth, bytes, mode))| {
                        let rel = match depth {
                            0 => format!("f{i}.bin"),
                            1 => format!("sub/f{i}.bin"),
                            _ => format!("sub/deep/f{i}.bin"),
                        };
                        FileSpec { rel, bytes, mode }
                    })
                    .collect()
            })
        }

        fn arb_symlink_specs(min: usize, max: usize) -> impl Strategy<Value = Vec<SymlinkSpec>> {
            prop::collection::vec("[a-z0-9/_-]{1,12}", min..max).prop_map(|targets| {
                targets
                    .into_iter()
                    .enumerate()
                    .map(|(i, target)| SymlinkSpec {
                        rel: format!("links/l{i}"),
                        target,
                    })
                    .collect()
            })
        }

        fn materialize_tree(root: &Path, files: &[FileSpec], links: &[SymlinkSpec]) {
            fs::create_dir_all(root).unwrap();
            for file in files {
                let path = root.join(&file.rel);
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).unwrap();
                }
                fs::write(&path, &file.bytes).unwrap();
                set_mode(&path, file.mode);
            }
            for link in links {
                let path = root.join(&link.rel);
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).unwrap();
                }
                std::os::unix::fs::symlink(&link.target, &path).unwrap();
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(32))]

            #[test]
            fn prop_clone_dir_cow_preserves_store_hash_directory(
                files in arb_file_specs(0, 6),
                links in arb_symlink_specs(0, 4),
            ) {
                let tmp = TestTempDir::new("prop-clone");
                let src = tmp.path().join("src");
                let dst = tmp.path().join("dst");
                materialize_tree(&src, &files, &links);

                let outcome = clone_dir_cow(&src, &dst).unwrap();
                prop_assert!(matches!(outcome, CloneOutcome::Reflinked | CloneOutcome::Copied));
                prop_assert_eq!(
                    Store::hash_directory(&src).unwrap(),
                    Store::hash_directory(&dst).unwrap()
                );
            }

            #[test]
            fn prop_fingerprint_dir_lstat_deterministic_and_mutation_sensitive(
                files in arb_file_specs(1, 5),
                links in arb_symlink_specs(1, 3),
            ) {
                let tmp = TestTempDir::new("prop-fp");
                let dir = tmp.path().join("layer");
                materialize_tree(&dir, &files, &links);

                let fp0 = fingerprint_dir_lstat(&dir).unwrap();
                prop_assert_eq!(&fp0, &fingerprint_dir_lstat(&dir).unwrap());

                // 1. Content mutation (append byte -> size always changes).
                let first_file = dir.join(&files[0].rel);
                let mut mutated_bytes = files[0].bytes.clone();
                mutated_bytes.push(b'!');
                fs::write(&first_file, &mutated_bytes).unwrap();
                let fp_content = fingerprint_dir_lstat(&dir).unwrap();
                prop_assert_ne!(&fp0, &fp_content);

                // 2. Mode change (always pick a different safe mode).
                let next_mode = if files[0].mode == 0o755 { 0o644 } else { 0o755 };
                set_mode(&first_file, next_mode);
                let fp_chmod = fingerprint_dir_lstat(&dir).unwrap();
                prop_assert_ne!(&fp_content, &fp_chmod);

                // 3. Symlink target change.
                let first_link = dir.join(&links[0].rel);
                fs::remove_file(&first_link).unwrap();
                std::os::unix::fs::symlink(format!("{}-alt", links[0].target), &first_link).unwrap();
                let fp_link = fingerprint_dir_lstat(&dir).unwrap();
                prop_assert_ne!(&fp_chmod, &fp_link);

                // 4. Add file.
                let probe = dir.join("added_probe.txt");
                fs::write(&probe, b"probe").unwrap();
                let fp_add = fingerprint_dir_lstat(&dir).unwrap();
                prop_assert_ne!(&fp_link, &fp_add);

                // 5. Delete file.
                fs::remove_file(&probe).unwrap();
                let fp_del = fingerprint_dir_lstat(&dir).unwrap();
                prop_assert_ne!(&fp_add, &fp_del);
            }
        }
    }
}
