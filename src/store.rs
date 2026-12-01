use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cnb::LayerToml;
use crate::error::{DaypackError, Result};
use crate::fsutil;

/// Sharing strategy for opt-in `[metadata] daypack_share = true` layers.
///
/// Defaults to [`ShareMode::Bind`] (near-zero export latency and universal runtime support).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ShareMode {
    /// Never write to or read from `shared/`; all layers remain project-local.
    Off,
    /// Share immutable directories via read-only bind mounts (`shared/.../content/`). *(Default)*
    #[default]
    Bind,
    /// Share 1-layer `FROM scratch` OCI images via `--mount type=image,ro` (`localhost/cnb-layer/<sha>`).
    Image,
}

impl fmt::Display for ShareMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShareMode::Off => f.write_str("off"),
            ShareMode::Bind => f.write_str("bind"),
            ShareMode::Image => f.write_str("image"),
        }
    }
}

/// Storage backing for an active `launch = true` layer recorded in `manifest.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum LayerBacking {
    /// Project-local directory (either `projects/<hash>/exported/<bp>/<layer>` or `projects/<hash>/layers/<bp>/<layer>`).
    Local {
        /// Absolute host directory path.
        path: PathBuf,
    },
    /// Shared immutable directory under `shared/<bp>/<layer>/<sha>/content/`.
    Bind {
        /// Content SHA-256 hex digest.
        digest: String,
        /// Absolute host directory path to `content/`.
        path: PathBuf,
    },
    /// Shared 1-layer OCI image in Podman local storage.
    Image {
        /// Content SHA-256 hex digest.
        digest: String,
        /// Local OCI image reference (e.g. `localhost/cnb-layer/<sha256>`).
        reference: String,
    },
}

/// A single active `launch = true` layer entry in `manifest.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchLayerMount {
    /// Escaped CNB buildpack ID (e.g. `"hone_toy-jq"`).
    pub buildpack: String,
    /// Layer name (e.g. `"jq"`).
    pub layer: String,
    /// Backing storage mounted read-only at `/layers/<buildpack>/<layer>`.
    pub backing: LayerBacking,
}

/// Resolved output of `daypack build` stored at `projects/<hash>/manifest.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectManifest {
    /// Resolved container image to run in `shell`/`exec`.
    pub image: String,
    /// Share mode used during the build that produced this manifest.
    pub share_mode: ShareMode,
    /// Canonical workspace directory this project belongs to.
    pub workspace: PathBuf,
    /// All active `launch = true` layers to mount read-only into `launch`.
    #[serde(default)]
    pub layers: Vec<LaunchLayerMount>,
}

/// A discovered shared layer under `shared/<escaped-bp>/<layer>/<sha>/`.
#[derive(Debug, Clone, PartialEq)]
pub struct SharedLayer {
    /// Escaped buildpack ID.
    pub buildpack: String,
    /// Layer name.
    pub layer: String,
    /// Content SHA-256 hex digest.
    pub digest: String,
    /// Verbatim CNB `layer.toml` stored alongside the artifact.
    pub layer_toml: LayerToml,
    /// Backing artifact matching the requested [`ShareMode`].
    pub backing: LayerBacking,
}

/// Resolved host filesystem paths for a single project under `data_dir/projects/<hash>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectPaths {
    /// Deterministic hash string for the canonical workspace path.
    pub hash: String,
    /// Root state directory (`projects/<hash>/`).
    pub root: PathBuf,
    /// Build-time `/layers` directory (`projects/<hash>/layers/`).
    pub layers_dir: PathBuf,
    /// Project-local exported `build=false,cache=false,launch=true` layers and metadata (`projects/<hash>/exported/`).
    pub exported_dir: PathBuf,
    /// Isolated per-project `$HOME` (`projects/<hash>/home/`).
    pub home_dir: PathBuf,
    /// Resolved build manifest path (`projects/<hash>/manifest.toml`).
    pub manifest_path: PathBuf,
}

impl ProjectPaths {
    /// Path to the per-project `<layer>.toml` persisted alongside exported/reused launch layers.
    pub fn exported_layer_toml_path(&self, escaped_bp: &str, layer: &str) -> PathBuf {
        self.exported_dir
            .join(escaped_bp)
            .join(format!("{layer}.toml"))
    }

    /// Directory holding per-project exported `<layer>.toml` and `<layer>.sbom.*` files for `escaped_bp`.
    pub fn exported_bp_dir(&self, escaped_bp: &str) -> PathBuf {
        self.exported_dir.join(escaped_bp)
    }

    /// Path to the advisory flock file guarding concurrent operations on this project.
    pub fn lock_path(&self) -> PathBuf {
        self.root.join(".lock")
    }
}

/// RAII advisory file lock guard on `projects/<hash>/.lock`.
///
/// Releases the lock automatically when dropped.
#[derive(Debug)]
pub struct ProjectLock {
    _file: File,
}

/// Host filesystem store managing `projects/<hash>/` and immutable `shared/<bp>/<layer>/<sha>/`.
#[derive(Debug, Clone)]
pub struct Store {
    /// Root daypack data directory (defaults to `$XDG_DATA_HOME/daypack` or `~/.local/share/daypack`).
    data_dir: PathBuf,
}

impl Store {
    /// Resolves the default XDG data directory (`DAYPACK_DATA_DIR` > `$XDG_DATA_HOME/daypack` > `~/.local/share/daypack`).
    pub fn default_data_dir() -> Result<PathBuf> {
        if let Ok(explicit) = std::env::var("DAYPACK_DATA_DIR")
            && !explicit.is_empty()
        {
            return Ok(PathBuf::from(explicit));
        }
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return Ok(PathBuf::from(xdg).join("daypack"));
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return Ok(PathBuf::from(home).join(".local/share/daypack"));
        }
        Err(DaypackError::InvalidConfig(
            "cannot resolve daypack data directory: set DAYPACK_DATA_DIR, XDG_DATA_HOME, or HOME"
                .to_string(),
        ))
    }

    /// Creates a [`Store`] rooted at `data_dir`.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }

    /// Returns the store's root data directory.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Computes deterministic [`ProjectPaths`] for `workspace` (canonicalizing `workspace` first).
    pub fn project_paths(&self, workspace: &Path) -> Result<ProjectPaths> {
        let canonical = fs::canonicalize(workspace).map_err(fsutil::io_err(workspace))?;
        let digest = sha256_hex(canonical.to_string_lossy().as_bytes());
        let hash = digest[..16].to_string();
        let root = self.data_dir.join("projects").join(&hash);
        Ok(ProjectPaths {
            hash,
            layers_dir: root.join("layers"),
            exported_dir: root.join("exported"),
            home_dir: root.join("home"),
            manifest_path: root.join("manifest.toml"),
            root,
        })
    }

    /// Acquires an exclusive advisory lock on `projects/<hash>/.lock` (for `build` and `clean`).
    pub fn lock_project_exclusive(&self, project: &ProjectPaths) -> Result<ProjectLock> {
        let file = open_lock_file(project)?;
        file.lock().map_err(fsutil::io_err(project.lock_path()))?;
        Ok(ProjectLock { _file: file })
    }

    /// Acquires a shared advisory lock on `projects/<hash>/.lock` (for `shell`, `exec`, and `inspect`).
    pub fn lock_project_shared(&self, project: &ProjectPaths) -> Result<ProjectLock> {
        let file = open_lock_file(project)?;
        file.lock_shared()
            .map_err(fsutil::io_err(project.lock_path()))?;
        Ok(ProjectLock { _file: file })
    }

    /// Ensures `layers/`, `exported/`, and `home/` exist for `project`.
    pub fn ensure_project_dirs(&self, project: &ProjectPaths) -> Result<()> {
        for dir in [
            &project.layers_dir,
            &project.exported_dir,
            &project.home_dir,
        ] {
            fs::create_dir_all(dir).map_err(fsutil::io_err(dir))?;
        }
        Ok(())
    }

    /// Reads `manifest.toml` for `project`, returning `Ok(None)` if it does not exist.
    pub fn load_manifest(&self, project: &ProjectPaths) -> Result<Option<ProjectManifest>> {
        if !project.manifest_path.exists() {
            return Ok(None);
        }
        Ok(Some(fsutil::read_toml(&project.manifest_path)?))
    }

    /// Atomically writes `manifest.toml` for `project`.
    pub fn save_manifest(&self, project: &ProjectPaths, manifest: &ProjectManifest) -> Result<()> {
        fsutil::write_toml_atomic(&project.manifest_path, manifest)
    }

    /// Computes a deterministic SHA-256 hex digest over all files, relative paths, symlinks, and executable bits in `dir`.
    pub fn hash_directory(dir: &Path) -> Result<String> {
        let mut hasher = Sha256::new();
        hash_dir_recursive(dir, Path::new(""), &mut hasher)?;
        Ok(hex_encode(&hasher.finalize()))
    }

    /// Computes a deterministic SHA-256 hex digest covering both `dir` contents and `layer_toml`
    /// metadata (minus `[types]`), preventing collisions when identical layer bytes carry distinct metadata.
    pub fn hash_layer(dir: &Path, layer_toml: &LayerToml) -> Result<String> {
        let mut hasher = Sha256::new();
        hash_dir_recursive(dir, Path::new(""), &mut hasher)?;
        let meta_rendered =
            toml::to_string(&layer_toml.without_types()).map_err(|err| DaypackError::Toml {
                context: format!("layer metadata for {}", dir.display()),
                detail: err.to_string(),
            })?;
        hasher.update(b"M\0");
        hasher.update((meta_rendered.len() as u64).to_le_bytes());
        hasher.update(meta_rendered.as_bytes());
        hasher.update(b"\0");
        Ok(hex_encode(&hasher.finalize()))
    }

    /// Scans `shared/<escaped-bp>/*/*/layer.toml` for entries that have a valid artifact for `share_mode`,
    /// ordered most recently written first (tie-broken by digest descending).
    pub fn list_shared_layers(
        &self,
        escaped_bp: &str,
        share_mode: ShareMode,
    ) -> Result<Vec<SharedLayer>> {
        if share_mode == ShareMode::Off {
            return Ok(Vec::new());
        }

        let bp_shared = self.data_dir.join("shared").join(escaped_bp);
        if !bp_shared.is_dir() {
            return Ok(Vec::new());
        }

        let mut ranked: Vec<(SystemTime, SharedLayer)> = Vec::new();
        for layer_entry in fsutil::sorted_dir_entries_if_exists(&bp_shared)? {
            if !layer_entry.path().is_dir() {
                continue;
            }
            let layer_name = layer_entry.file_name().to_string_lossy().to_string();
            for digest_entry in fsutil::sorted_dir_entries_if_exists(&layer_entry.path())? {
                if !digest_entry.path().is_dir() {
                    continue;
                }
                let digest = digest_entry.file_name().to_string_lossy().to_string();
                let entry_dir = digest_entry.path();
                let layer_toml_path = entry_dir.join("layer.toml");
                if !layer_toml_path.is_file() {
                    continue;
                }

                let backing = match share_mode {
                    ShareMode::Off => unreachable!(),
                    ShareMode::Bind => {
                        let content_dir = entry_dir.join("content");
                        if !content_dir.is_dir() {
                            continue;
                        }
                        LayerBacking::Bind {
                            digest: digest.clone(),
                            path: content_dir,
                        }
                    }
                    ShareMode::Image => {
                        let ref_path = entry_dir.join("image.ref");
                        if !ref_path.is_file() {
                            continue;
                        }
                        let reference = fs::read_to_string(&ref_path)
                            .map_err(fsutil::io_err(&ref_path))?
                            .trim()
                            .to_string();
                        if reference.is_empty() {
                            continue;
                        }
                        LayerBacking::Image {
                            digest: digest.clone(),
                            reference,
                        }
                    }
                };

                let layer_toml: LayerToml = fsutil::read_toml(&layer_toml_path)?;
                let mtime = fs::metadata(&layer_toml_path)
                    .and_then(|m| m.modified())
                    .map_err(fsutil::io_err(&layer_toml_path))?;

                ranked.push((
                    mtime,
                    SharedLayer {
                        buildpack: escaped_bp.to_string(),
                        layer: layer_name.clone(),
                        digest,
                        layer_toml,
                        backing,
                    },
                ));
            }
        }

        // Most recently written first, breaking ties deterministically by digest descending.
        ranked.sort_by(|(t1, c1), (t2, c2)| t2.cmp(t1).then_with(|| c2.digest.cmp(&c1.digest)));
        Ok(ranked.into_iter().map(|(_, c)| c).collect())
    }

    /// Scans all buildpacks under `shared/` for entries matching `share_mode`,
    /// preserving per-buildpack recency ordering.
    pub fn list_all_shared_layers(&self, share_mode: ShareMode) -> Result<Vec<SharedLayer>> {
        if share_mode == ShareMode::Off {
            return Ok(Vec::new());
        }

        let shared_root = self.data_dir.join("shared");
        if !shared_root.is_dir() {
            return Ok(Vec::new());
        }

        let mut all = Vec::new();
        for bp_entry in fsutil::sorted_dir_entries_if_exists(&shared_root)? {
            if !bp_entry.path().is_dir() {
                continue;
            }
            let escaped_bp = bp_entry.file_name().to_string_lossy().to_string();
            all.extend(self.list_shared_layers(&escaped_bp, share_mode)?);
        }
        Ok(all)
    }

    /// Promotes `src_layer_dir` into `shared/<escaped-bp>/<layer>/<digest>/content/` (write-once/immutable) and writes `layer.toml`.
    pub fn store_shared_bind(
        &self,
        escaped_bp: &str,
        layer: &str,
        digest: &str,
        src_layer_dir: &Path,
        layer_toml: &LayerToml,
    ) -> Result<LayerBacking> {
        let entry_dir = self.shared_entry_dir(escaped_bp, layer, digest);
        let content_dir = entry_dir.join("content");
        let layer_toml_path = entry_dir.join("layer.toml");

        fs::create_dir_all(&entry_dir).map_err(fsutil::io_err(&entry_dir))?;

        if content_dir.exists() {
            // Immutable write-once: discard duplicate source dir without touching content/.
            if src_layer_dir.exists() {
                fs::remove_dir_all(src_layer_dir).map_err(fsutil::io_err(src_layer_dir))?;
            }
        } else {
            // Stage into a unique sibling dir on the target filesystem so neither crashes
            // nor concurrent builds can expose a half-copied `content/` directory.
            let stage_dir = fsutil::unique_sibling_stage_dir(&entry_dir, "content");
            fsutil::move_dir_staged(src_layer_dir, &stage_dir)?;
            if let Err(err) = fs::rename(&stage_dir, &content_dir) {
                let _ = fs::remove_dir_all(&stage_dir);
                // If another concurrent build won the race, `content_dir` now exists intact.
                if !content_dir.is_dir() {
                    return Err(fsutil::io_err(&content_dir)(err));
                }
            }
        }

        if !layer_toml_path.exists() {
            fsutil::write_toml_atomic(&layer_toml_path, layer_toml)?;
        }

        Ok(LayerBacking::Bind {
            digest: digest.to_string(),
            path: content_dir,
        })
    }

    /// Records `image.ref` and `layer.toml` under `shared/<escaped-bp>/<layer>/<digest>/` after image creation.
    pub fn record_shared_image(
        &self,
        escaped_bp: &str,
        layer: &str,
        digest: &str,
        image_ref: &str,
        layer_toml: &LayerToml,
    ) -> Result<LayerBacking> {
        let entry_dir = self.shared_entry_dir(escaped_bp, layer, digest);
        fs::create_dir_all(&entry_dir).map_err(fsutil::io_err(&entry_dir))?;

        let ref_path = entry_dir.join("image.ref");
        if !ref_path.exists() {
            fsutil::atomic_write(&ref_path, format!("{image_ref}\n").as_bytes())?;
        }

        let layer_toml_path = entry_dir.join("layer.toml");
        if !layer_toml_path.exists() {
            fsutil::write_toml_atomic(&layer_toml_path, layer_toml)?;
        }

        Ok(LayerBacking::Image {
            digest: digest.to_string(),
            reference: image_ref.to_string(),
        })
    }

    /// Moves `src_layer_dir` into `projects/<hash>/exported/<escaped-bp>/<layer>`, swapping out
    /// any prior export via a sibling backup rename to avoid leaving `dst` absent on crash.
    pub fn store_local_exported(
        &self,
        project: &ProjectPaths,
        escaped_bp: &str,
        layer: &str,
        src_layer_dir: &Path,
    ) -> Result<LayerBacking> {
        let bp_dir = project.exported_bp_dir(escaped_bp);
        fs::create_dir_all(&bp_dir).map_err(fsutil::io_err(&bp_dir))?;
        let dst = bp_dir.join(layer);
        let stage_dir = fsutil::unique_sibling_stage_dir(&bp_dir, layer);
        fsutil::move_dir_staged(src_layer_dir, &stage_dir)?;

        let backup = if dst.exists() {
            let old = fsutil::unique_sibling_stage_dir(&bp_dir, &format!("{layer}.old"));
            fs::rename(&dst, &old).map_err(fsutil::io_err(&old))?;
            Some(old)
        } else {
            None
        };

        if let Err(err) = fs::rename(&stage_dir, &dst) {
            if let Some(old) = backup {
                let _ = fs::rename(&old, &dst);
            }
            return Err(fsutil::io_err(&dst)(err));
        }

        if let Some(old) = backup {
            let _ = fs::remove_dir_all(&old);
        }

        Ok(LayerBacking::Local { path: dst })
    }

    /// Removes project state for `workspace`, preserving `/workspace` and `shared/`.
    /// When `include_home` is `false`, `projects/<hash>/home/` is preserved.
    pub fn clean_project(&self, workspace: &Path, include_home: bool) -> Result<ProjectPaths> {
        let project = self.project_paths(workspace)?;
        if include_home {
            if project.root.exists() {
                fs::remove_dir_all(&project.root).map_err(fsutil::io_err(&project.root))?;
            }
        } else {
            for dir in [&project.layers_dir, &project.exported_dir] {
                if dir.exists() {
                    fs::remove_dir_all(dir).map_err(fsutil::io_err(dir))?;
                }
            }
            if project.manifest_path.exists() {
                fs::remove_file(&project.manifest_path)
                    .map_err(fsutil::io_err(&project.manifest_path))?;
            }
        }
        Ok(project)
    }

    pub(crate) fn shared_layer_toml_path(
        &self,
        escaped_bp: &str,
        layer: &str,
        digest: &str,
    ) -> PathBuf {
        self.shared_entry_dir(escaped_bp, layer, digest)
            .join("layer.toml")
    }

    pub(crate) fn shared_sboms_dir(&self, escaped_bp: &str, layer: &str, digest: &str) -> PathBuf {
        self.shared_entry_dir(escaped_bp, layer, digest)
            .join("sboms")
    }

    fn shared_entry_dir(&self, escaped_bp: &str, layer: &str, digest: &str) -> PathBuf {
        self.data_dir
            .join("shared")
            .join(escaped_bp)
            .join(layer)
            .join(digest)
    }
}

fn open_lock_file(project: &ProjectPaths) -> Result<File> {
    fs::create_dir_all(&project.root).map_err(fsutil::io_err(&project.root))?;
    let lock_path = project.lock_path();
    OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(fsutil::io_err(&lock_path))
}

// Feeds a canonical description of every directory, symlink, and file (sorted by relative path,
// including executable bit, byte length, and streamed 64 KiB content chunks) into `hasher`.
fn hash_dir_recursive(root: &Path, rel: &Path, hasher: &mut Sha256) -> Result<()> {
    let current = if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    for entry in fsutil::sorted_dir_entries_if_exists(&current)? {
        let name = entry.file_name();
        let entry_rel = rel.join(&name);
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path).map_err(fsutil::io_err(&entry_path))?;
        let rel_str = entry_rel.to_string_lossy();
        let file_type = meta.file_type();

        if file_type.is_symlink() {
            let target = fs::read_link(&entry_path).map_err(fsutil::io_err(&entry_path))?;
            hasher.update(b"L\0");
            hasher.update(rel_str.as_bytes());
            hasher.update(b"\0");
            hasher.update(target.to_string_lossy().as_bytes());
            hasher.update(b"\0");
        } else if file_type.is_dir() {
            hasher.update(b"D\0");
            hasher.update(rel_str.as_bytes());
            hasher.update(b"\0");
            hash_dir_recursive(root, &entry_rel, hasher)?;
        } else if file_type.is_file() {
            let exec_bit = u8::from((meta.permissions().mode() & 0o111) != 0);
            hasher.update(b"F\0");
            hasher.update(rel_str.as_bytes());
            hasher.update([0, exec_bit, 0]);
            hasher.update(meta.len().to_le_bytes());
            let mut file = File::open(&entry_path).map_err(fsutil::io_err(&entry_path))?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf).map_err(fsutil::io_err(&entry_path))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            hasher.update(b"\0");
        }
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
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
    use std::sync::atomic::{AtomicU64, Ordering};

    static STORE_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(tag: &str) -> Self {
            let id = STORE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "daypack-store-unit-{tag}-{}-{id}",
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
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn hash_directory_is_deterministic_and_sensitive_to_exec_bit() {
        let d1 = TestTempDir::new("h1");
        let d2 = TestTempDir::new("h2");
        fs::create_dir_all(d1.path().join("bin")).unwrap();
        fs::create_dir_all(d2.path().join("bin")).unwrap();
        fs::write(d1.path().join("bin/jq"), b"binary-bytes").unwrap();
        fs::write(d2.path().join("bin/jq"), b"binary-bytes").unwrap();

        let h1 = Store::hash_directory(d1.path()).unwrap();
        let h2 = Store::hash_directory(d2.path()).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);

        // Flip executable bit -> digest must change.
        fs::set_permissions(d2.path().join("bin/jq"), fs::Permissions::from_mode(0o755)).unwrap();
        let h2_exec = Store::hash_directory(d2.path()).unwrap();
        assert_ne!(h1, h2_exec);
    }

    #[test]
    fn hash_layer_distinguishes_identical_bytes_with_different_metadata() {
        let dir = TestTempDir::new("meta-hash");
        fs::write(dir.path().join("tool"), b"same-bytes").unwrap();

        let mut m1 = toml::Table::new();
        m1.insert("version".into(), toml::Value::String("1.0".into()));
        let mut m2 = toml::Table::new();
        m2.insert("version".into(), toml::Value::String("2.0".into()));

        let l1 = LayerToml {
            types: None,
            metadata: m1,
        };
        let l2 = LayerToml {
            types: None,
            metadata: m2,
        };
        assert_ne!(
            Store::hash_layer(dir.path(), &l1).unwrap(),
            Store::hash_layer(dir.path(), &l2).unwrap()
        );
    }

    #[test]
    fn store_shared_bind_is_write_once_staged_and_discoverable() {
        let data = TestTempDir::new("bind-data");
        let src1 = TestTempDir::new("bind-src1");
        let src2 = TestTempDir::new("bind-src2");
        fs::write(src1.path().join("tool"), "original").unwrap();
        fs::write(src2.path().join("tool"), "should-not-overwrite").unwrap();

        let store = Store::new(data.path());
        let digest = "abcd1234";
        let layer_toml = LayerToml::default();

        let b1 = store
            .store_shared_bind("hone_toy-jq", "jq", digest, src1.path(), &layer_toml)
            .unwrap();
        assert!(!src1.path().exists(), "source dir moved into shared/");

        // Second call with same digest must NOT overwrite existing content/.
        let b2 = store
            .store_shared_bind("hone_toy-jq", "jq", digest, src2.path(), &layer_toml)
            .unwrap();
        assert_eq!(b1, b2);
        assert!(!src2.path().exists(), "duplicate source dir removed");

        // No leftover staging directories under the shared entry.
        let entry_dir = data.path().join("shared/hone_toy-jq/jq").join(digest);
        let entry_names: Vec<String> = fsutil::sorted_dir_entries_if_exists(&entry_dir)
            .unwrap()
            .into_iter()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entry_names, vec!["content", "layer.toml"]);

        let candidates = store
            .list_shared_layers("hone_toy-jq", ShareMode::Bind)
            .unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].digest, digest);
        if let LayerBacking::Bind { path, .. } = &candidates[0].backing {
            assert_eq!(fs::read_to_string(path.join("tool")).unwrap(), "original");
        } else {
            panic!("expected Bind backing");
        }

        // Image mode must NOT return a Bind-only entry.
        assert!(
            store
                .list_shared_layers("hone_toy-jq", ShareMode::Image)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn list_all_shared_layers_aggregates_multiple_buildpacks() {
        let data = TestTempDir::new("all-shared-data");
        let src_a = TestTempDir::new("all-shared-a");
        let src_b = TestTempDir::new("all-shared-b");
        fs::write(src_a.path().join("jq"), "jq-bin").unwrap();
        fs::write(src_b.path().join("rustc"), "rustc-bin").unwrap();

        let store = Store::new(data.path());
        store
            .store_shared_bind(
                "hone_toy-jq",
                "jq",
                "dig-a",
                src_a.path(),
                &LayerToml::default(),
            )
            .unwrap();
        store
            .store_shared_bind(
                "hone_rust",
                "toolchain",
                "dig-b",
                src_b.path(),
                &LayerToml::default(),
            )
            .unwrap();

        let all = store.list_all_shared_layers(ShareMode::Bind).unwrap();
        let keys: Vec<(&str, &str)> = all
            .iter()
            .map(|l| (l.buildpack.as_str(), l.layer.as_str()))
            .collect();
        assert_eq!(
            keys,
            vec![("hone_rust", "toolchain"), ("hone_toy-jq", "jq")]
        );
        assert!(
            store
                .list_all_shared_layers(ShareMode::Off)
                .unwrap()
                .is_empty()
        );
    }
}
