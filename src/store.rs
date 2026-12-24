use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cnb::{self, LayerToml};
use crate::error::{DaypackError, Result};
use crate::fsutil;
use crate::runtime;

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

/// Re-exported copy-on-write clone outcome from `fsutil`.
pub use crate::fsutil::CloneOutcome;

/// Disposable host-only build-export index stored at `projects/<hash>/cache-index.toml`.
///
/// Maps cached shared layers currently present in `projects/<hash>/layers/` to their known
/// content digest and tamper-proof `lstat` tree fingerprint so warm exports skip full SHA-256.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheIndex {
    /// Indexed `cache = true, daypack_share = true` layers from the last completed build.
    #[serde(default)]
    pub entries: Vec<CacheIndexEntry>,
}

/// A single indexed `cache = true, daypack_share = true` layer entry in `cache-index.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheIndexEntry {
    /// Escaped CNB buildpack ID (e.g. `"hone_mise"`).
    pub buildpack: String,
    /// Layer name (e.g. `"tool-rust"`).
    pub layer: String,
    /// Immutable content SHA-256 hex digest under `shared/<buildpack>/<layer>/<digest>/`.
    pub digest: String,
    /// SHA-256 hex digest of canonical `<layer>.toml` identity metadata and `types.launch`
    /// (strips `build`/`cache` and non-binding `daypack_*` keys; preserves `daypack_provides`).
    pub metadata_hash: String,
    /// SHA-256 hex digest of deterministic `lstat` tree metadata over `layers/<buildpack>/<layer>/`.
    pub lstat_tree_hash: String,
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
    /// Host path to immutable `shared/<bp>/<layer>/<digest>/content/` when present on disk.
    pub content_path: Option<PathBuf>,
}

impl SharedLayer {
    /// Returns `true` when `layer.toml` declares `cache = true`.
    pub fn is_cache(&self) -> bool {
        self.layer_toml.flags().cache
    }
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
    /// Disposable host-only cache fingerprint index (`projects/<hash>/cache-index.toml`).
    pub cache_index_path: PathBuf,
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
            cache_index_path: root.join("cache-index.toml"),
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

    /// Loads `projects/<hash>/cache-index.toml`, returning an empty index if missing or unreadable/corrupt.
    pub fn load_cache_index(&self, project: &ProjectPaths) -> Result<CacheIndex> {
        if !project.cache_index_path.exists() {
            return Ok(CacheIndex::default());
        }
        match fsutil::read_toml::<CacheIndex>(&project.cache_index_path) {
            Ok(index) => Ok(index),
            Err(err) => {
                eprintln!(
                    "daypack: warning: ignoring corrupt cache index {}: {err}",
                    project.cache_index_path.display()
                );
                Ok(CacheIndex::default())
            }
        }
    }

    /// Atomically writes `projects/<hash>/cache-index.toml` (or removes it when empty).
    pub fn save_cache_index(&self, project: &ProjectPaths, index: &CacheIndex) -> Result<()> {
        if index.entries.is_empty() {
            if project.cache_index_path.exists() {
                fs::remove_file(&project.cache_index_path)
                    .map_err(fsutil::io_err(&project.cache_index_path))?;
            }
            return Ok(());
        }
        fsutil::write_toml_atomic(&project.cache_index_path, index)
    }

    /// Promotes `src_layer_dir` into `shared/<escaped-bp>/<layer>/<digest>/content/` (write-once/immutable)
    /// using CoW reflink cloning (falling back to recursive copy) while leaving `src_layer_dir` intact
    /// in `projects/<hash>/layers/` for subsequent warm builds.
    pub fn store_shared_bind_cow(
        &self,
        escaped_bp: &str,
        layer: &str,
        digest: &str,
        src_layer_dir: &Path,
        layer_toml: &LayerToml,
    ) -> Result<(LayerBacking, CloneOutcome)> {
        validate_shared_coords(escaped_bp, layer, digest)?;
        let entry_dir = self.shared_entry_dir(escaped_bp, layer, digest);
        let content_dir = entry_dir.join("content");
        let layer_toml_path = entry_dir.join("layer.toml");

        let outcome = fsutil::publish_dir_write_once(&content_dir, "content", |stage_dir| {
            fsutil::clone_dir_cow(src_layer_dir, stage_dir)
        })?
        .unwrap_or(CloneOutcome::AlreadyPresent);

        if !layer_toml_path.exists() {
            fsutil::write_toml_atomic(&layer_toml_path, layer_toml)?;
        }

        Ok((
            LayerBacking::Bind {
                digest: digest.to_string(),
                path: content_dir,
            },
            outcome,
        ))
    }

    /// Materializes an immutable `shared/.../content/` directory into `<bp_dir>/<layer>/` via
    /// atomic staged CoW reflink cloning (falling back to recursive copy), alongside `<layer>.toml`
    /// (with `[types]` stripped per `spec/buildpack.md:314,349`) and optional SBOMs.
    ///
    /// Obeys `spec/buildpack.md:348-350` ("both or neither"): pre-stages the cloned tree, SBOM
    /// payloads, and rendered `<layer>.toml` before touching any prior local layer, and restores
    /// both the prior directory and SBOMs if finalizing fails.
    pub fn hydrate_shared_layer(
        &self,
        content_dir: &Path,
        bp_dir: &Path,
        layer: &str,
        layer_toml: &LayerToml,
        sbom_src: Option<&Path>,
    ) -> Result<CloneOutcome> {
        fsutil::validate_layer_name(layer)?;
        fsutil::ensure_real_dir_or_missing(bp_dir)?;
        fs::create_dir_all(bp_dir).map_err(fsutil::io_err(bp_dir))?;
        let dst = bp_dir.join(layer);
        let toml_path = bp_dir.join(format!("{layer}.toml"));
        let mut stage = StageDirGuard::new(fsutil::unique_sibling_stage_dir(bp_dir, layer));

        // Pre-stage everything before touching any existing local v1 layer on disk.
        let outcome = fsutil::clone_dir_cow(content_dir, stage.path())?;
        let next_sboms = match sbom_src {
            Some(src) => fsutil::read_layer_sboms_no_follow(src, layer)?,
            None => Vec::new(),
        };
        let rendered_toml = toml::to_string_pretty(&layer_toml.without_types())
            .map_err(|err| DaypackError::Toml {
                context: toml_path.display().to_string(),
                detail: err.to_string(),
            })?
            .into_bytes();

        let dst_meta = match fs::symlink_metadata(&dst) {
            Ok(meta) => Some(meta),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(fsutil::io_err(&dst)(err)),
        };
        let had_real_dir = dst_meta
            .as_ref()
            .is_some_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink());
        let prior_sboms = if had_real_dir {
            fsutil::read_layer_sboms_no_follow(bp_dir, layer)?
        } else {
            Vec::new()
        };

        let backup = swap_dir_with_backup(bp_dir, layer, &mut stage, &dst, dst_meta.as_ref())?;

        let finalize = (|| -> Result<()> {
            fsutil::remove_layer_sboms(bp_dir, layer)?;
            for (name, bytes) in &next_sboms {
                fsutil::atomic_write(&bp_dir.join(name), bytes)?;
            }
            fsutil::atomic_write(&toml_path, &rendered_toml)?;
            Ok(())
        })();

        if let Err(err) = finalize {
            let _ = fsutil::remove_dir_all_writable(&dst);
            let _ = fsutil::remove_layer_sboms(bp_dir, layer);
            if let Some(old) = backup {
                restore_backup_dir(&old, &dst);
                for (name, bytes) in &prior_sboms {
                    let _ = fsutil::atomic_write(&bp_dir.join(name), bytes);
                }
            } else {
                let _ = fs::remove_file(&toml_path);
            }
            return Err(err);
        }

        if let Some(old) = backup {
            fsutil::remove_dir_all_writable(&old)?;
        }

        Ok(outcome)
    }

    /// Computes a deterministic SHA-256 hex digest over all files, relative paths, symlinks, and file permissions in `dir`.
    pub fn hash_directory(dir: &Path) -> Result<String> {
        let mut hasher = Sha256::new();
        hash_dir_tree(dir, &mut hasher)?;
        Ok(fsutil::hex_encode(&hasher.finalize()))
    }

    /// Computes a deterministic SHA-256 hex digest covering `dir` contents, `layer_toml`
    /// metadata (minus `[types]`), and a domain-separation tag when `cache = true`
    /// (`b"C\x01L\x01"` for `launch = true`, `b"C\x01L\x00"` for `launch = false`), preventing
    /// collisions when identical layer bytes carry distinct metadata, cache, or launch semantics.
    pub fn hash_layer(dir: &Path, layer_toml: &LayerToml) -> Result<String> {
        let mut hasher = Sha256::new();
        hash_dir_tree(dir, &mut hasher)?;
        let meta_rendered =
            toml::to_string(&layer_toml.without_types()).map_err(|err| DaypackError::Toml {
                context: format!("layer metadata for {}", dir.display()),
                detail: err.to_string(),
            })?;
        hasher.update(b"M\0");
        hasher.update((meta_rendered.len() as u64).to_le_bytes());
        hasher.update(meta_rendered.as_bytes());
        hasher.update(b"\0");
        let flags = layer_toml.flags();
        if flags.cache {
            if flags.launch {
                hasher.update(b"C\x01L\x01");
            } else {
                hasher.update(b"C\x01L\x00");
            }
        }
        Ok(fsutil::hex_encode(&hasher.finalize()))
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

                let layer_toml: LayerToml = fsutil::read_toml(&layer_toml_path)?;
                let flags = layer_toml.flags();
                let content_dir = entry_dir.join("content");
                let has_content = content_dir.is_dir();

                let backing = match share_mode {
                    ShareMode::Off => unreachable!(),
                    ShareMode::Bind => {
                        if !has_content {
                            continue;
                        }
                        LayerBacking::Bind {
                            digest: digest.clone(),
                            path: content_dir.clone(),
                        }
                    }
                    ShareMode::Image => {
                        if flags.launch {
                            if flags.cache && !has_content {
                                continue;
                            }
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
                        } else if flags.cache {
                            if !has_content {
                                continue;
                            }
                            LayerBacking::Bind {
                                digest: digest.clone(),
                                path: content_dir.clone(),
                            }
                        } else {
                            continue;
                        }
                    }
                };

                let content_path = has_content.then_some(content_dir);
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
                        content_path,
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
        validate_shared_coords(escaped_bp, layer, digest)?;
        let entry_dir = self.shared_entry_dir(escaped_bp, layer, digest);
        let content_dir = entry_dir.join("content");
        let layer_toml_path = entry_dir.join("layer.toml");

        let published = fsutil::publish_dir_write_once(&content_dir, "content", |stage_dir| {
            fsutil::move_dir_staged(src_layer_dir, stage_dir)
        })?;
        if published.is_none() && src_layer_dir.exists() {
            // Immutable write-once: discard duplicate source dir without touching content/.
            fsutil::remove_dir_all_writable(src_layer_dir)?;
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
        validate_shared_coords(escaped_bp, layer, digest)?;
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
        fsutil::validate_single_component("buildpack id", escaped_bp)?;
        fsutil::validate_layer_name(layer)?;
        let bp_dir = project.exported_bp_dir(escaped_bp);
        fs::create_dir_all(&bp_dir).map_err(fsutil::io_err(&bp_dir))?;
        let dst = bp_dir.join(layer);
        let mut stage = StageDirGuard::new(fsutil::unique_sibling_stage_dir(&bp_dir, layer));
        fsutil::move_dir_staged(src_layer_dir, stage.path())?;

        let dst_meta = match fs::symlink_metadata(&dst) {
            Ok(meta) => Some(meta),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(fsutil::io_err(&dst)(err)),
        };
        let backup = swap_dir_with_backup(&bp_dir, layer, &mut stage, &dst, dst_meta.as_ref())?;

        if let Some(old) = backup {
            fsutil::remove_dir_all_writable(&old)?;
        }

        Ok(LayerBacking::Local { path: dst })
    }

    /// Removes project state for `workspace`, preserving `/workspace` and `shared/`.
    /// When `include_home` is `false`, `projects/<hash>/home/` is preserved.
    pub fn clean_project(&self, workspace: &Path, include_home: bool) -> Result<ProjectPaths> {
        let project = self.project_paths(workspace)?;
        if include_home {
            if project.root.exists() {
                fsutil::remove_dir_all_writable(&project.root)?;
            }
        } else {
            for dir in [&project.layers_dir, &project.exported_dir] {
                if dir.exists() {
                    fsutil::remove_dir_all_writable(dir)?;
                }
            }
            for file in [&project.manifest_path, &project.cache_index_path] {
                if file.exists() {
                    fs::remove_file(file).map_err(fsutil::io_err(file))?;
                }
            }
        }
        Ok(project)
    }

    pub(crate) fn resolve_shared_backing(
        &self,
        escaped_bp: &str,
        layer: &str,
        digest: &str,
        share_mode: ShareMode,
        launch: bool,
        existing_images: &BTreeSet<String>,
    ) -> Option<LayerBacking> {
        let entry_dir = self.shared_entry_dir(escaped_bp, layer, digest);
        let content_dir = entry_dir.join("content");
        if !content_dir.is_dir() {
            return None;
        }
        if share_mode == ShareMode::Image && launch {
            let ref_path = entry_dir.join("image.ref");
            let reference = fs::read_to_string(&ref_path).ok()?.trim().to_string();
            if reference.is_empty()
                || !existing_images.contains(runtime::normalize_image_ref(&reference))
            {
                return None;
            }
            Some(LayerBacking::Image {
                digest: digest.to_string(),
                reference,
            })
        } else {
            Some(LayerBacking::Bind {
                digest: digest.to_string(),
                path: content_dir,
            })
        }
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

fn validate_shared_coords(escaped_bp: &str, layer: &str, digest: &str) -> Result<()> {
    fsutil::validate_single_component("buildpack id", escaped_bp)?;
    fsutil::validate_layer_name(layer)?;
    fsutil::validate_single_component("digest", digest)?;
    Ok(())
}

struct StageDirGuard {
    path: Option<PathBuf>,
}

impl StageDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("stage dir still armed")
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fsutil::remove_dir_all_writable(&path);
        }
    }
}

fn restore_backup_dir(old: &Path, dst: &Path) {
    if let Err(restore_err) = fs::rename(old, dst) {
        eprintln!(
            "daypack warning: failed to restore backup {} -> {}: {restore_err}",
            old.display(),
            dst.display()
        );
    }
}

fn swap_dir_with_backup(
    parent: &Path,
    label: &str,
    stage: &mut StageDirGuard,
    dst: &Path,
    dst_meta: Option<&fs::Metadata>,
) -> Result<Option<PathBuf>> {
    let backup = match dst_meta {
        Some(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            fs::remove_file(dst).map_err(fsutil::io_err(dst))?;
            None
        }
        Some(_) => {
            let old = fsutil::unique_sibling_stage_dir(parent, &format!("{label}.old"));
            fs::rename(dst, &old).map_err(fsutil::io_err(&old))?;
            Some(old)
        }
        None => None,
    };

    if let Err(err) = fs::rename(stage.path(), dst) {
        if let Some(old) = backup {
            restore_backup_dir(&old, dst);
        }
        return Err(fsutil::io_err(dst)(err));
    }
    stage.disarm();
    Ok(backup)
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

// Feeds root directory POSIX mode followed by every descendant directory, symlink, and file
// (sorted by relative path, including POSIX mode, byte length, and streamed 64 KiB chunks).
fn hash_dir_tree(root: &Path, hasher: &mut Sha256) -> Result<()> {
    let root_meta = fs::symlink_metadata(root).map_err(fsutil::io_err(root))?;
    let root_mode = root_meta.permissions().mode() & 0o7777;
    hasher.update(b"R\0");
    hasher.update(root_mode.to_le_bytes());
    hasher.update(b"\0");
    hash_dir_recursive(root, Path::new(""), hasher)
}

// Feeds a canonical description of every directory, symlink, and file (sorted by relative path,
// including POSIX mode, byte length, and streamed 64 KiB content chunks) into `hasher`.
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
        let rel_bytes = entry_rel.as_os_str().as_bytes();
        let file_type = meta.file_type();

        if file_type.is_symlink() {
            let target = fs::read_link(&entry_path).map_err(fsutil::io_err(&entry_path))?;
            hasher.update(b"L\0");
            hasher.update(rel_bytes);
            hasher.update(b"\0");
            hasher.update(target.as_os_str().as_bytes());
            hasher.update(b"\0");
        } else if file_type.is_dir() {
            let mode = meta.permissions().mode() & 0o7777;
            hasher.update(b"D\0");
            hasher.update(rel_bytes);
            hasher.update(b"\0");
            hasher.update(mode.to_le_bytes());
            hasher.update(b"\0");
            hash_dir_recursive(root, &entry_rel, hasher)?;
        } else if file_type.is_file() {
            let mode = meta.permissions().mode() & 0o7777;
            hasher.update(b"F\0");
            hasher.update(rel_bytes);
            hasher.update(b"\0");
            hasher.update(mode.to_le_bytes());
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
        } else {
            return Err(DaypackError::InvalidConfig(format!(
                "unsupported special file in layer directory: {}",
                entry_path.display()
            )));
        }
    }
    Ok(())
}

/// Computes a SHA-256 hex digest over canonical `<layer>.toml` identity metadata and `types.launch`
/// (strips `build`/`cache` and non-binding `daypack_*` keys; preserves non-empty `daypack_provides`).
pub(crate) fn hash_layer_metadata(layer_toml: &LayerToml) -> Result<String> {
    let mut metadata = layer_toml.identity_metadata();
    if let Some(provides) = cnb::layer_provides(&layer_toml.metadata) {
        metadata.insert(
            "daypack_provides".to_string(),
            toml::Value::String(provides.to_string()),
        );
    }
    let identity = LayerToml {
        types: None,
        metadata,
    };
    let rendered = toml::to_string(&identity).map_err(|err| DaypackError::Toml {
        context: "layer metadata".to_string(),
        detail: err.to_string(),
    })?;
    let mut hasher = Sha256::new();
    hasher.update(rendered.as_bytes());
    hasher.update(b"L");
    hasher.update([u8::from(layer_toml.flags().launch)]);
    Ok(fsutil::hex_encode(&hasher.finalize()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    fsutil::hex_encode(&hasher.finalize())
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
            let _ = fsutil::remove_dir_all_writable(&self.0);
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

    fn layer_toml_with_types(launch: bool, build: bool, cache: bool, version: &str) -> LayerToml {
        let mut metadata = toml::Table::new();
        metadata.insert("version".into(), toml::Value::String(version.into()));
        LayerToml {
            types: Some(crate::cnb::LayerTypes {
                launch,
                build,
                cache,
            }),
            metadata,
        }
    }

    #[test]
    fn load_and_save_cache_index_handles_missing_corrupt_round_trip_and_empty() {
        let data = TestTempDir::new("cache-idx-data");
        let ws = TestTempDir::new("cache-idx-ws");
        let store = Store::new(data.path());
        let project = store.project_paths(ws.path()).unwrap();

        // Missing file -> empty index.
        assert_eq!(
            store.load_cache_index(&project).unwrap(),
            CacheIndex::default()
        );

        // Corrupt TOML -> warning + empty index (never blocks builds).
        fs::create_dir_all(&project.root).unwrap();
        fs::write(&project.cache_index_path, "not valid = [toml").unwrap();
        assert_eq!(
            store.load_cache_index(&project).unwrap(),
            CacheIndex::default()
        );

        // Round-trip save & load.
        let index = CacheIndex {
            entries: vec![CacheIndexEntry {
                buildpack: "hone_mise".into(),
                layer: "tool-rust".into(),
                digest: "deadbeef".into(),
                metadata_hash: "meta-sha".into(),
                lstat_tree_hash: "lstat-sha".into(),
            }],
        };
        store.save_cache_index(&project, &index).unwrap();
        assert!(project.cache_index_path.is_file());
        assert_eq!(store.load_cache_index(&project).unwrap(), index);

        // Saving empty index removes the file.
        store
            .save_cache_index(&project, &CacheIndex::default())
            .unwrap();
        assert!(!project.cache_index_path.exists());
    }

    #[test]
    fn store_shared_bind_cow_preserves_source_and_is_write_once() {
        let data = TestTempDir::new("cow-data");
        let src1 = TestTempDir::new("cow-src1");
        let src2 = TestTempDir::new("cow-src2");
        fs::write(src1.path().join("bin"), "v1").unwrap();
        fs::write(src2.path().join("bin"), "v2-should-not-overwrite").unwrap();

        let store = Store::new(data.path());
        let layer_toml = layer_toml_with_types(false, true, true, "1.0");

        let (b1, outcome1) = store
            .store_shared_bind_cow("hone_mise", "tool", "dig1", src1.path(), &layer_toml)
            .unwrap();
        assert!(matches!(
            outcome1,
            CloneOutcome::Reflinked | CloneOutcome::Copied
        ));
        assert!(
            src1.path().join("bin").is_file(),
            "source must remain intact"
        );

        let (b2, outcome2) = store
            .store_shared_bind_cow("hone_mise", "tool", "dig1", src2.path(), &layer_toml)
            .unwrap();
        assert_eq!(b1, b2);
        assert_eq!(outcome2, CloneOutcome::AlreadyPresent);
        assert!(
            src2.path().join("bin").is_file(),
            "source must remain intact"
        );

        if let LayerBacking::Bind { path, .. } = b1 {
            assert_eq!(fs::read_to_string(path.join("bin")).unwrap(), "v1");
        } else {
            panic!("expected Bind backing");
        }

        // No leftover staging directories.
        let entry_dir = data.path().join("shared/hone_mise/tool/dig1");
        let names: Vec<String> = fsutil::sorted_dir_entries_if_exists(&entry_dir)
            .unwrap()
            .into_iter()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["content", "layer.toml"]);
    }

    #[test]
    fn hydrate_shared_layer_strips_types_copies_sboms_and_swaps_existing_dir() {
        let data = TestTempDir::new("hydrate-data");
        let content = TestTempDir::new("hydrate-content");
        let sboms = TestTempDir::new("hydrate-sboms");
        let bp_dir = TestTempDir::new("hydrate-bp");

        fs::write(content.path().join("tool"), "new-binary").unwrap();
        fs::write(sboms.path().join("tool.sbom.cdx.json"), "{}").unwrap();
        fs::write(sboms.path().join("other.sbom.cdx.json"), "ignore").unwrap();

        // Pre-populate stale layer dir and stale SBOM.
        fs::create_dir_all(bp_dir.path().join("tool")).unwrap();
        fs::write(bp_dir.path().join("tool/stale"), "old").unwrap();
        fs::write(bp_dir.path().join("tool.sbom.spdx.json"), "stale").unwrap();

        let store = Store::new(data.path());
        let layer_toml = layer_toml_with_types(true, true, true, "2.0");
        let outcome = store
            .hydrate_shared_layer(
                content.path(),
                bp_dir.path(),
                "tool",
                &layer_toml,
                Some(sboms.path()),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            CloneOutcome::Reflinked | CloneOutcome::Copied
        ));

        assert_eq!(
            fs::read_to_string(bp_dir.path().join("tool/tool")).unwrap(),
            "new-binary"
        );
        assert!(!bp_dir.path().join("tool/stale").exists());
        assert!(bp_dir.path().join("tool.sbom.cdx.json").is_file());
        assert!(!bp_dir.path().join("tool.sbom.spdx.json").exists());
        assert!(!bp_dir.path().join("other.sbom.cdx.json").exists());

        let written: LayerToml = fsutil::read_toml(&bp_dir.path().join("tool.toml")).unwrap();
        assert!(
            written.types.is_none(),
            "[types] must be stripped on restore"
        );
        assert_eq!(
            written.metadata.get("version").and_then(|v| v.as_str()),
            Some("2.0")
        );

        // No leftover stage or backup directories.
        let names: Vec<String> = fsutil::sorted_dir_entries_if_exists(bp_dir.path())
            .unwrap()
            .into_iter()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["tool", "tool.sbom.cdx.json", "tool.toml"]);
    }

    #[test]
    fn hydrate_shared_layer_failure_leaves_neither_dir_nor_toml() {
        let data = TestTempDir::new("hydrate-fail-data");
        let bp_dir = TestTempDir::new("hydrate-fail-bp");
        let store = Store::new(data.path());
        let layer_toml = layer_toml_with_types(false, true, true, "1.0");

        let missing_content = data.path().join("does-not-exist");
        assert!(
            store
                .hydrate_shared_layer(&missing_content, bp_dir.path(), "tool", &layer_toml, None)
                .is_err()
        );
        assert!(!bp_dir.path().join("tool").exists());
        assert!(!bp_dir.path().join("tool.toml").exists());
        assert!(
            fsutil::sorted_dir_entries_if_exists(bp_dir.path())
                .unwrap()
                .is_empty(),
            "no leftover stage dirs"
        );
    }

    #[test]
    fn list_shared_layers_image_mode_dual_artifacts_and_cache_only() {
        let data = TestTempDir::new("img-dual-data");
        let src = TestTempDir::new("img-dual-src");
        fs::write(src.path().join("bin"), "x").unwrap();

        let store = Store::new(data.path());

        // 1. cache=true, launch=true with image.ref ONLY -> skipped (missing content/).
        let t_cl = layer_toml_with_types(true, true, true, "1.0");
        store
            .record_shared_image("hone_bp", "a", "dig-no-content", "localhost/img:a", &t_cl)
            .unwrap();

        // 2. cache=true, launch=true with BOTH content/ and image.ref -> Image backing + content_path.
        store
            .store_shared_bind_cow("hone_bp", "b", "dig-both", src.path(), &t_cl)
            .unwrap();
        store
            .record_shared_image("hone_bp", "b", "dig-both", "localhost/img:b", &t_cl)
            .unwrap();

        // 3. cache=true, launch=false with content/ ONLY -> Bind backing + content_path.
        let t_co = layer_toml_with_types(false, true, true, "1.0");
        store
            .store_shared_bind_cow("hone_bp", "c", "dig-cache-only", src.path(), &t_co)
            .unwrap();

        // 4. cache=false, launch=true with image.ref ONLY -> Image backing + content_path None.
        let t_lo = layer_toml_with_types(true, false, false, "1.0");
        store
            .record_shared_image("hone_bp", "d", "dig-launch-only", "localhost/img:d", &t_lo)
            .unwrap();

        // 5. cache=false, launch=false with content/ -> skipped.
        let t_none = layer_toml_with_types(false, true, false, "1.0");
        store
            .store_shared_bind_cow("hone_bp", "e", "dig-none", src.path(), &t_none)
            .unwrap();

        let found = store
            .list_shared_layers("hone_bp", ShareMode::Image)
            .unwrap();
        assert_eq!(found.len(), 3);

        let by_layer = |name: &str| found.iter().find(|l| l.layer == name).unwrap();

        let b = by_layer("b");
        assert!(b.is_cache());
        assert!(matches!(b.backing, LayerBacking::Image { .. }));
        assert!(b.content_path.as_ref().is_some_and(|p| p.is_dir()));

        let c = by_layer("c");
        assert!(c.is_cache());
        assert!(matches!(c.backing, LayerBacking::Bind { .. }));
        assert!(c.content_path.as_ref().is_some_and(|p| p.is_dir()));

        let d = by_layer("d");
        assert!(!d.is_cache());
        assert!(matches!(d.backing, LayerBacking::Image { .. }));
        assert!(d.content_path.is_none());
    }

    #[test]
    fn clean_project_removes_cache_index() {
        let data = TestTempDir::new("clean-idx-data");
        let ws = TestTempDir::new("clean-idx-ws");
        let store = Store::new(data.path());
        let project = store.project_paths(ws.path()).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        fs::write(project.home_dir.join("keep"), "home").unwrap();

        let index = CacheIndex {
            entries: vec![CacheIndexEntry {
                buildpack: "hone_bp".into(),
                layer: "tool".into(),
                digest: "d1".into(),
                metadata_hash: "m1".into(),
                lstat_tree_hash: "l1".into(),
            }],
        };
        store.save_cache_index(&project, &index).unwrap();
        assert!(project.cache_index_path.is_file());

        store.clean_project(ws.path(), false).unwrap();
        assert!(!project.cache_index_path.exists());
        assert!(project.home_dir.join("keep").is_file());
    }

    #[test]
    fn hash_layer_isolates_cache_false_from_cache_true() {
        let dir = TestTempDir::new("cache-domain-sep");
        fs::write(dir.path().join("tool"), b"same-bytes").unwrap();

        let non_cache = layer_toml_with_types(true, false, false, "1.0");
        let cached_launch = layer_toml_with_types(true, true, true, "1.0");
        let cached_build_only = layer_toml_with_types(false, true, true, "1.0");

        let h_nc = Store::hash_layer(dir.path(), &non_cache).unwrap();
        let h_cl = Store::hash_layer(dir.path(), &cached_launch).unwrap();
        let h_cb = Store::hash_layer(dir.path(), &cached_build_only).unwrap();

        assert_ne!(
            h_nc, h_cl,
            "cache=false and cache=true must produce distinct shared digests"
        );
        assert_ne!(
            h_cl, h_cb,
            "cache=true,launch=true and cache=true,launch=false must produce distinct digests"
        );
        assert_ne!(
            h_nc, h_cb,
            "cache=false and cache=true,launch=false must produce distinct digests"
        );
    }

    #[test]
    fn hydrate_shared_layer_rejects_symlink_bp_dir_and_unlinks_symlink_target() {
        let data = TestTempDir::new("sym-hydrate-data");
        let content = TestTempDir::new("sym-hydrate-content");
        let victim = TestTempDir::new("sym-hydrate-victim");
        let layers = TestTempDir::new("sym-hydrate-layers");

        fs::write(content.path().join("bin"), "hydrated").unwrap();
        fs::write(victim.path().join("keep"), "untouched").unwrap();

        let store = Store::new(data.path());
        let layer_toml = layer_toml_with_types(false, true, true, "1.0");

        // 1. Symlinked bp_dir must be rejected without touching victim/.
        let sym_bp = layers.path().join("hone_sym");
        std::os::unix::fs::symlink(victim.path(), &sym_bp).unwrap();
        let err = store
            .hydrate_shared_layer(content.path(), &sym_bp, "tool", &layer_toml, None)
            .unwrap_err();
        assert!(matches!(err, DaypackError::InvalidConfig(_)));
        assert!(victim.path().join("keep").is_file());
        assert!(!victim.path().join("tool").exists());

        // 2. Real bp_dir with symlinked <layer> target unlinks the symlink without touching victim/.
        let real_bp = layers.path().join("hone_real");
        fs::create_dir_all(&real_bp).unwrap();
        let sym_layer = real_bp.join("tool");
        std::os::unix::fs::symlink(victim.path(), &sym_layer).unwrap();

        store
            .hydrate_shared_layer(content.path(), &real_bp, "tool", &layer_toml, None)
            .unwrap();
        let meta = fs::symlink_metadata(&sym_layer).unwrap();
        assert!(meta.file_type().is_dir() && !meta.file_type().is_symlink());
        assert_eq!(
            fs::read_to_string(sym_layer.join("bin")).unwrap(),
            "hydrated"
        );
        assert_eq!(
            fs::read_to_string(victim.path().join("keep")).unwrap(),
            "untouched"
        );
    }

    #[test]
    fn hydrate_shared_layer_swaps_readonly_dir_without_leftover_backup() {
        let data = TestTempDir::new("ro-swap-data");
        let content_v1 = TestTempDir::new("ro-swap-v1");
        let content_v2 = TestTempDir::new("ro-swap-v2");
        let bp_dir = TestTempDir::new("ro-swap-bp");

        fs::create_dir_all(content_v1.path().join("ro")).unwrap();
        fs::write(content_v1.path().join("ro/file"), "v1").unwrap();
        fs::set_permissions(
            content_v1.path().join("ro/file"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        fs::set_permissions(
            content_v1.path().join("ro"),
            fs::Permissions::from_mode(0o555),
        )
        .unwrap();

        fs::write(content_v2.path().join("file"), "v2").unwrap();

        let store = Store::new(data.path());
        let layer_toml_v1 = layer_toml_with_types(false, true, true, "1.0");
        let layer_toml_v2 = layer_toml_with_types(false, true, true, "2.0");

        store
            .hydrate_shared_layer(
                content_v1.path(),
                bp_dir.path(),
                "tool",
                &layer_toml_v1,
                None,
            )
            .unwrap();
        store
            .hydrate_shared_layer(
                content_v2.path(),
                bp_dir.path(),
                "tool",
                &layer_toml_v2,
                None,
            )
            .unwrap();

        assert_eq!(
            fs::read_to_string(bp_dir.path().join("tool/file")).unwrap(),
            "v2"
        );
        let names: Vec<String> = fsutil::sorted_dir_entries_if_exists(bp_dir.path())
            .unwrap()
            .into_iter()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            names,
            vec!["tool", "tool.toml"],
            "no leftover .old.stage.* directories after swapping 0555 layer"
        );
    }

    #[test]
    fn hash_layer_metadata_ignores_types_and_tracks_metadata() {
        let mut meta_a = toml::Table::new();
        meta_a.insert(
            "version".to_string(),
            toml::Value::String("1.82.0".to_string()),
        );
        meta_a.insert("daypack_share".to_string(), toml::Value::Boolean(true));

        let layer_a = LayerToml {
            types: Some(crate::cnb::LayerTypes {
                launch: true,
                build: true,
                cache: true,
            }),
            metadata: meta_a.clone(),
        };
        let layer_same_launch = LayerToml {
            types: Some(crate::cnb::LayerTypes {
                launch: true,
                build: false,
                cache: false,
            }),
            metadata: meta_a.clone(),
        };
        let layer_b = LayerToml {
            types: Some(crate::cnb::LayerTypes {
                launch: false,
                build: true,
                cache: true,
            }),
            metadata: meta_a.clone(),
        };
        let layer_none = LayerToml {
            types: None,
            metadata: meta_a.clone(),
        };

        let hash_a = hash_layer_metadata(&layer_a).unwrap();
        let hash_same_launch = hash_layer_metadata(&layer_same_launch).unwrap();
        let hash_b = hash_layer_metadata(&layer_b).unwrap();
        let hash_none = hash_layer_metadata(&layer_none).unwrap();
        assert_eq!(hash_a.len(), 64);
        assert!(
            hash_a
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(
            hash_a, hash_same_launch,
            "build/cache differences must be ignored"
        );
        assert_ne!(hash_a, hash_b, "launch flag change must invalidate hash");
        assert_eq!(
            hash_b, hash_none,
            "absent [types] (launch=false) must match explicit launch=false"
        );

        let mut meta_c = meta_a;
        meta_c.insert(
            "version".to_string(),
            toml::Value::String("1.83.0".to_string()),
        );
        let layer_c = LayerToml {
            types: layer_a.types.clone(),
            metadata: meta_c,
        };
        let hash_c = hash_layer_metadata(&layer_c).unwrap();
        assert_ne!(hash_a, hash_c, "[metadata] changes must change hash");

        // Non-binding daypack_notes must be ignored; daypack_provides must be tracked.
        let mut with_notes = layer_a.clone();
        with_notes.metadata.insert(
            "daypack_notes".to_string(),
            toml::Value::String("ignored".to_string()),
        );
        assert_eq!(hash_a, hash_layer_metadata(&with_notes).unwrap());

        let mut with_provides_rust = layer_a.clone();
        with_provides_rust.metadata.insert(
            "daypack_provides".to_string(),
            toml::Value::String("rust".to_string()),
        );
        let hash_rust = hash_layer_metadata(&with_provides_rust).unwrap();
        assert_ne!(
            hash_a, hash_rust,
            "adding daypack_provides must change hash"
        );

        let mut with_provides_go = layer_a;
        with_provides_go.metadata.insert(
            "daypack_provides".to_string(),
            toml::Value::String("go".to_string()),
        );
        let hash_go = hash_layer_metadata(&with_provides_go).unwrap();
        assert_ne!(
            hash_rust, hash_go,
            "changing daypack_provides must change hash"
        );
    }

    #[test]
    fn hash_directory_and_hash_layer_detect_root_and_subdir_chmod() {
        let dir = TestTempDir::new("dir-chmod-hash");
        let sub = dir.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("file"), b"data").unwrap();
        let layer_toml = layer_toml_with_types(true, true, true, "1.0");

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        let hd0 = Store::hash_directory(dir.path()).unwrap();
        let hl0 = Store::hash_layer(dir.path(), &layer_toml).unwrap();

        // Subdirectory chmod.
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        let hd1 = Store::hash_directory(dir.path()).unwrap();
        let hl1 = Store::hash_layer(dir.path(), &layer_toml).unwrap();
        assert_ne!(hd0, hd1, "subdir chmod must change hash_directory");
        assert_ne!(hl0, hl1, "subdir chmod must change hash_layer");

        // Root directory chmod.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let hd2 = Store::hash_directory(dir.path()).unwrap();
        let hl2 = Store::hash_layer(dir.path(), &layer_toml).unwrap();
        assert_ne!(hd1, hd2, "root chmod must change hash_directory");
        assert_ne!(hl1, hl2, "root chmod must change hash_layer");
    }

    #[test]
    fn hydrate_shared_layer_restores_previous_dir_and_sbom_when_finalize_fails() {
        let data = TestTempDir::new("rollback-data");
        let content_new = TestTempDir::new("rollback-new");
        let sboms_sym = TestTempDir::new("rollback-sboms-sym");
        let sboms_ok = TestTempDir::new("rollback-sboms-ok");
        let bp_dir = TestTempDir::new("rollback-bp");
        let secret = TestTempDir::new("rollback-secret");

        fs::write(content_new.path().join("bin"), "new-version").unwrap();
        fs::write(secret.path().join("s.json"), "secret").unwrap();
        std::os::unix::fs::symlink(
            secret.path().join("s.json"),
            sboms_sym.path().join("tool.sbom.cdx.json"),
        )
        .unwrap();
        fs::write(sboms_ok.path().join("tool.sbom.cdx.json"), "v2-sbom").unwrap();

        // Seed previous working local layer (dir + v1 SBOM + v1 TOML).
        fs::create_dir_all(bp_dir.path().join("tool")).unwrap();
        fs::write(bp_dir.path().join("tool/bin"), "previous-working").unwrap();
        fs::write(bp_dir.path().join("tool.sbom.spdx.json"), "v1-sbom").unwrap();
        let prev_toml = layer_toml_with_types(false, true, true, "1.0");
        fsutil::write_toml_atomic(&bp_dir.path().join("tool.toml"), &prev_toml).unwrap();

        let store = Store::new(data.path());
        let new_toml = layer_toml_with_types(false, true, true, "2.0");

        // Case 1: Pre-stage symlinked SBOM fails before touching v1 at all.
        let err = store
            .hydrate_shared_layer(
                content_new.path(),
                bp_dir.path(),
                "tool",
                &new_toml,
                Some(sboms_sym.path()),
            )
            .unwrap_err();
        assert!(matches!(err, DaypackError::InvalidConfig(_)));
        assert_eq!(
            fs::read_to_string(bp_dir.path().join("tool/bin")).unwrap(),
            "previous-working"
        );
        assert_eq!(
            fs::read_to_string(bp_dir.path().join("tool.sbom.spdx.json")).unwrap(),
            "v1-sbom"
        );

        // Case 2: Non-regular directory blocking v2 SBOM path is rejected before touching v1,
        // leaving BOTH v1 dir AND v1 SBOM and v1 TOML completely intact.
        let blocker = bp_dir.path().join("tool.sbom.cdx.json");
        fs::create_dir_all(blocker.join("keep")).unwrap();
        let err2 = store
            .hydrate_shared_layer(
                content_new.path(),
                bp_dir.path(),
                "tool",
                &new_toml,
                Some(sboms_ok.path()),
            )
            .unwrap_err();
        assert!(matches!(err2, DaypackError::InvalidConfig(_)));
        fs::remove_dir_all(&blocker).unwrap();

        assert_eq!(
            fs::read_to_string(bp_dir.path().join("tool/bin")).unwrap(),
            "previous-working"
        );
        assert_eq!(
            fs::read_to_string(bp_dir.path().join("tool.sbom.spdx.json")).unwrap(),
            "v1-sbom"
        );
        let restored: LayerToml = fsutil::read_toml(&bp_dir.path().join("tool.toml")).unwrap();
        assert_eq!(
            restored.metadata.get("version").and_then(|v| v.as_str()),
            Some("1.0")
        );
        let names: Vec<String> = fsutil::sorted_dir_entries_if_exists(bp_dir.path())
            .unwrap()
            .into_iter()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["tool", "tool.sbom.spdx.json", "tool.toml"]);
    }

    #[test]
    fn hash_directory_rejects_special_file() {
        let dir = TestTempDir::new("hash-fifo");
        let fifo = dir.path().join("pipe");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

        let err = Store::hash_directory(dir.path()).unwrap_err();
        assert!(
            matches!(err, DaypackError::InvalidConfig(ref msg) if msg.contains("special file")),
            "expected InvalidConfig for FIFO, got {err:?}"
        );
    }
}
