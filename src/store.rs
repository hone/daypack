use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::SystemTime;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cnb::{self, EscapedBuildpackId, LayerName, LayerToml};
use crate::error::{DaypackError, Result};
use crate::fsutil;
use crate::runtime;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Sha256Bytes([u8; 32]);

impl Sha256Bytes {
    const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; 64];
        for (i, &byte) in self.0.iter().enumerate() {
            buf[i * 2] = HEX[(byte >> 4) as usize];
            buf[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
        }
        String::from_utf8(buf.to_vec()).expect("hex digits are valid UTF-8")
    }

    fn parse_hex(raw: &str, label: &str) -> Result<Self> {
        let bytes = raw.as_bytes();
        let invalid = || {
            DaypackError::InvalidConfig(format!(
                "invalid {label} `{raw}`: expected 64 lowercase hex characters"
            ))
        };
        if bytes.len() != 64 {
            return Err(invalid());
        }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = decode_lower_hex_nibble(bytes[i * 2]).ok_or_else(invalid)?;
            let lo = decode_lower_hex_nibble(bytes[i * 2 + 1]).ok_or_else(invalid)?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

const fn decode_lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

macro_rules! impl_sha256_newtype {
    (
        $ty:ident,
        $label:literal,
        $from_bytes_doc:literal
    ) => {
        impl $ty {
            #[doc = $from_bytes_doc]
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(Sha256Bytes::from_bytes(bytes))
            }

            /// Returns the underlying 32-byte SHA-256 digest.
            pub const fn as_bytes(&self) -> &[u8; 32] {
                self.0.as_bytes()
            }

            /// Formats the digest as a 64-character lowercase ASCII hex string.
            pub fn to_hex(&self) -> String {
                self.0.to_hex()
            }
        }

        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($ty), "({:?})"), self.to_hex())
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl From<[u8; 32]> for $ty {
            fn from(bytes: [u8; 32]) -> Self {
                Self::from_bytes(bytes)
            }
        }

        impl FromStr for $ty {
            type Err = DaypackError;

            fn from_str(s: &str) -> Result<Self> {
                Sha256Bytes::parse_hex(s, $label).map(Self)
            }
        }

        impl TryFrom<String> for $ty {
            type Error = DaypackError;

            fn try_from(value: String) -> Result<Self> {
                Self::from_str(&value)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = DaypackError;

            fn try_from(value: &str) -> Result<Self> {
                Self::from_str(value)
            }
        }

        impl From<$ty> for String {
            fn from(value: $ty) -> Self {
                value.to_hex()
            }
        }
    };
}

/// Immutable 32-byte SHA-256 layer content digest (`[0-9a-f]{64}` on wire/disk).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LayerDigest(Sha256Bytes);

impl_sha256_newtype!(
    LayerDigest,
    "layer digest",
    "Constructs a [`LayerDigest`] from raw 32-byte SHA-256 output."
);

/// 32-byte SHA-256 digest of canonical `<layer>.toml` identity metadata and `types.launch`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MetadataHash(Sha256Bytes);

impl_sha256_newtype!(
    MetadataHash,
    "metadata hash",
    "Constructs a [`MetadataHash`] from raw 32-byte SHA-256 output."
);

/// 32-byte SHA-256 digest of deterministic `lstat` tree metadata for warm-export tamper checks.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LstatTreeHash(Sha256Bytes);

impl_sha256_newtype!(
    LstatTreeHash,
    "lstat tree hash",
    "Constructs an [`LstatTreeHash`] from raw 32-byte SHA-256 output."
);

/// Validated lookup/storage key identifying an immutable entry under
/// `shared/<buildpack>/<layer>/<digest>/`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedLayerKey {
    /// Escaped CNB buildpack ID (e.g. `"hone_mise"`).
    pub buildpack: EscapedBuildpackId,
    /// Validated CNB layer name (e.g. `"tool-rust"`).
    pub layer: LayerName,
    /// Immutable 32-byte content SHA-256 digest.
    pub digest: LayerDigest,
}

impl SharedLayerKey {
    /// Constructs a [`SharedLayerKey`] from validated components.
    pub fn new(buildpack: EscapedBuildpackId, layer: LayerName, digest: LayerDigest) -> Self {
        Self {
            buildpack,
            layer,
            digest,
        }
    }
}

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
        /// Content SHA-256 digest.
        digest: LayerDigest,
        /// Absolute host directory path to `content/`.
        path: PathBuf,
    },
    /// Shared 1-layer OCI image in Podman local storage.
    Image {
        /// Content SHA-256 digest.
        digest: LayerDigest,
        /// Local OCI image reference (e.g. `localhost/cnb-layer/<sha256>`).
        reference: String,
    },
}

/// A single active `launch = true` layer entry in `manifest.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchLayerMount {
    /// Escaped CNB buildpack ID (e.g. `"hone_toy-jq"`).
    pub buildpack: EscapedBuildpackId,
    /// Layer name (e.g. `"jq"`).
    pub layer: LayerName,
    /// Backing storage mounted read-only at `/layers/<buildpack>/<layer>`.
    pub backing: LayerBacking,
}

impl LaunchLayerMount {
    /// Returns the [`SharedLayerKey`] if this mount is backed by a shared `Bind` or `Image` entry.
    pub fn shared_key(&self) -> Option<SharedLayerKey> {
        let digest = match &self.backing {
            LayerBacking::Local { .. } => return None,
            LayerBacking::Bind { digest, .. } | LayerBacking::Image { digest, .. } => *digest,
        };
        Some(SharedLayerKey::new(
            self.buildpack.clone(),
            self.layer.clone(),
            digest,
        ))
    }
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
    pub buildpack: EscapedBuildpackId,
    /// Layer name (e.g. `"tool-rust"`).
    pub layer: LayerName,
    /// Immutable content SHA-256 digest under `shared/<buildpack>/<layer>/<digest>/`.
    pub digest: LayerDigest,
    /// SHA-256 digest of canonical `<layer>.toml` identity metadata and `types.launch`
    /// (strips `build`/`cache` and non-binding `daypack_*` keys; preserves `daypack_provides`).
    pub metadata_hash: MetadataHash,
    /// SHA-256 digest of deterministic `lstat` tree metadata over `layers/<buildpack>/<layer>/`.
    pub lstat_tree_hash: LstatTreeHash,
}

impl CacheIndexEntry {
    /// Returns the [`SharedLayerKey`] referenced by this cache-index entry.
    pub fn key(&self) -> SharedLayerKey {
        SharedLayerKey::new(self.buildpack.clone(), self.layer.clone(), self.digest)
    }
}

/// A discovered shared layer under `shared/<escaped-bp>/<layer>/<sha>/`.
#[derive(Debug, Clone, PartialEq)]
pub struct SharedLayer {
    /// Validated shared-store key (`shared/<buildpack>/<layer>/<digest>/`).
    pub key: SharedLayerKey,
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

/// Resolved host filesystem paths for a single project under `data_dir/projects/<16-hex>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectPaths {
    /// Root state directory (`projects/<16-hex>/`).
    pub root: PathBuf,
    /// Build-time `/layers` directory (`projects/<16-hex>/layers/`).
    pub layers_dir: PathBuf,
    /// Project-local exported `build=false,cache=false,launch=true` layers and metadata (`projects/<16-hex>/exported/`).
    pub exported_dir: PathBuf,
    /// Isolated per-project `$HOME` (`projects/<16-hex>/home/`).
    pub home_dir: PathBuf,
    /// Resolved build manifest path (`projects/<16-hex>/manifest.toml`).
    pub manifest_path: PathBuf,
    /// Disposable host-only cache fingerprint index (`projects/<16-hex>/cache-index.toml`).
    pub cache_index_path: PathBuf,
}

impl ProjectPaths {
    /// Path to the per-project `<layer>.toml` persisted alongside exported/reused launch layers.
    pub fn exported_layer_toml_path(
        &self,
        escaped_bp: &EscapedBuildpackId,
        layer: &LayerName,
    ) -> PathBuf {
        self.exported_dir
            .join(escaped_bp)
            .join(format!("{layer}.toml"))
    }

    /// Directory holding per-project exported `<layer>.toml` and `<layer>.sbom.*` files for `escaped_bp`.
    pub fn exported_bp_dir(&self, escaped_bp: &EscapedBuildpackId) -> PathBuf {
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
        let root = self.data_dir.join("projects").join(&digest[..16]);
        Ok(ProjectPaths {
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
        key: &SharedLayerKey,
        src_layer_dir: &Path,
        layer_toml: &LayerToml,
    ) -> Result<(LayerBacking, CloneOutcome)> {
        let entry_dir = self.shared_entry_dir(key);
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
                digest: key.digest,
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
        layer: &LayerName,
        layer_toml: &LayerToml,
        sbom_src: Option<&Path>,
    ) -> Result<CloneOutcome> {
        fsutil::ensure_real_dir_or_missing(bp_dir)?;
        fs::create_dir_all(bp_dir).map_err(fsutil::io_err(bp_dir))?;
        let dst = bp_dir.join(layer);
        let toml_path = bp_dir.join(format!("{layer}.toml"));
        let mut stage =
            StageDirGuard::new(fsutil::unique_sibling_stage_dir(bp_dir, layer.as_str()));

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

        let backup =
            swap_dir_with_backup(bp_dir, layer.as_str(), &mut stage, &dst, dst_meta.as_ref())?;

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

    /// Computes a deterministic 32-byte SHA-256 digest over all files, relative paths, symlinks, and file permissions in `dir`.
    pub fn hash_directory(dir: &Path) -> Result<LayerDigest> {
        let mut hasher = Sha256::new();
        hash_dir_tree(dir, &mut hasher)?;
        Ok(LayerDigest::from_bytes(hasher.finalize().into()))
    }

    /// Computes a deterministic 32-byte SHA-256 digest covering `dir` contents, `layer_toml`
    /// metadata (minus `[types]`), and a domain-separation tag when `cache = true`
    /// (`b"C\x01L\x01"` for `launch = true`, `b"C\x01L\x00"` for `launch = false`), preventing
    /// collisions when identical layer bytes carry distinct metadata, cache, or launch semantics.
    pub fn hash_layer(dir: &Path, layer_toml: &LayerToml) -> Result<LayerDigest> {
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
        Ok(LayerDigest::from_bytes(hasher.finalize().into()))
    }

    /// Scans `shared/<escaped-bp>/` for entries matching `share_mode`, ordered most recently
    /// written first (tie-broken by `digest` descending). Follows a symlinked `shared/` root,
    /// ignores regular files and expected `NotFound` artifacts, and emits a `stderr` warning
    /// while skipping symlinked, non-UTF-8, unreadable, non-conforming directories, and
    /// corrupt/unreadable entry payloads under `shared/`.
    pub fn list_shared_layers(
        &self,
        escaped_bp: &EscapedBuildpackId,
        share_mode: ShareMode,
    ) -> Result<Vec<SharedLayer>> {
        let (layers, warnings) = self.scan_shared_layers(escaped_bp, share_mode);
        emit_shared_warnings(&warnings);
        Ok(layers)
    }

    /// Scans all buildpacks under `shared/` for entries matching `share_mode`, preserving
    /// per-buildpack recency ordering. Follows a symlinked `shared/` root, ignores regular
    /// files and expected `NotFound` artifacts, and emits a `stderr` warning while skipping
    /// symlinked, non-UTF-8, unreadable, non-conforming directories, and corrupt/unreadable
    /// entry payloads under `shared/`.
    pub fn list_all_shared_layers(&self, share_mode: ShareMode) -> Result<Vec<SharedLayer>> {
        let (layers, warnings) = self.scan_all_shared_layers(share_mode)?;
        emit_shared_warnings(&warnings);
        Ok(layers)
    }

    fn scan_shared_layers(
        &self,
        escaped_bp: &EscapedBuildpackId,
        share_mode: ShareMode,
    ) -> (Vec<SharedLayer>, Vec<SharedScanWarning>) {
        if share_mode == ShareMode::Off {
            return (Vec::new(), Vec::new());
        }
        let mut warnings = Vec::new();
        let bp_dir = self.data_dir.join("shared").join(escaped_bp);
        match probe_real_dir_no_follow(&bp_dir) {
            RealEntryProbe::Present => {}
            RealEntryProbe::NotFound | RealEntryProbe::NotDir => {
                return (Vec::new(), warnings);
            }
            RealEntryProbe::Invalid(reason) => {
                warnings.push((bp_dir, reason));
                return (Vec::new(), warnings);
            }
        }
        let mut collected = Vec::new();
        collect_shared_layers_for_bp(
            &bp_dir,
            escaped_bp,
            share_mode,
            &mut collected,
            &mut warnings,
        );
        (sort_and_strip_mtimes(collected), warnings)
    }

    fn scan_all_shared_layers(
        &self,
        share_mode: ShareMode,
    ) -> Result<(Vec<SharedLayer>, Vec<SharedScanWarning>)> {
        if share_mode == ShareMode::Off {
            return Ok((Vec::new(), Vec::new()));
        }
        let shared_root = self.data_dir.join("shared");
        let mut collected = Vec::new();
        let mut warnings = Vec::new();
        // `sorted_dir_entries_if_exists` follows a user-symlinked `shared/` root; no-follow
        // rejection applies only to entries under it.
        for bp_entry in fsutil::sorted_dir_entries_if_exists(&shared_root)? {
            let Some(escaped_bp) =
                read_shared_subdir(&bp_entry, EscapedBuildpackId::from_str, &mut warnings)
            else {
                continue;
            };
            collect_shared_layers_for_bp(
                &bp_entry.path(),
                &escaped_bp,
                share_mode,
                &mut collected,
                &mut warnings,
            );
        }
        Ok((sort_and_strip_mtimes(collected), warnings))
    }

    /// Promotes `src_layer_dir` into `shared/<escaped-bp>/<layer>/<digest>/content/` (write-once/immutable) and writes `layer.toml`.
    pub fn store_shared_bind(
        &self,
        key: &SharedLayerKey,
        src_layer_dir: &Path,
        layer_toml: &LayerToml,
    ) -> Result<LayerBacking> {
        let entry_dir = self.shared_entry_dir(key);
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
            digest: key.digest,
            path: content_dir,
        })
    }

    /// Records `image.ref` and `layer.toml` under `shared/<escaped-bp>/<layer>/<digest>/` after image creation.
    pub fn record_shared_image(
        &self,
        key: &SharedLayerKey,
        image_ref: &str,
        layer_toml: &LayerToml,
    ) -> Result<LayerBacking> {
        let entry_dir = self.shared_entry_dir(key);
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
            digest: key.digest,
            reference: image_ref.to_string(),
        })
    }

    /// Moves `src_layer_dir` into `projects/<hash>/exported/<escaped-bp>/<layer>`, swapping out
    /// any prior export via a sibling backup rename to avoid leaving `dst` absent on crash.
    pub fn store_local_exported(
        &self,
        project: &ProjectPaths,
        escaped_bp: &EscapedBuildpackId,
        layer: &LayerName,
        src_layer_dir: &Path,
    ) -> Result<LayerBacking> {
        let bp_dir = project.exported_bp_dir(escaped_bp);
        fs::create_dir_all(&bp_dir).map_err(fsutil::io_err(&bp_dir))?;
        let dst = bp_dir.join(layer);
        let mut stage =
            StageDirGuard::new(fsutil::unique_sibling_stage_dir(&bp_dir, layer.as_str()));
        fsutil::move_dir_staged(src_layer_dir, stage.path())?;

        let dst_meta = match fs::symlink_metadata(&dst) {
            Ok(meta) => Some(meta),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(fsutil::io_err(&dst)(err)),
        };
        let backup =
            swap_dir_with_backup(&bp_dir, layer.as_str(), &mut stage, &dst, dst_meta.as_ref())?;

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
        key: &SharedLayerKey,
        share_mode: ShareMode,
        launch: bool,
        existing_images: &BTreeSet<String>,
    ) -> Option<LayerBacking> {
        let entry_dir = self.shared_entry_dir(key);
        let content_dir = entry_dir.join("content");
        if !matches!(
            probe_real_dir_no_follow(&content_dir),
            RealEntryProbe::Present
        ) {
            return None;
        }
        if share_mode == ShareMode::Image && launch {
            let ref_path = entry_dir.join("image.ref");
            let reference = read_image_ref_no_follow(&ref_path).ok().flatten()?;
            if !existing_images.contains(runtime::normalize_image_ref(&reference)) {
                return None;
            }
            Some(LayerBacking::Image {
                digest: key.digest,
                reference,
            })
        } else {
            Some(LayerBacking::Bind {
                digest: key.digest,
                path: content_dir,
            })
        }
    }

    pub(crate) fn shared_layer_toml_path(&self, key: &SharedLayerKey) -> PathBuf {
        self.shared_entry_dir(key).join("layer.toml")
    }

    pub(crate) fn shared_sboms_dir(&self, key: &SharedLayerKey) -> PathBuf {
        self.shared_entry_dir(key).join("sboms")
    }

    fn shared_entry_dir(&self, key: &SharedLayerKey) -> PathBuf {
        self.data_dir
            .join("shared")
            .join(&key.buildpack)
            .join(&key.layer)
            .join(key.digest.to_hex())
    }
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

/// Computes a 32-byte SHA-256 digest over canonical `<layer>.toml` identity metadata and `types.launch`
/// (strips `build`/`cache` and non-binding `daypack_*` keys; preserves non-empty `daypack_provides`).
pub(crate) fn hash_layer_metadata(layer_toml: &LayerToml) -> Result<MetadataHash> {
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
    Ok(MetadataHash::from_bytes(hasher.finalize().into()))
}

type SharedScanWarning = (PathBuf, String);

enum RealEntryProbe {
    Present,
    NotFound,
    NotDir,
    Invalid(String),
}

pub(crate) fn is_real_dir_no_follow(path: &Path) -> bool {
    matches!(probe_real_dir_no_follow(path), RealEntryProbe::Present)
}

fn probe_real_dir_no_follow(path: &Path) -> RealEntryProbe {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            RealEntryProbe::Invalid("symlinked directory is not allowed".to_string())
        }
        Ok(meta) if !meta.file_type().is_dir() => RealEntryProbe::NotDir,
        Ok(_) => RealEntryProbe::Present,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => RealEntryProbe::NotFound,
        Err(err) => RealEntryProbe::Invalid(err.to_string()),
    }
}

fn read_image_ref_no_follow(ref_path: &Path) -> std::result::Result<Option<String>, String> {
    let meta = match fs::symlink_metadata(ref_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("expected regular file".to_string());
    }
    let raw = fs::read_to_string(ref_path).map_err(|err| err.to_string())?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err("empty image.ref".to_string());
    }
    Ok(Some(trimmed))
}

fn emit_shared_warnings(warnings: &[SharedScanWarning]) {
    for (path, reason) in warnings {
        eprintln!(
            "daypack: warning: ignoring invalid shared store entry {}: {reason}",
            path.display()
        );
    }
}

fn read_shared_subdir<T>(
    entry: &fs::DirEntry,
    parse: impl FnOnce(&str) -> Result<T>,
    warnings: &mut Vec<SharedScanWarning>,
) -> Option<T> {
    let path = entry.path();
    match probe_real_dir_no_follow(&path) {
        RealEntryProbe::Present => {}
        RealEntryProbe::NotFound | RealEntryProbe::NotDir => return None,
        RealEntryProbe::Invalid(reason) => {
            warnings.push((path, reason));
            return None;
        }
    }
    let file_name = entry.file_name();
    let Some(name) = file_name.to_str() else {
        warnings.push((path, "non-UTF-8 directory name".to_string()));
        return None;
    };
    match parse(name) {
        Ok(value) => Some(value),
        Err(err) => {
            warnings.push((path, err.to_string()));
            None
        }
    }
}

fn collect_shared_layers_for_bp(
    bp_dir: &Path,
    escaped_bp: &EscapedBuildpackId,
    share_mode: ShareMode,
    out: &mut Vec<(SystemTime, SharedLayer)>,
    warnings: &mut Vec<SharedScanWarning>,
) {
    let layer_entries = match fsutil::sorted_dir_entries_if_exists(bp_dir) {
        Ok(entries) => entries,
        Err(err) => {
            warnings.push((bp_dir.to_path_buf(), err.to_string()));
            return;
        }
    };
    for layer_entry in layer_entries {
        let Some(layer_name) = read_shared_subdir(&layer_entry, LayerName::from_str, warnings)
        else {
            continue;
        };
        let layer_path = layer_entry.path();
        let digest_entries = match fsutil::sorted_dir_entries_if_exists(&layer_path) {
            Ok(entries) => entries,
            Err(err) => {
                warnings.push((layer_path, err.to_string()));
                continue;
            }
        };
        for digest_entry in digest_entries {
            let Some(digest) = read_shared_subdir(&digest_entry, LayerDigest::from_str, warnings)
            else {
                continue;
            };
            let digest_dir = digest_entry.path();
            let Some((mtime, layer)) = load_shared_layer_entry(
                &digest_dir,
                escaped_bp,
                &layer_name,
                digest,
                share_mode,
                warnings,
            ) else {
                continue;
            };
            out.push((mtime, layer));
        }
    }
}

fn load_shared_layer_entry(
    digest_dir: &Path,
    escaped_bp: &EscapedBuildpackId,
    layer_name: &LayerName,
    digest: LayerDigest,
    share_mode: ShareMode,
    warnings: &mut Vec<SharedScanWarning>,
) -> Option<(SystemTime, SharedLayer)> {
    let layer_toml_path = digest_dir.join("layer.toml");
    let toml_meta = match fs::symlink_metadata(&layer_toml_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warnings.push((layer_toml_path, err.to_string()));
            return None;
        }
    };
    if toml_meta.file_type().is_symlink() || !toml_meta.file_type().is_file() {
        warnings.push((layer_toml_path, "expected regular file".to_string()));
        return None;
    }
    let layer_toml: LayerToml = match fsutil::read_toml_no_follow(&layer_toml_path) {
        Ok(parsed) => parsed,
        Err(err) => {
            warnings.push((layer_toml_path, err.to_string()));
            return None;
        }
    };
    let mtime = match toml_meta.modified() {
        Ok(mtime) => mtime,
        Err(err) => {
            warnings.push((layer_toml_path, err.to_string()));
            return None;
        }
    };

    let content_dir = digest_dir.join("content");
    let content_path = match probe_real_dir_no_follow(&content_dir) {
        RealEntryProbe::Present => Some(content_dir),
        RealEntryProbe::NotFound => None,
        RealEntryProbe::NotDir => {
            warnings.push((content_dir, "expected directory".to_string()));
            return None;
        }
        RealEntryProbe::Invalid(reason) => {
            warnings.push((content_dir, reason));
            return None;
        }
    };

    let (backing, content_path) = match share_mode {
        ShareMode::Off => return None,
        ShareMode::Bind => {
            let path = content_path?;
            (
                LayerBacking::Bind {
                    digest,
                    path: path.clone(),
                },
                Some(path),
            )
        }
        ShareMode::Image => {
            let flags = layer_toml.flags();
            if flags.launch {
                if flags.cache && content_path.is_none() {
                    return None;
                }
                let ref_path = digest_dir.join("image.ref");
                let reference = match read_image_ref_no_follow(&ref_path) {
                    Ok(Some(reference)) => reference,
                    Ok(None) => return None,
                    Err(reason) => {
                        warnings.push((ref_path, reason));
                        return None;
                    }
                };
                (LayerBacking::Image { digest, reference }, content_path)
            } else if flags.cache {
                let path = content_path?;
                (
                    LayerBacking::Bind {
                        digest,
                        path: path.clone(),
                    },
                    Some(path),
                )
            } else {
                return None;
            }
        }
    };

    Some((
        mtime,
        SharedLayer {
            key: SharedLayerKey::new(escaped_bp.clone(), layer_name.clone(), digest),
            layer_toml,
            backing,
            content_path,
        },
    ))
}

fn sort_and_strip_mtimes(mut entries: Vec<(SystemTime, SharedLayer)>) -> Vec<SharedLayer> {
    entries.sort_by(|(a_mtime, a), (b_mtime, b)| {
        b_mtime
            .cmp(a_mtime)
            .then_with(|| b.key.digest.cmp(&a.key.digest))
            .then_with(|| a.key.buildpack.cmp(&b.key.buildpack))
            .then_with(|| a.key.layer.cmp(&b.key.layer))
    });
    entries.into_iter().map(|(_, layer)| layer).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Sha256Bytes::from_bytes(hasher.finalize().into()).to_hex()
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
        assert_eq!(h1.to_hex().len(), 64);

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
        let bp = EscapedBuildpackId::new("hone_toy-jq").unwrap();
        let layer = LayerName::new("jq").unwrap();
        let digest = LayerDigest::from_bytes([0xab; 32]);
        let key = SharedLayerKey::new(bp.clone(), layer, digest);
        let layer_toml = LayerToml::default();

        let b1 = store
            .store_shared_bind(&key, src1.path(), &layer_toml)
            .unwrap();
        assert!(!src1.path().exists(), "source dir moved into shared/");

        // Second call with same digest must NOT overwrite existing content/.
        let b2 = store
            .store_shared_bind(&key, src2.path(), &layer_toml)
            .unwrap();
        assert_eq!(b1, b2);
        assert!(!src2.path().exists(), "duplicate source dir removed");

        // No leftover staging directories under the shared entry.
        let entry_dir = data
            .path()
            .join("shared/hone_toy-jq/jq")
            .join(digest.to_hex());
        let entry_names: Vec<String> = fsutil::sorted_dir_entries_if_exists(&entry_dir)
            .unwrap()
            .into_iter()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entry_names, vec!["content", "layer.toml"]);

        let candidates = store.list_shared_layers(&bp, ShareMode::Bind).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].key.digest, digest);
        if let LayerBacking::Bind { path, .. } = &candidates[0].backing {
            assert_eq!(fs::read_to_string(path.join("tool")).unwrap(), "original");
        } else {
            panic!("expected Bind backing");
        }

        // Image mode must NOT return a Bind-only entry.
        assert!(
            store
                .list_shared_layers(&bp, ShareMode::Image)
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
                &SharedLayerKey::new(
                    EscapedBuildpackId::new("hone_toy-jq").unwrap(),
                    LayerName::new("jq").unwrap(),
                    LayerDigest::from_bytes([0x0a; 32]),
                ),
                src_a.path(),
                &LayerToml::default(),
            )
            .unwrap();
        store
            .store_shared_bind(
                &SharedLayerKey::new(
                    EscapedBuildpackId::new("hone_rust").unwrap(),
                    LayerName::new("toolchain").unwrap(),
                    LayerDigest::from_bytes([0x0b; 32]),
                ),
                src_b.path(),
                &LayerToml::default(),
            )
            .unwrap();

        let all = store.list_all_shared_layers(ShareMode::Bind).unwrap();
        let keys: Vec<(&str, &str)> = all
            .iter()
            .map(|l| (l.key.buildpack.as_str(), l.key.layer.as_str()))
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
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("tool-rust").unwrap(),
                digest: LayerDigest::from_bytes([0xde; 32]),
                metadata_hash: MetadataHash::from_bytes([0xaa; 32]),
                lstat_tree_hash: LstatTreeHash::from_bytes([0xbb; 32]),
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
        let key = SharedLayerKey::new(
            EscapedBuildpackId::new("hone_mise").unwrap(),
            LayerName::new("tool").unwrap(),
            LayerDigest::from_bytes([0x11; 32]),
        );

        let (b1, outcome1) = store
            .store_shared_bind_cow(&key, src1.path(), &layer_toml)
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
            .store_shared_bind_cow(&key, src2.path(), &layer_toml)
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
        let entry_dir = data
            .path()
            .join("shared/hone_mise/tool")
            .join(key.digest.to_hex());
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
        let layer = LayerName::new("tool").unwrap();
        let outcome = store
            .hydrate_shared_layer(
                content.path(),
                bp_dir.path(),
                &layer,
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
        let tool = LayerName::new("tool").unwrap();
        assert!(
            store
                .hydrate_shared_layer(&missing_content, bp_dir.path(), &tool, &layer_toml, None)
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
        let bp = EscapedBuildpackId::new("hone_bp").unwrap();
        let make_key = |name: &str, byte: u8| {
            SharedLayerKey::new(
                bp.clone(),
                LayerName::new(name).unwrap(),
                LayerDigest::from_bytes([byte; 32]),
            )
        };

        // 1. cache=true, launch=true with image.ref ONLY -> skipped (missing content/).
        let t_cl = layer_toml_with_types(true, true, true, "1.0");
        store
            .record_shared_image(&make_key("a", 0x01), "localhost/img:a", &t_cl)
            .unwrap();

        // 2. cache=true, launch=true with BOTH content/ and image.ref -> Image backing + content_path.
        let key_b = make_key("b", 0x02);
        store
            .store_shared_bind_cow(&key_b, src.path(), &t_cl)
            .unwrap();
        store
            .record_shared_image(&key_b, "localhost/img:b", &t_cl)
            .unwrap();

        // 3. cache=true, launch=false with content/ ONLY -> Bind backing + content_path.
        let t_co = layer_toml_with_types(false, true, true, "1.0");
        store
            .store_shared_bind_cow(&make_key("c", 0x03), src.path(), &t_co)
            .unwrap();

        // 4. cache=false, launch=true with image.ref ONLY -> Image backing + content_path None.
        let t_lo = layer_toml_with_types(true, false, false, "1.0");
        store
            .record_shared_image(&make_key("d", 0x04), "localhost/img:d", &t_lo)
            .unwrap();

        // 5. cache=false, launch=false with content/ -> skipped.
        let t_none = layer_toml_with_types(false, true, false, "1.0");
        store
            .store_shared_bind_cow(&make_key("e", 0x05), src.path(), &t_none)
            .unwrap();

        let found = store.list_shared_layers(&bp, ShareMode::Image).unwrap();
        assert_eq!(found.len(), 3);

        let by_layer = |name: &str| found.iter().find(|l| l.key.layer == name).unwrap();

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
                buildpack: EscapedBuildpackId::new("hone_bp").unwrap(),
                layer: LayerName::new("tool").unwrap(),
                digest: LayerDigest::from_bytes([0xd1; 32]),
                metadata_hash: MetadataHash::from_bytes([0xa1; 32]),
                lstat_tree_hash: LstatTreeHash::from_bytes([0xb1; 32]),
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
        let tool = LayerName::new("tool").unwrap();

        // 1. Symlinked bp_dir must be rejected without touching victim/.
        let sym_bp = layers.path().join("hone_sym");
        std::os::unix::fs::symlink(victim.path(), &sym_bp).unwrap();
        let err = store
            .hydrate_shared_layer(content.path(), &sym_bp, &tool, &layer_toml, None)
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
            .hydrate_shared_layer(content.path(), &real_bp, &tool, &layer_toml, None)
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
        let tool = LayerName::new("tool").unwrap();

        store
            .hydrate_shared_layer(
                content_v1.path(),
                bp_dir.path(),
                &tool,
                &layer_toml_v1,
                None,
            )
            .unwrap();
        store
            .hydrate_shared_layer(
                content_v2.path(),
                bp_dir.path(),
                &tool,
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
        let hash_a_hex = hash_a.to_hex();
        assert_eq!(hash_a_hex.len(), 64);
        assert!(
            hash_a_hex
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
        let tool = LayerName::new("tool").unwrap();

        // Case 1: Pre-stage symlinked SBOM fails before touching v1 at all.
        let err = store
            .hydrate_shared_layer(
                content_new.path(),
                bp_dir.path(),
                &tool,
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
                &tool,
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

    #[test]
    fn scan_shared_layers_follows_symlinked_root_with_zero_warnings() {
        let data = TestTempDir::new("sym-root-data");
        let real_shared = TestTempDir::new("sym-root-real");
        let src = TestTempDir::new("sym-root-src");
        fs::write(src.path().join("bin"), "ok").unwrap();

        let shared_link = data.path().join("shared");
        std::os::unix::fs::symlink(real_shared.path(), &shared_link).unwrap();

        let store = Store::new(data.path());
        let bp = EscapedBuildpackId::new("hone_bp").unwrap();
        let layer = LayerName::new("tool").unwrap();
        let digest = LayerDigest::from_bytes([0x42; 32]);
        let key = SharedLayerKey::new(bp.clone(), layer, digest);
        store
            .store_shared_bind(&key, src.path(), &LayerToml::default())
            .unwrap();

        let (all, all_warnings) = store.scan_all_shared_layers(ShareMode::Bind).unwrap();
        assert!(
            all_warnings.is_empty(),
            "unexpected warnings: {all_warnings:?}"
        );
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].key, key);

        let (one, one_warnings) = store.scan_shared_layers(&bp, ShareMode::Bind);
        assert!(
            one_warnings.is_empty(),
            "unexpected warnings: {one_warnings:?}"
        );
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].key, key);
    }

    #[test]
    fn scan_shared_layers_warns_and_skips_symlink_and_non_utf8_dirs() {
        use std::ffi::OsStr;

        let data = TestTempDir::new("scan-warn-dirs");
        let target = TestTempDir::new("scan-warn-target");
        let src = TestTempDir::new("scan-warn-src");
        fs::write(src.path().join("bin"), "valid").unwrap();

        let store = Store::new(data.path());
        let bp = EscapedBuildpackId::new("hone_bp").unwrap();
        let sym_bp = EscapedBuildpackId::new("hone_sym").unwrap();
        let good_layer = LayerName::new("good").unwrap();
        let good_digest = LayerDigest::from_bytes([0x01; 32]);
        let good_key = SharedLayerKey::new(bp.clone(), good_layer.clone(), good_digest);
        store
            .store_shared_bind(&good_key, src.path(), &LayerToml::default())
            .unwrap();

        let shared_root = data.path().join("shared");
        let bp_dir = shared_root.join(&bp);

        // Symlinked buildpack dir.
        let sym_bp_path = shared_root.join(&sym_bp);
        std::os::unix::fs::symlink(target.path(), &sym_bp_path).unwrap();

        // Direct scan on symlinked shared/<bp>.
        let (sym_bp_layers, sym_bp_warnings) = store.scan_shared_layers(&sym_bp, ShareMode::Bind);
        assert!(sym_bp_layers.is_empty());
        assert_eq!(
            sym_bp_warnings,
            vec![(
                sym_bp_path.clone(),
                "symlinked directory is not allowed".to_string()
            )]
        );

        // Symlinked layer dir under shared/<bp>/.
        let sym_layer_path = bp_dir.join("sym-layer");
        std::os::unix::fs::symlink(target.path(), &sym_layer_path).unwrap();

        // Non-UTF-8 layer dir name.
        let non_utf8_layer = bp_dir.join(OsStr::from_bytes(b"bad-\xff-layer"));
        fs::create_dir_all(&non_utf8_layer).unwrap();

        // Non-UTF-8 digest dir name under a valid layer dir.
        let non_utf8_digest = bp_dir
            .join(&good_layer)
            .join(OsStr::from_bytes(b"bad-\xfe-digest"));
        fs::create_dir_all(&non_utf8_digest).unwrap();

        let (bp_layers, bp_warnings) = store.scan_shared_layers(&bp, ShareMode::Bind);
        assert_eq!(bp_layers.len(), 1);
        assert_eq!(bp_layers[0].key, good_key);
        assert_eq!(
            bp_warnings,
            vec![
                (
                    non_utf8_layer.clone(),
                    "non-UTF-8 directory name".to_string()
                ),
                (
                    non_utf8_digest.clone(),
                    "non-UTF-8 directory name".to_string()
                ),
                (
                    sym_layer_path.clone(),
                    "symlinked directory is not allowed".to_string()
                ),
            ]
        );

        let (all_layers, all_warnings) = store.scan_all_shared_layers(ShareMode::Bind).unwrap();
        assert_eq!(all_layers.len(), 1);
        assert_eq!(all_layers[0].key, good_key);
        assert_eq!(
            all_warnings,
            vec![
                (non_utf8_layer, "non-UTF-8 directory name".to_string()),
                (non_utf8_digest, "non-UTF-8 directory name".to_string()),
                (
                    sym_layer_path,
                    "symlinked directory is not allowed".to_string()
                ),
                (
                    sym_bp_path,
                    "symlinked directory is not allowed".to_string()
                ),
            ]
        );
    }

    #[test]
    fn scan_shared_layers_warns_and_skips_corrupt_or_symlinked_payloads() {
        let data = TestTempDir::new("scan-warn-payloads");
        let outside = TestTempDir::new("scan-warn-outside");
        fs::write(outside.path().join("ref.txt"), "localhost/img:leak\n").unwrap();

        let store = Store::new(data.path());
        let bp = EscapedBuildpackId::new("hone_bp").unwrap();
        let entry_for = |layer: &str, byte: u8| {
            let key = SharedLayerKey::new(
                bp.clone(),
                LayerName::new(layer).unwrap(),
                LayerDigest::from_bytes([byte; 32]),
            );
            let dir = store.shared_entry_dir(&key);
            fs::create_dir_all(&dir).unwrap();
            (key, dir)
        };

        // 1. Symlinked content/ (bind mode).
        let (sym_content_key, sym_content_dir) = entry_for("sym-content", 0x10);
        fsutil::write_toml_atomic(
            &sym_content_dir.join("layer.toml"),
            &layer_toml_with_types(true, false, false, "1.0"),
        )
        .unwrap();
        let sym_content_path = sym_content_dir.join("content");
        std::os::unix::fs::symlink(outside.path(), &sym_content_path).unwrap();

        // 2. Corrupt layer.toml.
        let (_corrupt_key, corrupt_dir) = entry_for("corrupt-toml", 0x20);
        let corrupt_toml_path = corrupt_dir.join("layer.toml");
        fs::write(&corrupt_toml_path, "not = [valid toml").unwrap();

        // 3. Symlinked image.ref (image mode).
        let (sym_ref_key, sym_ref_dir) = entry_for("sym-ref", 0x30);
        fsutil::write_toml_atomic(
            &sym_ref_dir.join("layer.toml"),
            &layer_toml_with_types(true, false, false, "1.0"),
        )
        .unwrap();
        let sym_ref_path = sym_ref_dir.join("image.ref");
        std::os::unix::fs::symlink(outside.path().join("ref.txt"), &sym_ref_path).unwrap();

        // 4. Unreadable (non-UTF-8) image.ref (image mode).
        let (_bad_ref_key, bad_ref_dir) = entry_for("bad-ref", 0x40);
        fsutil::write_toml_atomic(
            &bad_ref_dir.join("layer.toml"),
            &layer_toml_with_types(true, false, false, "1.0"),
        )
        .unwrap();
        let bad_ref_path = bad_ref_dir.join("image.ref");
        fs::write(&bad_ref_path, [0xff, 0xfe]).unwrap();

        // Bind scan warns on corrupt layer.toml and symlinked content/ (ignores image.ref).
        let (bind_layers, bind_warnings) = store.scan_shared_layers(&bp, ShareMode::Bind);
        assert!(bind_layers.is_empty());
        assert_eq!(bind_warnings.len(), 2, "bind warnings: {bind_warnings:?}");
        assert_eq!(bind_warnings[0].0, corrupt_toml_path);
        assert!(
            bind_warnings[0].1.contains("TOML"),
            "unexpected corrupt toml reason: {}",
            bind_warnings[0].1
        );
        assert_eq!(bind_warnings[1].0, sym_content_path);
        assert_eq!(bind_warnings[1].1, "symlinked directory is not allowed");

        // Image scan warns on non-UTF-8 image.ref, corrupt layer.toml, symlinked content/, and symlinked image.ref.
        let (img_layers, img_warnings) = store.scan_shared_layers(&bp, ShareMode::Image);
        assert!(img_layers.is_empty());
        assert_eq!(img_warnings.len(), 4, "image warnings: {img_warnings:?}");
        assert_eq!(img_warnings[0].0, bad_ref_path);
        assert_eq!(img_warnings[1].0, corrupt_toml_path);
        assert_eq!(img_warnings[2].0, sym_content_path);
        assert_eq!(img_warnings[2].1, "symlinked directory is not allowed");
        assert_eq!(img_warnings[3].0, sym_ref_path);
        assert_eq!(img_warnings[3].1, "expected regular file");

        // resolve_shared_backing must also refuse symlinked content/ and symlinked image.ref.
        let mut images = BTreeSet::new();
        images.insert(runtime::normalize_image_ref("localhost/img:leak").to_string());
        assert!(
            store
                .resolve_shared_backing(&sym_content_key, ShareMode::Bind, true, &images)
                .is_none()
        );
        fs::create_dir_all(sym_ref_dir.join("content")).unwrap();
        assert!(
            store
                .resolve_shared_backing(&sym_ref_key, ShareMode::Image, true, &images)
                .is_none()
        );
    }

    #[test]
    fn store_shared_bind_and_cow_reject_symlinked_content_without_deleting_source() {
        let data = TestTempDir::new("sym-content-data");
        let victim = TestTempDir::new("sym-content-victim");
        let src_bind = TestTempDir::new("sym-content-src-bind");
        let src_cow = TestTempDir::new("sym-content-src-cow");
        fs::write(victim.path().join("keep"), "untouched").unwrap();
        fs::write(src_bind.path().join("tool"), "bind-src").unwrap();
        fs::write(src_cow.path().join("tool"), "cow-src").unwrap();

        let store = Store::new(data.path());
        let layer_toml = layer_toml_with_types(true, false, false, "1.0");
        let key = SharedLayerKey::new(
            EscapedBuildpackId::new("hone_bp").unwrap(),
            LayerName::new("tool").unwrap(),
            LayerDigest::from_bytes([0x55; 32]),
        );
        let entry_dir = store.shared_entry_dir(&key);
        fs::create_dir_all(&entry_dir).unwrap();
        let content_dir = entry_dir.join("content");
        std::os::unix::fs::symlink(victim.path(), &content_dir).unwrap();

        let err_bind = store
            .store_shared_bind(&key, src_bind.path(), &layer_toml)
            .unwrap_err();
        assert!(
            matches!(err_bind, DaypackError::InvalidConfig(_)),
            "expected InvalidConfig for store_shared_bind, got {err_bind:?}"
        );
        assert_eq!(
            fs::read_to_string(src_bind.path().join("tool")).unwrap(),
            "bind-src",
            "store_shared_bind must not delete source dir on symlinked content/"
        );

        let err_cow = store
            .store_shared_bind_cow(&key, src_cow.path(), &layer_toml)
            .unwrap_err();
        assert!(
            matches!(err_cow, DaypackError::InvalidConfig(_)),
            "expected InvalidConfig for store_shared_bind_cow, got {err_cow:?}"
        );
        assert_eq!(
            fs::read_to_string(src_cow.path().join("tool")).unwrap(),
            "cow-src",
            "store_shared_bind_cow must not delete source dir on symlinked content/"
        );

        assert_eq!(
            fs::read_to_string(victim.path().join("keep")).unwrap(),
            "untouched"
        );
        assert!(
            !entry_dir.join("layer.toml").exists(),
            "layer.toml must not be written when content/ is rejected"
        );
    }

    #[test]
    fn scan_all_shared_layers_warns_and_skips_unreadable_dirs() {
        // Root bypasses POSIX 0000 directory read checks.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let data = TestTempDir::new("scan-unreadable");
        let src = TestTempDir::new("scan-unreadable-src");
        fs::write(src.path().join("bin"), "valid").unwrap();

        let store = Store::new(data.path());
        let good_bp = EscapedBuildpackId::new("hone_bp").unwrap();
        let good_layer = LayerName::new("good").unwrap();
        let good_key = SharedLayerKey::new(
            good_bp.clone(),
            good_layer,
            LayerDigest::from_bytes([0x07; 32]),
        );
        store
            .store_shared_bind(&good_key, src.path(), &LayerToml::default())
            .unwrap();

        let shared_root = data.path().join("shared");
        let unreadable_bp = shared_root.join("lost+found");
        let unreadable_layer = shared_root.join(&good_bp).join("locked-layer");
        fs::create_dir_all(&unreadable_bp).unwrap();
        fs::create_dir_all(&unreadable_layer).unwrap();
        fs::set_permissions(&unreadable_bp, fs::Permissions::from_mode(0o000)).unwrap();
        fs::set_permissions(&unreadable_layer, fs::Permissions::from_mode(0o000)).unwrap();

        let result = store.scan_all_shared_layers(ShareMode::Bind);

        // Restore permissions before assertions/drop so cleanup always succeeds cleanly.
        let _ = fs::set_permissions(&unreadable_bp, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&unreadable_layer, fs::Permissions::from_mode(0o700));

        let (layers, warnings) = result.unwrap();
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].key, good_key);
        let warned_paths: Vec<&Path> = warnings.iter().map(|(p, _)| p.as_path()).collect();
        assert_eq!(
            warned_paths,
            vec![unreadable_layer.as_path(), unreadable_bp.as_path()],
            "expected warnings for unreadable layer and bp dirs, got: {warnings:?}"
        );
        for (path, reason) in &warnings {
            assert!(
                reason.to_lowercase().contains("permission"),
                "expected permission error warning for {}, got: {reason}",
                path.display()
            );
        }
    }
}
