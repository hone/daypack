use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::cnb::{
    self, AnalyzedBuildpackMetadata, AnalyzedLayerMetadata, AnalyzedLayersMetadata, AnalyzedToml,
    BuildpackId, EscapedBuildpackId, GroupToml, LayerName, LayerToml, PlanToml,
};
use crate::error::{DaypackError, Result};
use crate::fsutil;

/// Default path where `daypack` mounts itself read-only inside the build container.
pub const CONTAINER_DAYPACK_PATH: &str = "/cnb/daypack";

/// Default mount directory where `daypack` mounts a `--creator-image` OCI image read-only.
pub const CONTAINER_DAYPACK_IMAGE_DIR: &str = "/cnb/daypack-bin";

/// Entrypoint path executed inside a mounted `--creator-image` OCI image.
pub const CONTAINER_DAYPACK_IMAGE_ENTRYPOINT: &str = "/cnb/daypack-bin/daypack";

/// Default path where `daypack` mounts the optional read-only `CNB_CACHE_DIR` inside the build container.
pub const CONTAINER_CACHE_DIR: &str = "/cnb/daypack-cache";

/// Filename of the shared-layer pool manifest written inside `CNB_CACHE_DIR`.
pub const SHARED_LAYERS_FILENAME: &str = "shared-layers.toml";

/// Exit code returned by `daypack creator-lite` when `restore_layers` selected one or more
/// `cache = true` shared layers that must be CoW-hydrated on the host before launching `builder`.
///
/// Chosen outside all CNB lifecycle exit code ranges (`1-19`, `20-29`, `40-49`, `50-59`, `100`).
pub const HYDRATION_EXIT_CODE: i32 = 75;

/// Outcome returned by [`run_creator_lite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreatorLiteOutcome {
    /// `detector`, `restore_layers`, and `builder` all completed inside the single container.
    Completed,
    /// `detector` and `restore_layers` completed, recorded winning `cache = true` opaque handles
    /// in standard `/layers/analyzed.toml`, and exited early so the host can CoW-hydrate them
    /// before launching `/cnb/lifecycle/builder`.
    NeedsHydration,
}

/// Host-minted opaque allowlist handle passed between host `analyze`, in-container
/// `restore_layers`, and host hydration / `export` (`"p<n>"` or `"s<n>"`, canonical decimal).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum RestoreHandle {
    /// Handle for a prior-project launch layer seeded into `analyzed.toml` (`"p0"`, `"p1"`, ...).
    Prior(usize),
    /// Handle for a shared-store candidate layer seeded into `shared-layers.toml` (`"s0"`, `"s1"`, ...).
    Shared(usize),
}

impl fmt::Display for RestoreHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prior(n) => write!(f, "p{n}"),
            Self::Shared(n) => write!(f, "s{n}"),
        }
    }
}

impl FromStr for RestoreHandle {
    type Err = DaypackError;

    fn from_str(s: &str) -> Result<Self> {
        let invalid = || {
            DaypackError::InvalidConfig(format!(
                "invalid restore handle `{s}`: expected canonical `p<n>` or `s<n>`"
            ))
        };

        let (is_shared, digits) = if let Some(rest) = s.strip_prefix('p') {
            (false, rest)
        } else if let Some(rest) = s.strip_prefix('s') {
            (true, rest)
        } else {
            return Err(invalid());
        };

        if digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || (digits.len() > 1 && digits.starts_with('0'))
        {
            return Err(invalid());
        }

        let index = digits.parse::<usize>().map_err(|_| invalid())?;
        Ok(if is_shared {
            Self::Shared(index)
        } else {
            Self::Prior(index)
        })
    }
}

impl TryFrom<String> for RestoreHandle {
    type Error = DaypackError;

    fn try_from(value: String) -> Result<Self> {
        Self::from_str(&value)
    }
}

impl TryFrom<&str> for RestoreHandle {
    type Error = DaypackError;

    fn try_from(value: &str) -> Result<Self> {
        Self::from_str(value)
    }
}

impl From<RestoreHandle> for String {
    fn from(value: RestoreHandle) -> Self {
        value.to_string()
    }
}

/// Multi-version shared-layer pool manifest written by host `analyze` into read-only `CNB_CACHE_DIR`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedLayersToml {
    /// Ordered list of eligible shared layers (most recent first per buildpack/layer).
    #[serde(default)]
    pub layers: Vec<SharedLayerEntry>,
}

/// A single shared layer entry inside `CNB_CACHE_DIR/shared-layers.toml` (zero host paths).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedLayerEntry {
    /// Opaque handle resolved back against the host's in-memory allowlist during hydration or `export`.
    pub id: RestoreHandle,
    /// Escaped CNB buildpack ID (e.g. `"hone_toy-jq"`).
    pub buildpack: EscapedBuildpackId,
    /// Layer name (e.g. `"jq"`).
    pub name: LayerName,
    /// Whether this shared layer has `cache = true` and requires host-side directory hydration.
    #[serde(default)]
    pub cache: bool,
    /// Optional SBOM directory path relative to `CNB_CACHE_DIR` (e.g. `"sboms/s0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_dir: Option<String>,
    /// Free-form `[metadata]` table copied from `shared/<bp>/<layer>/<digest>/layer.toml`.
    #[serde(default, skip_serializing_if = "toml::Table::is_empty")]
    pub metadata: toml::Table,
}

/// Host hydration request returned in-memory by [`restore_layers`] (and mirrored as standard
/// `cache = true` entries in `/layers/analyzed.toml` `[metadata.buildpacks]` with opaque `sha` IDs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HydrationRequest {
    /// Ordered list of `cache = true` shared layers to hydrate on the host.
    pub entries: Vec<HydrationRequestEntry>,
}

/// A single opaque `cache = true` layer hydration item (zero host paths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydrationRequestEntry {
    /// Escaped CNB buildpack ID (e.g. `"hone_mise"`).
    pub buildpack: EscapedBuildpackId,
    /// Layer name (e.g. `"tool-rust"`).
    pub layer: LayerName,
    /// Opaque allowlist handle copied from `SharedLayerEntry::id`.
    pub id: RestoreHandle,
}

/// Configuration for [`run_creator_lite`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatorLiteOptions {
    /// Path to CNB `/layers` directory (`CNB_LAYERS_DIR`, default `/layers`).
    pub layers_dir: PathBuf,
    /// Optional read-only `CNB_CACHE_DIR` containing `shared-layers.toml` and `sboms/`.
    pub cache_dir: Option<PathBuf>,
    /// Path to unmodified CNB `detector` binary (default `/cnb/lifecycle/detector`).
    pub detector_path: PathBuf,
    /// Path to unmodified CNB `builder` binary (default `/cnb/lifecycle/builder`).
    pub builder_path: PathBuf,
}

impl Default for CreatorLiteOptions {
    fn default() -> Self {
        Self {
            layers_dir: PathBuf::from("/layers"),
            cache_dir: None,
            detector_path: PathBuf::from("/cnb/lifecycle/detector"),
            builder_path: PathBuf::from("/cnb/lifecycle/builder"),
        }
    }
}

#[derive(Debug, Clone)]
enum SbomSource {
    /// Standard CNB prior-project staging: `<layers>/sbom/launch/<escaped-bp>/<layer>/sbom.<ext>`.
    LaunchStaging(PathBuf),
    /// Read-only shared-pool SBOM directory: `<cache_dir>/<sbom_dir>/<layer>.sbom.<ext>`.
    SharedCache(PathBuf),
}

#[derive(Debug, Clone)]
struct StoredLayer {
    id: RestoreHandle,
    metadata: toml::Table,
    cache: bool,
    sbom_source: Option<SbomSource>,
}

impl StoredLayer {
    fn to_analyzed_metadata(&self, cache: bool) -> AnalyzedLayerMetadata {
        AnalyzedLayerMetadata {
            sha: self.id.to_string(),
            metadata: self.metadata.clone(),
            build: false,
            launch: !cache,
            cache,
        }
    }
}

/// Executes the `detect` → `restore` → (`builder` | early hydration exit) pipeline using
/// unmodified `/cnb/lifecycle/detector` and `/cnb/lifecycle/builder` binaries.
pub fn run_creator_lite(opts: &CreatorLiteOptions) -> Result<CreatorLiteOutcome> {
    run_phase_binary("detector", &opts.detector_path)?;
    let hydration = restore_layers(&opts.layers_dir, opts.cache_dir.as_deref())?;
    if !hydration.entries.is_empty() {
        return Ok(CreatorLiteOutcome::NeedsHydration);
    }
    run_phase_binary("builder", &opts.builder_path)?;
    Ok(CreatorLiteOutcome::Completed)
}

/// Executes CNB `restore` in-process against `layers_dir` (and optional read-only `cache_dir`),
/// reading `group.toml`, `plan.toml`, `analyzed.toml`, and `shared-layers.toml`, cleaning layers per
/// CNB 8-row rules, seeding `<layer>.toml` (minus `[types]`) + SBOMs, updating `analyzed.toml`
/// `[metadata.buildpacks]` with the winning opaque `sha` per restored layer, and returning any
/// `cache = true` shared layers requiring host-side CoW hydration.
pub fn restore_layers(layers_dir: &Path, cache_dir: Option<&Path>) -> Result<HydrationRequest> {
    // Step 1: Enforce spec/buildpack.md:280 cleanup (including SBOM files) on every buildpack dir,
    // capturing kept local `cache = true` layer metadata for strict exact matching.
    let mut local_cache_layers: BTreeMap<EscapedBuildpackId, BTreeMap<LayerName, toml::Table>> =
        BTreeMap::new();
    for entry in fsutil::sorted_dir_entries_if_exists(layers_dir)? {
        let bp_path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = fs::symlink_metadata(&bp_path).map_err(fsutil::io_err(&bp_path))?;
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        // Skips CNB-reserved `/layers` directories (`app`, `config`, `generated`, `sbom`) and invalid entries.
        let Ok(escaped_bp) = EscapedBuildpackId::new(name) else {
            continue;
        };
        let kept = clean_bp_layers_for_restore(&bp_path)?;
        if !kept.is_empty() {
            local_cache_layers.insert(escaped_bp, kept);
        }
    }

    // Step 2: Load CNB group/plan/analyzed inputs (no symlink traversal) and optional RO shared-layer pool.
    let group: GroupToml = fsutil::read_toml_no_follow(&layers_dir.join("group.toml"))?;
    let plan_path = layers_dir.join("plan.toml");
    let plan: PlanToml = match fs::symlink_metadata(&plan_path) {
        Ok(_) => fsutil::read_toml_no_follow(&plan_path)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => PlanToml::default(),
        Err(err) => return Err(fsutil::io_err(&plan_path)(err)),
    };
    let analyzed_path = layers_dir.join("analyzed.toml");
    let mut analyzed: AnalyzedToml = fsutil::read_toml_no_follow(&analyzed_path)?;

    let shared_pool: SharedLayersToml = match cache_dir {
        Some(dir) => {
            let path = dir.join(SHARED_LAYERS_FILENAME);
            if path.is_file() {
                fsutil::read_toml(&path)?
            } else {
                SharedLayersToml::default()
            }
        }
        None => SharedLayersToml::default(),
    };

    let sbom_dir = layers_dir.join("sbom");
    fsutil::ensure_real_dir_or_missing(&sbom_dir)?;
    let sbom_launch_root = sbom_dir.join("launch");
    fsutil::ensure_real_dir_or_missing(&sbom_launch_root)?;

    // Step 3: For each detected buildpack, resolve local/prior/shared candidates via strict exact
    // matching (M1) against scoped plan.toml requirements.
    let mut restored_buildpacks: Vec<AnalyzedBuildpackMetadata> = Vec::new();
    let mut hydration = HydrationRequest::default();

    for elem in &group.group {
        let escaped_bp = elem.id.escaped();
        let bp_dir = layers_dir.join(&escaped_bp);
        fsutil::ensure_real_dir_or_missing(&bp_dir)?;

        let bp_local_cache = local_cache_layers.get(&escaped_bp);
        let collected = collect_stored_layers(
            &escaped_bp,
            analyzed.metadata.as_ref(),
            &shared_pool,
            &sbom_launch_root,
            cache_dir,
        )?;

        let reqs = plan_requirements_for_bp(&plan, &elem.id);
        let actions =
            select_bp_restore_actions(&reqs, bp_local_cache, &collected.prior, &collected.shared);

        let mut restored_bp_layers: BTreeMap<LayerName, AnalyzedLayerMetadata> = BTreeMap::new();
        for action in actions {
            match action {
                RestoreAction::RestoreMetadata {
                    layer_name,
                    layer,
                    remove_stale_local,
                } => {
                    restore_metadata_and_sboms(&bp_dir, &layer_name, layer, remove_stale_local)?;
                    restored_bp_layers.insert(layer_name, layer.to_analyzed_metadata(false));
                }
                RestoreAction::RequestHydration { layer_name, layer } => {
                    hydration.entries.push(HydrationRequestEntry {
                        buildpack: escaped_bp.clone(),
                        layer: layer_name.clone(),
                        id: layer.id,
                    });
                    restored_bp_layers.insert(layer_name, layer.to_analyzed_metadata(true));
                }
            }
        }

        if !restored_bp_layers.is_empty() {
            restored_buildpacks.push(AnalyzedBuildpackMetadata {
                key: elem.id.clone(),
                version: elem.version.clone(),
                layers: restored_bp_layers,
            });
        }
    }

    // Step 4: Clean up /layers/sbom/launch/ (and empty /layers/sbom/) so /layers stays clean.
    cleanup_sbom_launch_staging(layers_dir)?;

    // Step 5: Rewrite /layers/analyzed.toml [metadata.buildpacks] with the winning restored handles.
    analyzed.metadata = if restored_buildpacks.is_empty() {
        None
    } else {
        Some(AnalyzedLayersMetadata {
            buildpacks: restored_buildpacks,
        })
    };
    fsutil::write_toml_atomic(&analyzed_path, &analyzed)?;

    Ok(hydration)
}

fn run_phase_binary(name: &str, binary_path: &Path) -> Result<()> {
    let status = Command::new(binary_path)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(fsutil::io_err(binary_path))?;

    if !status.success() {
        return Err(DaypackError::ContainerFailed {
            command: name.to_string(),
            exit_code: Some(fsutil::status_exit_code(status)),
            stderr: String::new(),
        });
    }
    Ok(())
}

enum RestoreAction<'a> {
    RestoreMetadata {
        layer_name: LayerName,
        layer: &'a StoredLayer,
        remove_stale_local: bool,
    },
    RequestHydration {
        layer_name: LayerName,
        layer: &'a StoredLayer,
    },
}

fn select_bp_restore_actions<'a>(
    reqs: &[(&str, &toml::Table)],
    bp_local_cache: Option<&BTreeMap<LayerName, toml::Table>>,
    prior_layers: &'a BTreeMap<LayerName, StoredLayer>,
    shared_layers: &'a [(LayerName, StoredLayer)],
) -> Vec<RestoreAction<'a>> {
    let mut layer_names: BTreeSet<LayerName> = prior_layers.keys().cloned().collect();
    if let Some(local) = bp_local_cache {
        layer_names.extend(local.keys().cloned());
    }

    let mut satisfied_reqs: BTreeSet<usize> = BTreeSet::new();
    let mut resolved_layers: BTreeSet<LayerName> = BTreeSet::new();
    let mut actions: Vec<RestoreAction<'a>> = Vec::new();

    // Pass 1: resolve local `cache = true` and prior `analyzed.toml` exact matches first,
    // recording every satisfied requirement index so renamed local layers prevent duplicate
    // hydration of older `shared/` layers for the same requirement.
    for layer_name in &layer_names {
        let local_meta = bp_local_cache.and_then(|m| m.get(layer_name));
        let prior = prior_layers.get(layer_name);

        if let Some(meta) = local_meta {
            let matched = matching_req_indices(meta, reqs, layer_name.as_str(), None);
            if !matched.is_empty() {
                satisfied_reqs.extend(matched);
                resolved_layers.insert(layer_name.clone());
                continue;
            }
        }

        if let Some(p) = prior {
            let matched = matching_req_indices(&p.metadata, reqs, layer_name.as_str(), None);
            if !matched.is_empty() {
                satisfied_reqs.extend(matched);
                resolved_layers.insert(layer_name.clone());
                actions.push(RestoreAction::RestoreMetadata {
                    layer_name: layer_name.clone(),
                    layer: p,
                    remove_stale_local: local_meta.is_some(),
                });
            }
        }
    }

    // Pass 2a: walk pre-filtered `shared_layers` in newest-first recency order so renamed
    // layer names compete by recency rather than alphabetical order.
    for (layer_name, matched) in shared_layers {
        if resolved_layers.contains(layer_name) {
            continue;
        }
        let indices = matching_req_indices(
            &matched.metadata,
            reqs,
            layer_name.as_str(),
            Some(&satisfied_reqs),
        );
        if indices.is_empty() {
            continue;
        }
        satisfied_reqs.extend(indices);
        resolved_layers.insert(layer_name.clone());
        let local_meta = bp_local_cache.and_then(|m| m.get(layer_name));
        if matched.cache {
            actions.push(RestoreAction::RequestHydration {
                layer_name: layer_name.clone(),
                layer: matched,
            });
        } else {
            actions.push(RestoreAction::RestoreMetadata {
                layer_name: layer_name.clone(),
                layer: matched,
                remove_stale_local: local_meta.is_some(),
            });
        }
    }

    // Pass 2b: keep unresolved same-project local/prior layers per CNB semantics (zero bleed).
    for layer_name in layer_names {
        if resolved_layers.contains(&layer_name) {
            continue;
        }
        if bp_local_cache.is_some_and(|m| m.contains_key(&layer_name)) {
            continue;
        }
        if let Some(p) = prior_layers.get(&layer_name) {
            actions.push(RestoreAction::RestoreMetadata {
                layer_name,
                layer: p,
                remove_stale_local: false,
            });
        }
    }

    actions
}

struct CollectedStoredLayers {
    prior: BTreeMap<LayerName, StoredLayer>,
    shared: Vec<(LayerName, StoredLayer)>,
}

fn collect_stored_layers(
    escaped_bp: &EscapedBuildpackId,
    analyzed_meta: Option<&AnalyzedLayersMetadata>,
    shared_pool: &SharedLayersToml,
    sbom_launch_root: &Path,
    cache_dir: Option<&Path>,
) -> Result<CollectedStoredLayers> {
    let mut prior_layers: BTreeMap<LayerName, StoredLayer> = BTreeMap::new();
    let mut shared_layers: Vec<(LayerName, StoredLayer)> = Vec::new();
    let mut seen_shared: BTreeSet<(LayerName, RestoreHandle)> = BTreeSet::new();
    let bp_sbom_root = sbom_launch_root.join(escaped_bp);
    fsutil::ensure_real_dir_or_missing(&bp_sbom_root)?;

    // 1. Prior-project launch-only layers from standard analyzed.toml.
    if let Some(meta) = analyzed_meta {
        for bp in &meta.buildpacks {
            if bp.key.escaped() != *escaped_bp {
                continue;
            }
            for (layer_name, layer) in &bp.layers {
                let Ok(handle) = layer.sha.parse::<RestoreHandle>() else {
                    continue;
                };
                let staging_dir = bp_sbom_root.join(layer_name);
                fsutil::ensure_real_dir_or_missing(&staging_dir)?;
                prior_layers.insert(
                    layer_name.clone(),
                    StoredLayer {
                        id: handle,
                        metadata: layer.metadata.clone(),
                        cache: layer.cache,
                        sbom_source: staging_dir
                            .is_dir()
                            .then_some(SbomSource::LaunchStaging(staging_dir)),
                    },
                );
            }
        }
    }

    // 2. Shared-pool layers from optional RO CNB_CACHE_DIR/shared-layers.toml (newest first).
    for entry in &shared_pool.layers {
        if entry.buildpack != *escaped_bp {
            continue;
        }
        if !seen_shared.insert((entry.name.clone(), entry.id)) {
            continue;
        }
        let sbom_source = resolve_safe_cache_sbom_dir(cache_dir, entry.sbom_dir.as_deref())
            .map(SbomSource::SharedCache);
        shared_layers.push((
            entry.name.clone(),
            StoredLayer {
                id: entry.id,
                metadata: entry.metadata.clone(),
                cache: entry.cache,
                sbom_source,
            },
        ));
    }

    Ok(CollectedStoredLayers {
        prior: prior_layers,
        shared: shared_layers,
    })
}

fn restore_metadata_and_sboms(
    bp_dir: &Path,
    layer_name: &LayerName,
    layer: &StoredLayer,
    remove_stale_local: bool,
) -> Result<()> {
    fsutil::ensure_real_dir_or_missing(bp_dir)?;
    fs::create_dir_all(bp_dir).map_err(fsutil::io_err(bp_dir))?;
    let toml_path = bp_dir.join(format!("{layer_name}.toml"));
    if remove_stale_local {
        fsutil::remove_entry_no_follow(&bp_dir.join(layer_name))?;
        if toml_path.exists() {
            fs::remove_file(&toml_path).map_err(fsutil::io_err(&toml_path))?;
        }
        fsutil::remove_layer_sboms(bp_dir, layer_name)?;
    }
    let restored_toml = LayerToml {
        types: None,
        metadata: layer.metadata.clone(),
    };
    fsutil::write_toml_atomic(&toml_path, &restored_toml)?;
    if let Some(sbom_src) = &layer.sbom_source {
        restore_layer_sboms(sbom_src, bp_dir, layer_name)?;
    }
    Ok(())
}

fn resolve_safe_cache_sbom_dir(cache_dir: Option<&Path>, rel: Option<&str>) -> Option<PathBuf> {
    let (base, rel_str) = (cache_dir?, rel?);
    if rel_str.is_empty() {
        return None;
    }
    let rel_path = Path::new(rel_str);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return None;
    }
    let full = base.join(rel_path);
    full.is_dir().then_some(full)
}

fn restore_layer_sboms(source: &SbomSource, bp_dir: &Path, layer_name: &LayerName) -> Result<()> {
    match source {
        SbomSource::LaunchStaging(dir) => fsutil::restore_launch_sboms(dir, bp_dir, layer_name),
        SbomSource::SharedCache(dir) => fsutil::copy_layer_sboms(dir, bp_dir, layer_name),
    }
}

fn cleanup_sbom_launch_staging(layers_dir: &Path) -> Result<()> {
    let sbom_dir = layers_dir.join("sbom");
    fsutil::ensure_real_dir_or_missing(&sbom_dir)?;
    let launch_dir = sbom_dir.join("launch");
    fsutil::remove_entry_no_follow(&launch_dir)?;
    if sbom_dir.is_dir() && fsutil::sorted_dir_entries_if_exists(&sbom_dir)?.is_empty() {
        fs::remove_dir(&sbom_dir).map_err(fsutil::io_err(&sbom_dir))?;
    }
    Ok(())
}

fn clean_bp_layers_for_restore(bp_dir: &Path) -> Result<BTreeMap<LayerName, toml::Table>> {
    fsutil::ensure_real_dir_or_missing(bp_dir)?;
    let mut keep_cache_layers: BTreeMap<LayerName, toml::Table> = BTreeMap::new();

    for entry in fsutil::sorted_dir_entries_if_exists(bp_dir)? {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = fs::symlink_metadata(&path).map_err(fsutil::io_err(&path))?;
        let ft = meta.file_type();

        if name.ends_with(".ignore") && (ft.is_symlink() || ft.is_dir()) {
            fsutil::remove_entry_no_follow(&path)?;
            continue;
        }

        if ft.is_file()
            && let Some(layer_name) = fsutil::layer_name_from_toml(&name)
        {
            let layer_name = layer_name?;
            let layer_toml: LayerToml = fsutil::read_toml_no_follow(&path)?;
            let layer_dir = bp_dir.join(&layer_name);
            let has_real_dir = fs::symlink_metadata(&layer_dir)
                .is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink());
            if layer_toml.flags().cache && has_real_dir {
                // Keep real directory and SBOMs in place, stripping [types] per spec/buildpack.md:314.
                fsutil::write_toml_atomic(&path, &layer_toml.without_types())?;
                keep_cache_layers.insert(layer_name, layer_toml.metadata);
            } else {
                fs::remove_file(&path).map_err(fsutil::io_err(&path))?;
                fsutil::remove_layer_sboms(bp_dir, &layer_name)?;
                fsutil::remove_entry_no_follow(&layer_dir)?;
            }
        }
    }

    // Remove leftover layer subdirectories/symlinks and non-cached `<layer>.sbom.*` files.
    for entry in fsutil::sorted_dir_entries_if_exists(bp_dir)? {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = fs::symlink_metadata(&path).map_err(fsutil::io_err(&path))?;
        let ft = meta.file_type();
        if ft.is_symlink() || ft.is_dir() {
            if !keep_cache_layers.contains_key(name.as_str()) {
                fsutil::remove_entry_no_follow(&path)?;
            }
        } else if ft.is_file()
            && let Some((layer_name, _)) = name.split_once(".sbom.")
            && !keep_cache_layers.contains_key(layer_name)
        {
            fs::remove_file(&path).map_err(fsutil::io_err(&path))?;
        }
    }

    Ok(keep_cache_layers)
}

fn target_provide_name<'a>(layer_meta: &'a toml::Table, layer_name: &'a str) -> &'a str {
    cnb::layer_provides(layer_meta).unwrap_or(layer_name)
}

fn plan_requirements_for_bp<'a>(
    plan: &'a PlanToml,
    bp_id: &BuildpackId,
) -> Vec<(&'a str, &'a toml::Table)> {
    let mut reqs: Vec<(&'a str, &'a toml::Table)> = Vec::new();
    for entry in &plan.entries {
        if !entry.providers.is_empty() && !entry.providers.iter().any(|p| p.id == *bp_id) {
            continue;
        }
        if !entry.requires.is_empty() {
            for req in &entry.requires {
                reqs.push((req.name.as_str(), &req.metadata));
            }
        } else if !entry.name.is_empty() || !entry.metadata.is_empty() {
            reqs.push((entry.name.as_str(), &entry.metadata));
        }
    }
    reqs
}

fn metadata_matches_exact(
    layer_meta: &toml::Table,
    req_name: &str,
    req_meta: &toml::Table,
    layer_name: &str,
) -> bool {
    if req_name != target_provide_name(layer_meta, layer_name) {
        return false;
    }
    let identity = cnb::strip_daypack_keys(layer_meta);
    identity == *req_meta
}

fn matching_req_indices(
    layer_meta: &toml::Table,
    reqs: &[(&str, &toml::Table)],
    layer_name: &str,
    skip: Option<&BTreeSet<usize>>,
) -> Vec<usize> {
    reqs.iter()
        .enumerate()
        .filter(|(idx, (req_name, req_meta))| {
            skip.is_none_or(|s| !s.contains(idx))
                && metadata_matches_exact(layer_meta, req_name, req_meta, layer_name)
        })
        .map(|(idx, _)| idx)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::cnb::{AnalyzedRunImage, PlanEntry, PlanProvider, PlanRequire, TargetData};

    fn matches_any_req(
        layer_meta: &toml::Table,
        reqs: &[(&str, &toml::Table)],
        layer_name: &str,
    ) -> bool {
        !matching_req_indices(layer_meta, reqs, layer_name, None).is_empty()
    }

    static CREATOR_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(tag: &str) -> Self {
            let seq = CREATOR_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "daypack-creator-unit-{tag}-{}-{seq}",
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

    fn base_analyzed(meta: Option<AnalyzedLayersMetadata>) -> AnalyzedToml {
        AnalyzedToml {
            run_image: AnalyzedRunImage {
                image: cnb::DEFAULT_BASE_IMAGE.to_string(),
                target: TargetData {
                    os: "linux".to_string(),
                    arch: "amd64".to_string(),
                    distro: None,
                },
            },
            metadata: meta,
        }
    }

    fn version_table(ver: &str) -> toml::Table {
        let mut t = toml::Table::new();
        t.insert("version".to_string(), toml::Value::String(ver.to_string()));
        t.insert("daypack_share".to_string(), toml::Value::Boolean(true));
        t
    }

    #[test]
    fn restore_layers_prefers_prior_analyzed_on_tie_and_selects_shared_on_plan_match() {
        let tmp = TestTempDir::new("scoring");
        let layers = tmp.path().join("layers");
        let cache = tmp.path().join("cache");
        fs::create_dir_all(&layers).unwrap();
        fs::create_dir_all(cache.join("sboms/s0")).unwrap();
        fs::write(
            cache.join("sboms/s0/jq.sbom.cdx.json"),
            r#"{"bom":"shared-1.7.1"}"#,
        )
        .unwrap();

        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"hone/toy-jq\"\nversion = \"0.1.0\"\napi = \"0.12\"\n",
        )
        .unwrap();

        // Prior project has jq 1.7 ("p0") + staged launch SBOM.
        let sbom_launch = layers.join("sbom/launch/hone_toy-jq/jq");
        fs::create_dir_all(&sbom_launch).unwrap();
        fs::write(sbom_launch.join("sbom.cdx.json"), r#"{"bom":"prior-1.7"}"#).unwrap();

        let mut prior_layers = BTreeMap::new();
        prior_layers.insert(
            LayerName::new("jq").unwrap(),
            AnalyzedLayerMetadata {
                sha: "p0".to_string(),
                metadata: version_table("1.7"),
                build: false,
                launch: true,
                cache: false,
            },
        );
        let analyzed = base_analyzed(Some(AnalyzedLayersMetadata {
            buildpacks: vec![AnalyzedBuildpackMetadata {
                key: BuildpackId::new("hone/toy-jq").unwrap(),
                version: "0.1.0".to_string(),
                layers: prior_layers,
            }],
        }));
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &analyzed).unwrap();

        // Shared pool has jq 1.7.1 ("s0").
        let shared = SharedLayersToml {
            layers: vec![SharedLayerEntry {
                id: RestoreHandle::Shared(0),
                buildpack: EscapedBuildpackId::new("hone_toy-jq").unwrap(),
                name: LayerName::new("jq").unwrap(),
                cache: false,
                sbom_dir: Some("sboms/s0".to_string()),
                metadata: version_table("1.7.1"),
            }],
        };
        fsutil::write_toml_atomic(&cache.join(SHARED_LAYERS_FILENAME), &shared).unwrap();

        // Case A: Empty plan -> prior project ("p0", 1.7) wins tie and restores prior SBOM.
        fs::write(layers.join("plan.toml"), "").unwrap();
        restore_layers(&layers, Some(&cache)).unwrap();
        let after_tie: AnalyzedToml = fsutil::read_toml(&layers.join("analyzed.toml")).unwrap();
        assert_eq!(
            after_tie.metadata.unwrap().buildpacks[0].layers["jq"].sha,
            "p0"
        );
        assert_eq!(
            fs::read_to_string(layers.join("hone_toy-jq/jq.sbom.cdx.json")).unwrap(),
            r#"{"bom":"prior-1.7"}"#
        );
        assert!(!layers.join("sbom").exists());

        // Case B: Plan requests 1.7.1 -> shared layer ("s0") wins and restores shared SBOM!
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &analyzed).unwrap();
        fs::write(
            layers.join("plan.toml"),
            "[[entries]]\nname = \"jq\"\n\n[entries.metadata]\nversion = \"1.7.1\"\n",
        )
        .unwrap();
        restore_layers(&layers, Some(&cache)).unwrap();
        let after_match: AnalyzedToml = fsutil::read_toml(&layers.join("analyzed.toml")).unwrap();
        assert_eq!(
            after_match.metadata.unwrap().buildpacks[0].layers["jq"].sha,
            "s0"
        );
        let jq_toml: LayerToml = fsutil::read_toml(&layers.join("hone_toy-jq/jq.toml")).unwrap();
        assert!(jq_toml.types.is_none());
        assert_eq!(
            jq_toml
                .metadata
                .get("version")
                .and_then(toml::Value::as_str),
            Some("1.7.1")
        );
        assert_eq!(
            fs::read_to_string(layers.join("hone_toy-jq/jq.sbom.cdx.json")).unwrap(),
            r#"{"bom":"shared-1.7.1"}"#
        );
    }

    #[test]
    fn strict_match_ignores_other_buildpacks_plan_entries() {
        let mut other_meta = toml::Table::new();
        other_meta.insert("version".into(), toml::Value::String("1.7.1".into()));
        let plan = PlanToml {
            entries: vec![PlanEntry {
                providers: vec![PlanProvider {
                    id: BuildpackId::new("other/buildpack").unwrap(),
                    version: "1.0.0".to_string(),
                    extension: false,
                }],
                requires: vec![PlanRequire {
                    name: "other-tool".to_string(),
                    metadata: other_meta,
                }],
                ..Default::default()
            }],
        };

        let reqs = plan_requirements_for_bp(&plan, &BuildpackId::new("hone/toy-jq").unwrap());
        assert!(reqs.is_empty());
        assert!(!matches_any_req(&version_table("1.7.1"), &reqs, "jq"));
    }

    #[test]
    fn strict_match_prevents_same_version_cross_layer_bleed_and_honors_daypack_provides() {
        let tmp = TestTempDir::new("provide-binding");
        let layers = tmp.path().join("layers");
        let cache = tmp.path().join("cache");
        fs::create_dir_all(&layers).unwrap();
        fs::create_dir_all(&cache).unwrap();

        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"hone/mise\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &base_analyzed(None)).unwrap();

        let mut rust_meta = version_table("1.85.0");
        rust_meta.insert(
            "daypack_provides".into(),
            toml::Value::String("rust".into()),
        );
        let shared = SharedLayersToml {
            layers: vec![
                // Same version "1.7" as requested `tool-yq`, must NOT match!
                SharedLayerEntry {
                    id: RestoreHandle::Shared(0),
                    buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                    name: LayerName::new("tool-jq").unwrap(),
                    cache: true,
                    sbom_dir: None,
                    metadata: version_table("1.7"),
                },
                // Layer "toolchain" explicitly declares `daypack_provides = "rust"`.
                SharedLayerEntry {
                    id: RestoreHandle::Shared(1),
                    buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                    name: LayerName::new("toolchain").unwrap(),
                    cache: true,
                    sbom_dir: None,
                    metadata: rust_meta,
                },
            ],
        };
        fsutil::write_toml_atomic(&cache.join(SHARED_LAYERS_FILENAME), &shared).unwrap();

        fs::write(
            layers.join("plan.toml"),
            concat!(
                "[[entries]]\nname = \"tool-yq\"\n\n[entries.metadata]\nversion = \"1.7\"\n\n",
                "[[entries]]\n[[entries.requires]]\nname = \"rust\"\n\n[entries.requires.metadata]\nversion = \"1.85.0\"\n",
            ),
        )
        .unwrap();

        let req = restore_layers(&layers, Some(&cache)).unwrap();
        assert_eq!(
            req.entries,
            vec![HydrationRequestEntry {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("toolchain").unwrap(),
                id: RestoreHandle::Shared(1),
            }],
            "tool-jq must not bleed into tool-yq on matching version, and daypack_provides must bind toolchain -> rust"
        );
    }

    #[test]
    fn restore_layers_removes_stale_local_cache_on_prior_match() {
        let tmp = TestTempDir::new("prior-clears-local");
        let layers = tmp.path().join("layers");
        let bp_dir = layers.join("hone_toy-jq");
        fs::create_dir_all(bp_dir.join("jq")).unwrap();
        fs::write(bp_dir.join("jq/bin"), "stale-v2").unwrap();
        fs::write(bp_dir.join("jq.sbom.spdx.json"), "stale-sbom").unwrap();
        fsutil::write_toml_atomic(
            &bp_dir.join("jq.toml"),
            &LayerToml {
                types: Some(crate::cnb::LayerTypes {
                    launch: true,
                    build: true,
                    cache: true,
                }),
                metadata: version_table("2.0"),
            },
        )
        .unwrap();

        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"hone/toy-jq\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let mut prior_layers = BTreeMap::new();
        prior_layers.insert(
            LayerName::new("jq").unwrap(),
            AnalyzedLayerMetadata {
                sha: "p0".to_string(),
                metadata: version_table("1.0"),
                build: false,
                launch: true,
                cache: false,
            },
        );
        fsutil::write_toml_atomic(
            &layers.join("analyzed.toml"),
            &base_analyzed(Some(AnalyzedLayersMetadata {
                buildpacks: vec![AnalyzedBuildpackMetadata {
                    key: BuildpackId::new("hone/toy-jq").unwrap(),
                    version: "0.1.0".to_string(),
                    layers: prior_layers,
                }],
            })),
        )
        .unwrap();
        fs::write(
            layers.join("plan.toml"),
            "[[entries]]\nname = \"jq\"\n\n[entries.metadata]\nversion = \"1.0\"\n",
        )
        .unwrap();

        let req = restore_layers(&layers, None).unwrap();
        assert!(req.entries.is_empty());
        assert!(
            !bp_dir.join("jq").exists(),
            "stale local cache=true dir must be deleted when prior layer matches"
        );
        assert!(!bp_dir.join("jq.sbom.spdx.json").exists());
        let toml: LayerToml = fsutil::read_toml(&bp_dir.join("jq.toml")).unwrap();
        assert_eq!(
            toml.metadata.get("version").and_then(toml::Value::as_str),
            Some("1.0")
        );
    }

    #[test]
    fn metadata_matches_exact_ignores_daypack_keys_and_rejects_partial_or_extra_keys() {
        let mut layer_meta = toml::Table::new();
        layer_meta.insert("version".into(), toml::Value::String("1.82.0".into()));
        layer_meta.insert(
            "target".into(),
            toml::Value::String("x86_64-unknown-linux-gnu".into()),
        );
        layer_meta.insert("daypack_share".into(), toml::Value::Boolean(true));
        layer_meta.insert(
            "daypack_notes".into(),
            toml::Value::String("ignored".into()),
        );

        // Exact match ignoring daypack_* keys.
        let mut exact_req = toml::Table::new();
        exact_req.insert("version".into(), toml::Value::String("1.82.0".into()));
        exact_req.insert(
            "target".into(),
            toml::Value::String("x86_64-unknown-linux-gnu".into()),
        );
        assert!(metadata_matches_exact(
            &layer_meta,
            "tool-rust",
            &exact_req,
            "tool-rust"
        ));

        // Partial match (same version, wrong target) must be rejected.
        let mut wrong_target = exact_req.clone();
        wrong_target.insert(
            "target".into(),
            toml::Value::String("aarch64-unknown-linux-gnu".into()),
        );
        assert!(!metadata_matches_exact(
            &layer_meta,
            "tool-rust",
            &wrong_target,
            "tool-rust"
        ));

        // Extra unrequested key (`components`) on layer must be rejected.
        let mut with_extra = layer_meta.clone();
        with_extra.insert("components".into(), toml::Value::String("clippy".into()));
        assert!(!metadata_matches_exact(
            &with_extra,
            "tool-rust",
            &exact_req,
            "tool-rust"
        ));

        // Empty req.metadata matches iff req.name == layer_name AND stripped metadata is empty.
        let empty = toml::Table::new();
        let mut only_daypack = toml::Table::new();
        only_daypack.insert("daypack_share".into(), toml::Value::Boolean(true));
        assert!(metadata_matches_exact(
            &only_daypack,
            "tool-jq",
            &empty,
            "tool-jq"
        ));
        assert!(!metadata_matches_exact(
            &only_daypack,
            "other",
            &empty,
            "tool-jq"
        ));
        assert!(!metadata_matches_exact(
            &layer_meta,
            "tool-rust",
            &empty,
            "tool-rust"
        ));
    }

    #[test]
    fn restore_layers_prevents_cross_repo_bleed_and_matches_empty_metadata_by_name() {
        let tmp = TestTempDir::new("no-bleed");
        let layers = tmp.path().join("layers");
        let cache = tmp.path().join("cache");
        fs::create_dir_all(&layers).unwrap();
        fs::create_dir_all(&cache).unwrap();

        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"hone/mise\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &base_analyzed(None)).unwrap();

        let mut bare_daypack = toml::Table::new();
        bare_daypack.insert("daypack_share".into(), toml::Value::Boolean(true));
        let shared = SharedLayersToml {
            layers: vec![
                SharedLayerEntry {
                    id: RestoreHandle::Shared(0),
                    buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                    name: LayerName::new("tool-rust").unwrap(),
                    cache: true,
                    sbom_dir: None,
                    metadata: version_table("1.82.0"),
                },
                SharedLayerEntry {
                    id: RestoreHandle::Shared(1),
                    buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                    name: LayerName::new("tool-bare").unwrap(),
                    cache: true,
                    sbom_dir: None,
                    metadata: bare_daypack,
                },
            ],
        };
        fsutil::write_toml_atomic(&cache.join(SHARED_LAYERS_FILENAME), &shared).unwrap();

        // Request only `tool-python` (3.12) and `tool-bare` (empty metadata).
        fs::write(
            layers.join("plan.toml"),
            "[[entries]]\nname = \"tool-python\"\n\n[entries.metadata]\nversion = \"3.12\"\n\n[[entries]]\nname = \"tool-bare\"\n",
        )
        .unwrap();

        let req = restore_layers(&layers, Some(&cache)).unwrap();
        assert_eq!(
            req.entries,
            vec![HydrationRequestEntry {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("tool-bare").unwrap(),
                id: RestoreHandle::Shared(1),
            }]
        );
        let analyzed: AnalyzedToml = fsutil::read_toml(&layers.join("analyzed.toml")).unwrap();
        let bp_layers = &analyzed.metadata.unwrap().buildpacks[0].layers;
        assert!(bp_layers.contains_key("tool-bare"));
        assert!(bp_layers["tool-bare"].cache);
        assert_eq!(bp_layers["tool-bare"].sha, "s1");
        assert!(!bp_layers.contains_key("tool-rust"));
        assert!(!layers.join("hone_mise/tool-bare.toml").exists());
    }

    #[test]
    fn restore_layers_keeps_matching_local_cache_and_supersedes_non_matching_local_with_hydration()
    {
        let tmp = TestTempDir::new("local-vs-shared");
        let layers = tmp.path().join("layers");
        let cache = tmp.path().join("cache");
        let bp_dir = layers.join("hone_mise");
        fs::create_dir_all(bp_dir.join("tool-rust")).unwrap();
        fs::create_dir_all(&cache).unwrap();

        fs::write(bp_dir.join("tool-rust/rustc"), "local-1.81").unwrap();
        fsutil::write_toml_atomic(
            &bp_dir.join("tool-rust.toml"),
            &LayerToml {
                types: Some(crate::cnb::LayerTypes {
                    launch: true,
                    build: true,
                    cache: true,
                }),
                metadata: version_table("1.81.0"),
            },
        )
        .unwrap();

        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"hone/mise\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &base_analyzed(None)).unwrap();

        let shared = SharedLayersToml {
            layers: vec![
                SharedLayerEntry {
                    id: RestoreHandle::Shared(182),
                    buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                    name: LayerName::new("tool-rust").unwrap(),
                    cache: true,
                    sbom_dir: None,
                    metadata: version_table("1.82.0"),
                },
                SharedLayerEntry {
                    id: RestoreHandle::Shared(181),
                    buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                    name: LayerName::new("tool-rust").unwrap(),
                    cache: true,
                    sbom_dir: None,
                    metadata: version_table("1.81.0"),
                },
            ],
        };
        fsutil::write_toml_atomic(&cache.join(SHARED_LAYERS_FILENAME), &shared).unwrap();

        // Case A: Plan requests 1.81.0 -> local cache kept in place, 0 hydration.
        fs::write(
            layers.join("plan.toml"),
            "[[entries]]\nname = \"tool-rust\"\n\n[entries.metadata]\nversion = \"1.81.0\"\n",
        )
        .unwrap();
        let req_local = restore_layers(&layers, Some(&cache)).unwrap();
        assert!(req_local.entries.is_empty());
        let local_after: LayerToml = fsutil::read_toml(&bp_dir.join("tool-rust.toml")).unwrap();
        assert!(local_after.types.is_none());
        assert!(bp_dir.join("tool-rust/rustc").is_file());

        // Restore [types] on local cache for Case B & C.
        let write_local_181 = || {
            fsutil::write_toml_atomic(
                &bp_dir.join("tool-rust.toml"),
                &LayerToml {
                    types: Some(crate::cnb::LayerTypes {
                        launch: true,
                        build: true,
                        cache: true,
                    }),
                    metadata: version_table("1.81.0"),
                },
            )
            .unwrap();
        };

        // Case B: Empty plan -> local cache kept per CNB single-app semantics, 0 hydration.
        write_local_181();
        fs::write(layers.join("plan.toml"), "").unwrap();
        let req_empty = restore_layers(&layers, Some(&cache)).unwrap();
        assert!(req_empty.entries.is_empty());
        assert!(bp_dir.join("tool-rust/rustc").is_file());

        // Case C: Plan requests 1.82.0 -> shared exact match supersedes local via HydrationRequest.
        write_local_181();
        fs::write(
            layers.join("plan.toml"),
            "[[entries]]\nname = \"tool-rust\"\n\n[entries.metadata]\nversion = \"1.82.0\"\n",
        )
        .unwrap();
        let req_hydrate = restore_layers(&layers, Some(&cache)).unwrap();
        assert_eq!(
            req_hydrate.entries,
            vec![HydrationRequestEntry {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("tool-rust").unwrap(),
                id: RestoreHandle::Shared(182),
            }]
        );
        // Host performs atomic swap; container must not delete local dir or rewrite TOML with shared meta.
        assert!(bp_dir.join("tool-rust/rustc").is_file());
        let untouched_toml: LayerToml = fsutil::read_toml(&bp_dir.join("tool-rust.toml")).unwrap();
        assert_eq!(
            untouched_toml
                .metadata
                .get("version")
                .and_then(toml::Value::as_str),
            Some("1.81.0")
        );
        let analyzed: AnalyzedToml = fsutil::read_toml(&layers.join("analyzed.toml")).unwrap();
        let entry = &analyzed.metadata.unwrap().buildpacks[0].layers["tool-rust"];
        assert_eq!(entry.sha, "s182");
        assert!(entry.cache);
        assert!(!entry.launch);
    }

    #[test]
    fn restore_layers_supersedes_stale_local_cache_when_shared_non_cache_matches() {
        let tmp = TestTempDir::new("non-cache-supersede");
        let layers = tmp.path().join("layers");
        let cache = tmp.path().join("cache");
        let bp_dir = layers.join("hone_toy-jq");
        fs::create_dir_all(bp_dir.join("jq")).unwrap();
        fs::create_dir_all(cache.join("sboms/s0")).unwrap();
        fs::write(bp_dir.join("jq/old"), "stale").unwrap();
        fs::write(bp_dir.join("jq.sbom.spdx.json"), "stale-sbom").unwrap();
        fs::write(cache.join("sboms/s0/jq.sbom.cdx.json"), "new-sbom").unwrap();
        fsutil::write_toml_atomic(
            &bp_dir.join("jq.toml"),
            &LayerToml {
                types: Some(crate::cnb::LayerTypes {
                    launch: true,
                    build: true,
                    cache: true,
                }),
                metadata: version_table("1.7"),
            },
        )
        .unwrap();

        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"hone/toy-jq\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &base_analyzed(None)).unwrap();
        fs::write(
            layers.join("plan.toml"),
            "[[entries]]\nname = \"jq\"\n\n[entries.metadata]\nversion = \"1.7.1\"\n",
        )
        .unwrap();
        fsutil::write_toml_atomic(
            &cache.join(SHARED_LAYERS_FILENAME),
            &SharedLayersToml {
                layers: vec![SharedLayerEntry {
                    id: RestoreHandle::Shared(0),
                    buildpack: EscapedBuildpackId::new("hone_toy-jq").unwrap(),
                    name: LayerName::new("jq").unwrap(),
                    cache: false,
                    sbom_dir: Some("sboms/s0".to_string()),
                    metadata: version_table("1.7.1"),
                }],
            },
        )
        .unwrap();

        let req = restore_layers(&layers, Some(&cache)).unwrap();
        assert!(req.entries.is_empty());
        assert!(!bp_dir.join("jq").exists(), "stale local dir removed");
        assert!(
            !bp_dir.join("jq.sbom.spdx.json").exists(),
            "stale local SBOM removed"
        );
        assert_eq!(
            fs::read_to_string(bp_dir.join("jq.sbom.cdx.json")).unwrap(),
            "new-sbom"
        );
        let toml: LayerToml = fsutil::read_toml(&bp_dir.join("jq.toml")).unwrap();
        assert!(toml.types.is_none());
        assert_eq!(
            toml.metadata.get("version").and_then(toml::Value::as_str),
            Some("1.7.1")
        );
    }

    #[test]
    fn run_creator_lite_returns_needs_hydration_and_skips_builder() {
        let tmp = TestTempDir::new("needs-hydration");
        let layers = tmp.path().join("layers");
        let cache = tmp.path().join("cache");
        let log_file = tmp.path().join("order.log");
        fs::create_dir_all(&layers).unwrap();
        fs::create_dir_all(&cache).unwrap();
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &base_analyzed(None)).unwrap();
        fsutil::write_toml_atomic(
            &cache.join(SHARED_LAYERS_FILENAME),
            &SharedLayersToml {
                layers: vec![SharedLayerEntry {
                    id: RestoreHandle::Shared(0),
                    buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                    name: LayerName::new("tool-rust").unwrap(),
                    cache: true,
                    sbom_dir: None,
                    metadata: version_table("1.82.0"),
                }],
            },
        )
        .unwrap();

        let detector = tmp.path().join("detector");
        let builder = tmp.path().join("builder");
        fs::write(
            &detector,
            format!(
                "#!/bin/sh\nset -e\necho detect >> \"{}\"\nprintf '[[group]]\\nid = \"hone/mise\"\\nversion = \"0.1.0\"\\n' > \"{}/group.toml\"\nprintf '[[entries]]\\nname = \"tool-rust\"\\n\\n[entries.metadata]\\nversion = \"1.82.0\"\\n' > \"{}/plan.toml\"\n",
                log_file.display(),
                layers.display(),
                layers.display()
            ),
        )
        .unwrap();
        fs::write(
            &builder,
            format!(
                "#!/bin/sh\nset -e\necho build >> \"{}\"\n",
                log_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&detector, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&builder, fs::Permissions::from_mode(0o755)).unwrap();

        let outcome = run_creator_lite(&CreatorLiteOptions {
            layers_dir: layers.clone(),
            cache_dir: Some(cache),
            detector_path: detector,
            builder_path: builder,
        })
        .unwrap();
        assert_eq!(outcome, CreatorLiteOutcome::NeedsHydration);
        assert_eq!(fs::read_to_string(&log_file).unwrap(), "detect\n");

        // Verify zero hidden/extra files written into layers_dir.
        let names: Vec<String> = fsutil::sorted_dir_entries_if_exists(&layers)
            .unwrap()
            .into_iter()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["analyzed.toml", "group.toml", "plan.toml"]);
    }

    #[test]
    fn run_creator_lite_executes_detector_restore_builder_and_stops_on_detect_failure() {
        let tmp = TestTempDir::new("pipeline");
        let layers = tmp.path().join("layers");
        let log_file = tmp.path().join("order.log");
        fs::create_dir_all(&layers).unwrap();
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &base_analyzed(None)).unwrap();

        let detector = tmp.path().join("detector");
        let builder = tmp.path().join("builder");
        fs::write(
            &detector,
            format!(
                "#!/bin/sh\nset -e\necho detect >> \"{}\"\nprintf '[[group]]\\nid = \"hone/toy-jq\"\\nversion = \"0.1.0\"\\n' > \"{}/group.toml\"\n",
                log_file.display(),
                layers.display()
            ),
        )
        .unwrap();
        fs::write(
            &builder,
            format!(
                "#!/bin/sh\nset -e\necho build >> \"{}\"\n",
                log_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&detector, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&builder, fs::Permissions::from_mode(0o755)).unwrap();

        run_creator_lite(&CreatorLiteOptions {
            layers_dir: layers.clone(),
            detector_path: detector.clone(),
            builder_path: builder.clone(),
            ..CreatorLiteOptions::default()
        })
        .unwrap();
        assert_eq!(fs::read_to_string(&log_file).unwrap(), "detect\nbuild\n");

        // Now make detector fail with exit code 100 and HYDRATION_EXIT_CODE (75) -> builder must NOT run.
        for code in [100, HYDRATION_EXIT_CODE] {
            let fail_detector = tmp.path().join(format!("fail-detector-{code}"));
            fs::write(&fail_detector, format!("#!/bin/sh\nexit {code}\n")).unwrap();
            fs::set_permissions(&fail_detector, fs::Permissions::from_mode(0o755)).unwrap();
            let _ = fs::remove_file(&log_file);

            let err = run_creator_lite(&CreatorLiteOptions {
                layers_dir: layers.clone(),
                detector_path: fail_detector,
                builder_path: builder.clone(),
                ..CreatorLiteOptions::default()
            })
            .unwrap_err();
            assert!(matches!(
                err,
                DaypackError::ContainerFailed {
                    ref command,
                    exit_code: Some(actual),
                    ..
                } if command == "detector" && actual == code
            ));
            assert!(
                !log_file.exists(),
                "builder must not run when detector fails with exit {code}"
            );
        }
    }

    #[test]
    fn restore_layers_rejects_path_traversal_in_analyzed_and_group_toml() {
        let tmp = TestTempDir::new("traversal");
        let layers = tmp.path().join("layers");
        fs::create_dir_all(&layers).unwrap();

        // 1. Malicious group.toml buildpack id (`..`) fails at TOML parse time.
        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"..\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &base_analyzed(None)).unwrap();
        assert!(matches!(
            restore_layers(&layers, None),
            Err(DaypackError::Toml { .. })
        ));

        // 2. Malicious analyzed.toml layer names (`../../escape` and `/tmp/abs`) fail at TOML parse time.
        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"hone/mise\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        for bad_name in ["../../escape", "/tmp/abs", "..", "."] {
            let raw_analyzed = format!(
                "[run-image]\nimage = \"base\"\n[run-image.target]\nos = \"linux\"\narch = \"amd64\"\n[[metadata.buildpacks]]\nkey = \"hone/mise\"\nversion = \"0.1.0\"\n[metadata.buildpacks.layers.\"{bad_name}\"]\nsha = \"p0\"\nlaunch = true\n"
            );
            fs::write(layers.join("analyzed.toml"), raw_analyzed).unwrap();
            assert!(
                matches!(
                    restore_layers(&layers, None),
                    Err(DaypackError::Toml { .. })
                ),
                "expected Toml error for layer name `{bad_name}`"
            );
        }
        assert!(!tmp.path().join("escape.toml").exists());
    }

    #[test]
    fn restore_layers_deduplicates_renamed_local_layer_via_daypack_provides() {
        let tmp = TestTempDir::new("renamed-dedup");
        let layers = tmp.path().join("layers");
        let cache = tmp.path().join("cache");
        let bp_dir = layers.join("hone_mise");
        fs::create_dir_all(bp_dir.join("toolchain")).unwrap();
        fs::create_dir_all(&cache).unwrap();

        // Local renamed layer `toolchain` satisfies `tool-rust` via `daypack_provides`.
        fs::write(bp_dir.join("toolchain/rustc"), "local-1.85").unwrap();
        let mut local_meta = version_table("1.85");
        local_meta.insert(
            "daypack_provides".into(),
            toml::Value::String("tool-rust".into()),
        );
        fsutil::write_toml_atomic(
            &bp_dir.join("toolchain.toml"),
            &LayerToml {
                types: Some(crate::cnb::LayerTypes {
                    launch: true,
                    build: true,
                    cache: true,
                }),
                metadata: local_meta,
            },
        )
        .unwrap();

        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"hone/mise\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &base_analyzed(None)).unwrap();
        fs::write(
            layers.join("plan.toml"),
            "[[entries]]\nname = \"tool-rust\"\n\n[entries.metadata]\nversion = \"1.85\"\n",
        )
        .unwrap();

        // Shared pool still has old layer `tool-rust` with the exact same version.
        fsutil::write_toml_atomic(
            &cache.join(SHARED_LAYERS_FILENAME),
            &SharedLayersToml {
                layers: vec![SharedLayerEntry {
                    id: RestoreHandle::Shared(0),
                    buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                    name: LayerName::new("tool-rust").unwrap(),
                    cache: true,
                    sbom_dir: None,
                    metadata: version_table("1.85"),
                }],
            },
        )
        .unwrap();

        let req = restore_layers(&layers, Some(&cache)).unwrap();
        assert!(
            req.entries.is_empty(),
            "local renamed `toolchain` (daypack_provides=tool-rust) must consume requirement and avoid re-hydrating old `tool-rust`"
        );
        assert!(bp_dir.join("toolchain/rustc").is_file());
    }

    #[test]
    fn clean_bp_layers_rejects_degenerate_toml_stems() {
        for bad_file in [".toml", "..toml", "...toml"] {
            let tmp = TestTempDir::new("degen-toml");
            let layers = tmp.path().join("layers");
            let bp_dir = layers.join("hone_bp");
            fs::create_dir_all(&bp_dir).unwrap();
            fs::write(layers.join("sentinel"), "keep").unwrap();
            fsutil::write_toml_atomic(
                &bp_dir.join(bad_file),
                &LayerToml {
                    types: Some(crate::cnb::LayerTypes {
                        launch: false,
                        build: false,
                        cache: false,
                    }),
                    metadata: toml::Table::new(),
                },
            )
            .unwrap();

            assert!(
                matches!(
                    clean_bp_layers_for_restore(&bp_dir),
                    Err(DaypackError::InvalidConfig(_))
                ),
                "expected InvalidConfig for `{bad_file}`"
            );
            assert!(
                layers.join("sentinel").is_file(),
                "parent /layers/ must never be touched"
            );
        }
    }

    #[test]
    fn restore_layers_prefers_newest_shared_pool_entry_across_renamed_layers() {
        let tmp = TestTempDir::new("recency-renamed");
        let layers = tmp.path().join("layers");
        let cache = tmp.path().join("cache");
        fs::create_dir_all(&layers).unwrap();
        fs::create_dir_all(&cache).unwrap();

        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"hone/mise\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &base_analyzed(None)).unwrap();
        fs::write(
            layers.join("plan.toml"),
            "[[entries]]\nname = \"rust\"\n\n[entries.metadata]\nversion = \"1.85\"\n",
        )
        .unwrap();

        // Newer `toolchain` (daypack_provides = "rust") appears BEFORE older alphabetically-earlier `rust`.
        let mut newer_meta = version_table("1.85");
        newer_meta.insert(
            "daypack_provides".into(),
            toml::Value::String("rust".into()),
        );
        fsutil::write_toml_atomic(
            &cache.join(SHARED_LAYERS_FILENAME),
            &SharedLayersToml {
                layers: vec![
                    SharedLayerEntry {
                        id: RestoreHandle::Shared(1),
                        buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                        name: LayerName::new("toolchain").unwrap(),
                        cache: true,
                        sbom_dir: None,
                        metadata: newer_meta,
                    },
                    SharedLayerEntry {
                        id: RestoreHandle::Shared(0),
                        buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                        name: LayerName::new("rust").unwrap(),
                        cache: true,
                        sbom_dir: None,
                        metadata: version_table("1.85"),
                    },
                ],
            },
        )
        .unwrap();

        let req = restore_layers(&layers, Some(&cache)).unwrap();
        assert_eq!(
            req.entries,
            vec![HydrationRequestEntry {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("toolchain").unwrap(),
                id: RestoreHandle::Shared(1),
            }],
            "Pass 2 must honor shared_pool recency order instead of alphabetical layer name"
        );
    }

    #[test]
    fn restore_layers_rejects_symlink_detected_bp_and_skips_unlisted_symlink() {
        let tmp = TestTempDir::new("sym-bp");
        let layers = tmp.path().join("layers");
        let victim = tmp.path().join("victim");
        fs::create_dir_all(&layers).unwrap();
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("keep"), "untouched").unwrap();

        fs::write(
            layers.join("group.toml"),
            "[[group]]\nid = \"hone/mise\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &base_analyzed(None)).unwrap();

        // Unlisted symlinked bp dir in layers_dir must be skipped (victim untouched).
        let unlisted_sym = layers.join("hone_other");
        std::os::unix::fs::symlink(&victim, &unlisted_sym).unwrap();
        assert!(restore_layers(&layers, None).unwrap().entries.is_empty());
        assert!(victim.join("keep").is_file());

        // Detected buildpack dir being a symlink must be rejected.
        let detected_sym = layers.join("hone_mise");
        std::os::unix::fs::symlink(&victim, &detected_sym).unwrap();
        let err = restore_layers(&layers, None).unwrap_err();
        assert!(matches!(err, DaypackError::InvalidConfig(_)));
        assert!(victim.join("keep").is_file());
    }

    #[test]
    fn clean_bp_layers_removes_orphaned_cache_toml_and_unlinks_symlink_dir() {
        let tmp = TestTempDir::new("orphan-cache");
        let bp_dir = tmp.path().join("bp");
        let victim = tmp.path().join("victim");
        fs::create_dir_all(&bp_dir).unwrap();
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("keep"), "untouched").unwrap();

        // 1. Orphaned cache=true TOML with missing dir + SBOM.
        fsutil::write_toml_atomic(
            &bp_dir.join("orphan.toml"),
            &LayerToml {
                types: Some(crate::cnb::LayerTypes {
                    launch: false,
                    build: true,
                    cache: true,
                }),
                metadata: version_table("1.0"),
            },
        )
        .unwrap();
        fs::write(bp_dir.join("orphan.sbom.cdx.json"), "{}").unwrap();

        // 2. cache=true TOML pointing to a symlinked layer dir.
        fsutil::write_toml_atomic(
            &bp_dir.join("sym.toml"),
            &LayerToml {
                types: Some(crate::cnb::LayerTypes {
                    launch: false,
                    build: true,
                    cache: true,
                }),
                metadata: version_table("1.0"),
            },
        )
        .unwrap();
        std::os::unix::fs::symlink(&victim, bp_dir.join("sym")).unwrap();
        fs::write(bp_dir.join("sym.sbom.cdx.json"), "{}").unwrap();

        // 3. Real cache=true dir must still be kept with [types] stripped.
        fs::create_dir_all(bp_dir.join("real")).unwrap();
        fs::write(bp_dir.join("real/bin"), "ok").unwrap();
        fsutil::write_toml_atomic(
            &bp_dir.join("real.toml"),
            &LayerToml {
                types: Some(crate::cnb::LayerTypes {
                    launch: false,
                    build: true,
                    cache: true,
                }),
                metadata: version_table("2.0"),
            },
        )
        .unwrap();

        let kept = clean_bp_layers_for_restore(&bp_dir).unwrap();
        assert_eq!(kept.keys().cloned().collect::<Vec<_>>(), vec!["real"]);
        assert!(!bp_dir.join("orphan.toml").exists());
        assert!(!bp_dir.join("orphan.sbom.cdx.json").exists());
        assert!(!bp_dir.join("sym.toml").exists());
        assert!(!bp_dir.join("sym.sbom.cdx.json").exists());
        assert!(fs::symlink_metadata(bp_dir.join("sym")).is_err());
        assert!(
            victim.join("keep").is_file(),
            "victim outside bp_dir must never be touched"
        );
        assert!(bp_dir.join("real/bin").is_file());
    }

    #[test]
    fn restore_layers_rejects_symlinks_under_sbom_launch_before_copying() {
        let tmp = TestTempDir::new("sbom-launch-sym");
        let victim = tmp.path().join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("sbom.cdx.json"), r#"{"secret":"host"}"#).unwrap();

        let make_layers = |tag: &str| {
            let layers = tmp.path().join(tag);
            fs::create_dir_all(&layers).unwrap();
            fs::write(
                layers.join("group.toml"),
                "[[group]]\nid = \"hone/toy-jq\"\nversion = \"0.1.0\"\napi = \"0.12\"\n",
            )
            .unwrap();
            fs::write(layers.join("plan.toml"), "").unwrap();
            let mut prior_layers = BTreeMap::new();
            prior_layers.insert(
                LayerName::new("jq").unwrap(),
                AnalyzedLayerMetadata {
                    sha: "p0".to_string(),
                    metadata: version_table("1.7"),
                    build: false,
                    launch: true,
                    cache: false,
                },
            );
            let analyzed = base_analyzed(Some(AnalyzedLayersMetadata {
                buildpacks: vec![AnalyzedBuildpackMetadata {
                    key: BuildpackId::new("hone/toy-jq").unwrap(),
                    version: "0.1.0".to_string(),
                    layers: prior_layers,
                }],
            }));
            fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &analyzed).unwrap();
            layers
        };

        // 1. Symlinked /layers/sbom/launch
        let l1 = make_layers("l1");
        fs::create_dir_all(l1.join("sbom")).unwrap();
        std::os::unix::fs::symlink(&victim, l1.join("sbom/launch")).unwrap();
        assert!(matches!(
            restore_layers(&l1, None).unwrap_err(),
            DaypackError::InvalidConfig(_)
        ));
        assert!(!l1.join("hone_toy-jq/jq.sbom.cdx.json").exists());

        // 2. Symlinked /layers/sbom/launch/<bp>/<layer>
        let l2 = make_layers("l2");
        fs::create_dir_all(l2.join("sbom/launch/hone_toy-jq")).unwrap();
        std::os::unix::fs::symlink(&victim, l2.join("sbom/launch/hone_toy-jq/jq")).unwrap();
        assert!(matches!(
            restore_layers(&l2, None).unwrap_err(),
            DaypackError::InvalidConfig(_)
        ));
        assert!(!l2.join("hone_toy-jq/jq.sbom.cdx.json").exists());
        assert!(victim.join("sbom.cdx.json").is_file());
    }

    #[test]
    fn restore_handle_enforces_canonical_roundtrip() {
        for (handle, expected) in [
            (RestoreHandle::Prior(0), "p0"),
            (RestoreHandle::Prior(42), "p42"),
            (RestoreHandle::Shared(0), "s0"),
            (RestoreHandle::Shared(999), "s999"),
        ] {
            assert_eq!(handle.to_string(), expected);
            assert_eq!(expected.parse::<RestoreHandle>().unwrap(), handle);
        }

        let overflow = format!("p{}0", usize::MAX);
        for bad in [
            "",
            "p",
            "s",
            "p00",
            "p01",
            "s00",
            "s01",
            "p-1",
            "s+1",
            "P0",
            "S0",
            "x0",
            " s0",
            "s0 ",
            "s0/..",
            "/etc/shadow",
            "p１",
            "é0",
            overflow.as_str(),
        ] {
            assert!(
                matches!(
                    bad.parse::<RestoreHandle>(),
                    Err(DaypackError::InvalidConfig(_))
                ),
                "expected InvalidConfig for `{bad}`"
            );
        }
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        fn arb_toml_value() -> impl Strategy<Value = toml::Value> {
            prop_oneof![
                "[a-zA-Z0-9._-]{0,16}".prop_map(toml::Value::String),
                (-10_000i64..10_000).prop_map(toml::Value::Integer),
                any::<bool>().prop_map(toml::Value::Boolean),
                prop::collection::vec("[a-z0-9._-]{0,10}", 0..4).prop_map(|items| {
                    toml::Value::Array(items.into_iter().map(toml::Value::String).collect())
                }),
            ]
        }

        fn arb_identity_key() -> impl Strategy<Value = String> {
            "[a-z][a-z0-9_]{0,12}".prop_filter("must not start with daypack_", |k| {
                !k.starts_with("daypack_")
            })
        }

        fn arb_daypack_key() -> impl Strategy<Value = String> {
            "[a-z0-9_]{1,10}"
                .prop_map(|s| format!("daypack_{s}"))
                .prop_filter("exclude binding daypack_provides", |k| {
                    k != "daypack_provides"
                })
        }

        fn arb_identity_table(min: usize, max: usize) -> impl Strategy<Value = toml::Table> {
            prop::collection::btree_map(arb_identity_key(), arb_toml_value(), min..max)
                .prop_map(|m| m.into_iter().collect())
        }

        fn arb_daypack_table() -> impl Strategy<Value = toml::Table> {
            prop::collection::btree_map(arb_daypack_key(), arb_toml_value(), 0..4)
                .prop_map(|m| m.into_iter().collect())
        }

        fn merge_tables(base: &toml::Table, extra: &toml::Table) -> toml::Table {
            let mut out = base.clone();
            for (k, v) in extra {
                out.insert(k.clone(), v.clone());
            }
            out
        }

        proptest! {
            #[test]
            fn prop_daypack_keys_never_affect_exact_match(
                req_meta in arb_identity_table(0, 6),
                cand_meta in arb_identity_table(0, 6),
                daypack_a in arb_daypack_table(),
                daypack_b in arb_daypack_table(),
                req_name in "[a-z][a-z0-9-]{0,8}",
                layer_name in "[a-z][a-z0-9-]{0,8}",
            ) {
                let base = metadata_matches_exact(&cand_meta, &req_name, &req_meta, &layer_name);
                let with_a = merge_tables(&cand_meta, &daypack_a);
                let with_b = merge_tables(&cand_meta, &daypack_b);
                prop_assert_eq!(base, metadata_matches_exact(&with_a, &req_name, &req_meta, &layer_name));
                prop_assert_eq!(base, metadata_matches_exact(&with_b, &req_name, &req_meta, &layer_name));
            }

            #[test]
            fn prop_extra_non_daypack_key_always_rejected(
                req_meta in arb_identity_table(1, 6),
                daypack_keys in arb_daypack_table(),
                extra_key in arb_identity_key(),
                extra_val in arb_toml_value(),
                layer_name in "[a-z][a-z0-9-]{0,8}",
            ) {
                prop_assume!(!req_meta.contains_key(&extra_key));
                let mut layer_meta = merge_tables(&req_meta, &daypack_keys);
                layer_meta.insert(extra_key, extra_val);
                prop_assert!(!metadata_matches_exact(&layer_meta, &layer_name, &req_meta, &layer_name));
            }

            #[test]
            fn prop_removed_key_or_mutated_value_always_rejected(
                req_meta in arb_identity_table(1, 6),
                daypack_keys in arb_daypack_table(),
                idx_seed in any::<usize>(),
                alt_val in arb_toml_value(),
                layer_name in "[a-z][a-z0-9-]{0,8}",
            ) {
                let exact = merge_tables(&req_meta, &daypack_keys);
                prop_assert!(metadata_matches_exact(&exact, &layer_name, &req_meta, &layer_name));

                let keys: Vec<&String> = req_meta.keys().collect();
                let victim = keys[idx_seed % keys.len()];

                let mut removed = exact.clone();
                removed.remove(victim);
                prop_assert!(!metadata_matches_exact(&removed, &layer_name, &req_meta, &layer_name));

                prop_assume!(req_meta.get(victim) != Some(&alt_val));
                let mut mutated = exact;
                mutated.insert(victim.clone(), alt_val);
                prop_assert!(!metadata_matches_exact(&mutated, &layer_name, &req_meta, &layer_name));
            }

            #[test]
            fn prop_empty_req_metadata_matches_iff_name_and_empty_identity(
                identity_meta in arb_identity_table(0, 5),
                daypack_keys in arb_daypack_table(),
                req_name in "[a-z][a-z0-9-]{0,6}",
                layer_name in "[a-z][a-z0-9-]{0,6}",
            ) {
                let layer_meta = merge_tables(&identity_meta, &daypack_keys);
                let empty = toml::Table::new();
                let expected = req_name == layer_name && identity_meta.is_empty();
                prop_assert_eq!(
                    metadata_matches_exact(&layer_meta, &req_name, &empty, &layer_name),
                    expected
                );
            }

            #[test]
            fn prop_daypack_provides_binds_strict_name(
                req_meta in arb_identity_table(0, 5),
                daypack_keys in arb_daypack_table(),
                layer_name in "[a-z][a-z0-9-]{0,6}",
                provides in "[a-z][a-z0-9-]{0,6}",
                req_name in "[a-z][a-z0-9-]{0,6}",
            ) {
                let mut layer_meta = merge_tables(&req_meta, &daypack_keys);
                layer_meta.insert("daypack_provides".to_string(), toml::Value::String(provides.clone()));
                prop_assert_eq!(
                    metadata_matches_exact(&layer_meta, &req_name, &req_meta, &layer_name),
                    req_name == provides
                );
            }
        }
    }
}
