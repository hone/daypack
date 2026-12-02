use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::cnb::{
    self, AnalyzedBuildpackMetadata, AnalyzedLayerMetadata, AnalyzedLayersMetadata, AnalyzedToml,
    GroupToml, LayerToml, PlanToml,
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

/// Multi-version shared-layer pool manifest written by host `analyze` into read-only `CNB_CACHE_DIR`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SharedLayersToml {
    /// Ordered list of eligible shared layers (most recent first per buildpack/layer).
    #[serde(default)]
    pub layers: Vec<SharedLayerEntry>,
}

/// A single shared layer entry inside `CNB_CACHE_DIR/shared-layers.toml` (zero host paths).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SharedLayerEntry {
    /// Opaque handle resolved back against the host's in-memory allowlist during `export`.
    pub id: String,
    /// Escaped CNB buildpack ID (e.g. `"hone_toy-jq"`).
    pub buildpack: String,
    /// Layer name (e.g. `"jq"`).
    pub name: String,
    /// Optional SBOM directory path relative to `CNB_CACHE_DIR` (e.g. `"sboms/s0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_dir: Option<String>,
    /// Free-form `[metadata]` table copied from `shared/<bp>/<layer>/<digest>/layer.toml`.
    #[serde(default, skip_serializing_if = "toml::Table::is_empty")]
    pub metadata: toml::Table,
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
    id: String,
    metadata: toml::Table,
    sbom_source: Option<SbomSource>,
}

/// Executes the single-container `detect` → `restore` → `build` pipeline using unmodified
/// `/cnb/lifecycle/detector` and `/cnb/lifecycle/builder` binaries.
pub fn run_creator_lite(opts: &CreatorLiteOptions) -> Result<()> {
    run_phase_binary("detector", &opts.detector_path)?;
    restore_layers(&opts.layers_dir, opts.cache_dir.as_deref())?;
    run_phase_binary("builder", &opts.builder_path)?;
    Ok(())
}

/// Executes CNB `restore` in-process against `layers_dir` (and optional read-only `cache_dir`),
/// reading `group.toml`, `plan.toml`, `analyzed.toml`, and `shared-layers.toml`, cleaning layers per
/// CNB 8-row rules, seeding `<layer>.toml` (minus `[types]`) + SBOMs, and updating `analyzed.toml`
/// `[metadata.buildpacks]` with the winning opaque `sha` per restored layer.
pub fn restore_layers(layers_dir: &Path, cache_dir: Option<&Path>) -> Result<()> {
    // Step 1: Enforce spec/buildpack.md:280 cleanup (including SBOM files) on every buildpack dir.
    for entry in fsutil::sorted_dir_entries_if_exists(layers_dir)? {
        let bp_path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if matches!(name.as_str(), "config" | "sbom") || !bp_path.is_dir() {
            continue;
        }
        clean_bp_layers_for_restore(&bp_path)?;
    }

    // Step 2: Load CNB group/plan/analyzed inputs and optional RO shared-layer pool.
    let group: GroupToml = fsutil::read_toml(&layers_dir.join("group.toml"))?;
    let plan_path = layers_dir.join("plan.toml");
    let plan: PlanToml = if plan_path.is_file() {
        fsutil::read_toml(&plan_path)?
    } else {
        PlanToml::default()
    };
    let analyzed_path = layers_dir.join("analyzed.toml");
    let mut analyzed: AnalyzedToml = fsutil::read_toml(&analyzed_path)?;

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

    let sbom_launch_root = layers_dir.join("sbom").join("launch");

    // Step 3: For each detected buildpack, merge prior-project layers (from analyzed.toml) first
    // and shared-pool layers second, select best match against plan.toml, and restore metadata + SBOMs.
    let mut restored_buildpacks: Vec<AnalyzedBuildpackMetadata> = Vec::new();

    for elem in &group.group {
        let escaped_bp = cnb::escape_buildpack_id(&elem.id);
        let bp_dir = layers_dir.join(&escaped_bp);

        let by_layer = collect_stored_layers(
            &escaped_bp,
            analyzed.metadata.as_ref(),
            &shared_pool,
            &sbom_launch_root,
            cache_dir,
        );

        let mut restored_bp_layers: BTreeMap<String, AnalyzedLayerMetadata> = BTreeMap::new();

        for (layer_name, layers) in by_layer {
            let toml_path = bp_dir.join(format!("{layer_name}.toml"));
            if toml_path.exists() {
                // Already occupied by a restored cache=true layer.
                continue;
            }
            if let Some(best) = select_best_layer(&layers, &plan, &elem.id) {
                fs::create_dir_all(&bp_dir).map_err(fsutil::io_err(&bp_dir))?;
                let restored_toml = LayerToml {
                    types: None,
                    metadata: best.metadata.clone(),
                };
                fsutil::write_toml_atomic(&toml_path, &restored_toml)?;
                if let Some(sbom_src) = &best.sbom_source {
                    restore_layer_sboms(sbom_src, &bp_dir, &layer_name)?;
                }
                restored_bp_layers.insert(
                    layer_name,
                    AnalyzedLayerMetadata {
                        sha: best.id.clone(),
                        metadata: best.metadata.clone(),
                        build: false,
                        launch: true,
                        cache: false,
                    },
                );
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

    Ok(())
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

fn collect_stored_layers(
    escaped_bp: &str,
    analyzed_meta: Option<&AnalyzedLayersMetadata>,
    shared_pool: &SharedLayersToml,
    sbom_launch_root: &Path,
    cache_dir: Option<&Path>,
) -> BTreeMap<String, Vec<StoredLayer>> {
    let mut by_layer: BTreeMap<String, Vec<StoredLayer>> = BTreeMap::new();

    // 1. Prior-project layers from standard analyzed.toml first (tie-breaker winner).
    if let Some(meta) = analyzed_meta {
        for bp in &meta.buildpacks {
            if cnb::escape_buildpack_id(&bp.key) != escaped_bp {
                continue;
            }
            for (layer_name, layer) in &bp.layers {
                if layer.sha.is_empty() {
                    continue;
                }
                let staging_dir = sbom_launch_root.join(escaped_bp).join(layer_name);
                by_layer
                    .entry(layer_name.clone())
                    .or_default()
                    .push(StoredLayer {
                        id: layer.sha.clone(),
                        metadata: layer.metadata.clone(),
                        sbom_source: staging_dir
                            .is_dir()
                            .then_some(SbomSource::LaunchStaging(staging_dir)),
                    });
            }
        }
    }

    // 2. Shared-pool layers from optional RO CNB_CACHE_DIR/shared-layers.toml second.
    for entry in &shared_pool.layers {
        if entry.buildpack != escaped_bp || entry.id.is_empty() {
            continue;
        }
        let list = by_layer.entry(entry.name.clone()).or_default();
        if list.iter().any(|existing| existing.id == entry.id) {
            continue;
        }
        let sbom_source = resolve_safe_cache_sbom_dir(cache_dir, entry.sbom_dir.as_deref())
            .map(SbomSource::SharedCache);
        list.push(StoredLayer {
            id: entry.id.clone(),
            metadata: entry.metadata.clone(),
            sbom_source,
        });
    }

    by_layer
}

fn resolve_safe_cache_sbom_dir(cache_dir: Option<&Path>, rel: Option<&str>) -> Option<PathBuf> {
    let (base, rel_str) = (cache_dir?, rel?);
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

fn restore_layer_sboms(source: &SbomSource, bp_dir: &Path, layer_name: &str) -> Result<()> {
    match source {
        SbomSource::LaunchStaging(dir) => fsutil::restore_launch_sboms(dir, bp_dir, layer_name),
        SbomSource::SharedCache(dir) => fsutil::copy_layer_sboms(dir, bp_dir, layer_name),
    }
}

fn cleanup_sbom_launch_staging(layers_dir: &Path) -> Result<()> {
    let sbom_dir = layers_dir.join("sbom");
    let launch_dir = sbom_dir.join("launch");
    if launch_dir.exists() {
        fs::remove_dir_all(&launch_dir).map_err(fsutil::io_err(&launch_dir))?;
    }
    if sbom_dir.is_dir() && fsutil::sorted_dir_entries_if_exists(&sbom_dir)?.is_empty() {
        fs::remove_dir(&sbom_dir).map_err(fsutil::io_err(&sbom_dir))?;
    }
    Ok(())
}

fn clean_bp_layers_for_restore(bp_dir: &Path) -> Result<()> {
    let mut keep_cache_layers = BTreeSet::new();

    for entry in fsutil::sorted_dir_entries_if_exists(bp_dir)? {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();

        if path.is_dir() && name.ends_with(".ignore") {
            fs::remove_dir_all(&path).map_err(fsutil::io_err(&path))?;
            continue;
        }

        if path.is_file()
            && let Some(layer_name) = fsutil::layer_name_from_toml(&name)
        {
            let layer_toml: LayerToml = fsutil::read_toml(&path)?;
            if layer_toml.flags().cache {
                // Keep directory and SBOMs in place, stripping [types] per spec/buildpack.md:314.
                fsutil::write_toml_atomic(&path, &layer_toml.without_types())?;
                keep_cache_layers.insert(layer_name.to_string());
            } else {
                fs::remove_file(&path).map_err(fsutil::io_err(&path))?;
                fsutil::remove_layer_sboms(bp_dir, layer_name)?;
                let layer_dir = bp_dir.join(layer_name);
                if layer_dir.exists() {
                    fs::remove_dir_all(&layer_dir).map_err(fsutil::io_err(&layer_dir))?;
                }
            }
        }
    }

    // Remove leftover layer subdirectories and non-cached `<layer>.sbom.*` files.
    for entry in fsutil::sorted_dir_entries_if_exists(bp_dir)? {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if !keep_cache_layers.contains(&name) {
                fs::remove_dir_all(&path).map_err(fsutil::io_err(&path))?;
            }
        } else if path.is_file()
            && let Some((layer_name, _)) = name.split_once(".sbom.")
            && !keep_cache_layers.contains(layer_name)
        {
            fs::remove_file(&path).map_err(fsutil::io_err(&path))?;
        }
    }

    Ok(())
}

fn select_best_layer<'a>(
    layers: &'a [StoredLayer],
    plan: &PlanToml,
    bp_id: &str,
) -> Option<&'a StoredLayer> {
    if layers.is_empty() {
        return None;
    }

    // Score each stored layer by matching key/value pairs in plan.toml entries scoped to `bp_id`
    // (when `providers` is populated per Platform API; flat entries with empty `providers` match all).
    // Strict `>` preserves ordering on ties (prior-project analyzed.toml first, then newest shared/).
    let mut best_idx = 0usize;
    let mut best_score = 0usize;
    for (idx, layer) in layers.iter().enumerate() {
        let mut score = 0usize;
        for entry in &plan.entries {
            if !entry.providers.is_empty() && !entry.providers.iter().any(|p| p.id == bp_id) {
                continue;
            }
            for (k, v) in &entry.metadata {
                if layer.metadata.get(k) == Some(v) {
                    score += 1;
                }
            }
            for req in &entry.requires {
                for (k, v) in &req.metadata {
                    if layer.metadata.get(k) == Some(v) {
                        score += 1;
                    }
                }
            }
        }
        if score > best_score {
            best_score = score;
            best_idx = idx;
        }
    }

    layers.get(best_idx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::cnb::{AnalyzedRunImage, PlanEntry, PlanProvider, PlanRequire, TargetData};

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
            let _ = fs::remove_dir_all(&self.0);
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
            "jq".to_string(),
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
                key: "hone/toy-jq".to_string(),
                version: "0.1.0".to_string(),
                layers: prior_layers,
            }],
        }));
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &analyzed).unwrap();

        // Shared pool has jq 1.7.1 ("s0").
        let shared = SharedLayersToml {
            layers: vec![SharedLayerEntry {
                id: "s0".to_string(),
                buildpack: "hone_toy-jq".to_string(),
                name: "jq".to_string(),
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
    fn select_best_layer_ignores_other_buildpacks_plan_entries() {
        let l1 = StoredLayer {
            id: "p0".to_string(),
            metadata: version_table("1.7"),
            sbom_source: None,
        };
        let l2 = StoredLayer {
            id: "s0".to_string(),
            metadata: version_table("1.7.1"),
            sbom_source: None,
        };

        let mut other_meta = toml::Table::new();
        other_meta.insert("version".into(), toml::Value::String("1.7.1".into()));
        let plan = PlanToml {
            entries: vec![PlanEntry {
                providers: vec![PlanProvider {
                    id: "other/buildpack".to_string(),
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

        let layers = [l1, l2];
        let selected = select_best_layer(&layers, &plan, "hone/toy-jq").unwrap();
        assert_eq!(selected.id, "p0");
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

        // Now make detector fail with exit code 100 -> builder must NOT run.
        let fail_detector = tmp.path().join("fail-detector");
        fs::write(&fail_detector, "#!/bin/sh\nexit 100\n").unwrap();
        fs::set_permissions(&fail_detector, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(&log_file).unwrap();

        let err = run_creator_lite(&CreatorLiteOptions {
            layers_dir: layers,
            detector_path: fail_detector,
            builder_path: builder,
            ..CreatorLiteOptions::default()
        })
        .unwrap_err();
        assert!(matches!(
            err,
            DaypackError::ContainerFailed {
                ref command,
                exit_code: Some(100),
                ..
            } if command == "detector"
        ));
        assert!(
            !log_file.exists(),
            "builder must not run when detector fails"
        );
    }
}
