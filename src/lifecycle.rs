use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::cnb::{
    self, AnalyzedBuildpackMetadata, AnalyzedLayerMetadata, AnalyzedLayersMetadata,
    AnalyzedRunImage, AnalyzedToml, BuildpackRef, CliBuildOverrides, GroupToml,
    LaunchBuildpackMetadata, LaunchMetadataToml, LayerToml, TargetData,
};
use crate::creator::{
    self, CONTAINER_CACHE_DIR, CONTAINER_DAYPACK_IMAGE_DIR, CONTAINER_DAYPACK_IMAGE_ENTRYPOINT,
    CONTAINER_DAYPACK_PATH, SHARED_LAYERS_FILENAME, SharedLayerEntry, SharedLayersToml,
};
use crate::error::{DaypackError, Result};
use crate::fsutil;
use crate::runtime::{self, ContainerRuntime, ContainerSpec, ContainerStdio, MountKind, MountSpec};
use crate::store::{
    LaunchLayerMount, LayerBacking, ProjectManifest, ProjectPaths, ShareMode, SharedLayer, Store,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Execution mode controlling whether `daypack build` runs `detect → restore → build`
/// in a single `creator-lite` container or in separate `detector` and `builder` containers
/// with host-side restore.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CreatorMode {
    /// Default creator-lite execution: self-mounted `current_exe()` on Linux, or the
    /// compile-time `DAYPACK_DEFAULT_CREATOR_IMAGE` on non-Linux release builds (errors
    /// fast on non-Linux dev builds with no default image).
    #[default]
    Default,
    /// Single-container `creator-lite` mounting an explicit Linux ELF binary read-only at `/cnb/daypack`.
    Binary(PathBuf),
    /// Single-container `creator-lite` mounting an OCI image read-only at `/cnb/daypack-bin`.
    Image(String),
    /// Non-creator phased execution (`detector` container → host `restore_layers` → `builder` container).
    Disabled,
}

/// Concrete creator execution strategy resolved and executed by [`Daypack::build`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedCreator {
    /// Single-container `creator-lite` using a host Linux ELF binary bind-mounted RO at `/cnb/daypack`.
    Binary(PathBuf),
    /// Single-container `creator-lite` using an OCI image mounted RO at `/cnb/daypack-bin`.
    Image(String),
    /// Non-creator phased execution (`detector` → host `restore_layers` → `builder`).
    Disabled,
}

/// Options passed to [`Daypack::build`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOptions {
    /// Target project workspace directory.
    pub workspace: PathBuf,
    /// CLI overrides for builder, buildpacks, and env.
    pub overrides: CliBuildOverrides,
    /// Layer sharing strategy (`off`, `bind`, or `image`).
    pub share_mode: ShareMode,
    /// When `true`, capture build container stdout/stderr silently instead of streaming live.
    pub quiet: bool,
    /// Creator execution strategy (`Default`, `Binary`, `Image`, or `Disabled`).
    pub creator_mode: CreatorMode,
}

/// Outcome for a single active launch layer during `daypack build`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerOutcome {
    /// Layer was reused without re-running installation or re-exporting.
    Reused,
    /// Layer was freshly built (and exported according to `share_mode`).
    Built,
}

/// Per-layer summary included in [`BuildReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerReport {
    /// Escaped buildpack ID.
    pub buildpack: String,
    /// Layer name.
    pub layer: String,
    /// Whether the layer was reused or freshly built.
    pub outcome: LayerOutcome,
    /// Backing storage recorded in `manifest.toml`.
    pub backing: LayerBacking,
}

/// Wall-clock breakdown of the middle build execution phases (`detect → restore → build`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildPhaseTimings {
    /// Single-container `creator-lite` duration (`detect` → `restore` → `build`).
    CreatorLite(Duration),
    /// Phased non-creator durations (`detector` container, host `restore`, `builder` container).
    Phased {
        /// Phase 2 (`detector` container) duration.
        detect: Duration,
        /// Phase 3 (host `restore_layers`) duration.
        restore: Duration,
        /// Phase 4 (`builder` container) duration.
        build: Duration,
    },
}

impl Default for BuildPhaseTimings {
    fn default() -> Self {
        Self::CreatorLite(Duration::ZERO)
    }
}

/// Wall-clock duration breakdown across `daypack build` phases.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhaseTimings {
    /// Phase 1 (`analyze`) host duration (config, `analyzed.toml`, optional batched `existing_images` & RO cache staging).
    pub analyze: Duration,
    /// Middle execution phase timings (`creator-lite` or phased `detect` / `restore` / `build`).
    pub execution: BuildPhaseTimings,
    /// Phase 5 (`export`) host (+ optional `podman build`) duration.
    pub export: Duration,
    /// Total end-to-end `daypack build` duration.
    pub total: Duration,
}

/// Structured result returned by [`Daypack::build`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildReport {
    /// Resolved project state directory (`projects/<hash>/`).
    pub project_dir: PathBuf,
    /// Concrete creator strategy resolved for this build.
    pub creator: ResolvedCreator,
    /// Resulting `manifest.toml` written by `export`.
    pub manifest: ProjectManifest,
    /// Per-layer reuse/build outcomes.
    pub layers: Vec<LayerReport>,
    /// Phase-by-phase timing breakdown.
    pub timings: PhaseTimings,
}

/// Returns the compile-time default creator OCI image baked into non-Linux release builds
/// via `DAYPACK_DEFAULT_CREATOR_IMAGE`, if set and non-empty.
pub fn default_creator_image() -> Option<&'static str> {
    option_env!("DAYPACK_DEFAULT_CREATOR_IMAGE")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Structured read-only summary returned by [`Daypack::inspect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectReport {
    /// Resolved project state directory (`projects/<hash>/`).
    pub project_dir: PathBuf,
    /// Resolved build manifest (`manifest.toml`).
    pub manifest: ProjectManifest,
    /// Buildpacks recorded in `/layers/config/metadata.toml`.
    pub buildpacks: Vec<LaunchBuildpackMetadata>,
}

/// Scoped key for the host's in-memory restore allowlist so an opaque ID from one
/// `(buildpack, layer)` can never be replayed under a different buildpack or layer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct AllowlistKey {
    buildpack: String,
    layer: String,
    id: String,
}

type RestoreAllowlist = BTreeMap<AllowlistKey, LayerBacking>;

#[derive(Default)]
struct AnalyzeState {
    allowlist: RestoreAllowlist,
    seen_backings: BTreeMap<(String, String), Vec<LayerBacking>>,
}

/// Host-side state prepared by Phase 1 (`analyze`) and consumed by `creator-lite` and `export`.
struct AnalyzeOutput {
    /// Host-authoritative allowlist mapping `(escaped_bp, layer, opaque_id)` -> `LayerBacking`.
    allowlist: RestoreAllowlist,
    /// Normalized local layer image references fetched once in `ShareMode::Image`.
    existing_images: BTreeSet<String>,
    /// Optional ephemeral RO `CNB_CACHE_DIR` (`shared-layers.toml` + `sboms/`).
    cache_dir: Option<TempDirGuard>,
}

/// Prior-project layer metadata and optional SBOM directory discovered during host `analyze`.
struct PriorLayerInfo {
    layer_toml: LayerToml,
    backing: LayerBacking,
    sbom_dir: Option<PathBuf>,
}

/// Bundled mount and runtime inputs for constructing build-phase container specs.
struct BuildContainerInputs<'a> {
    image: &'a str,
    workspace: &'a Path,
    layers_dir: &'a Path,
    platform_dir: &'a Path,
    cache_dir: Option<&'a Path>,
    buildpacks: Option<&'a [BuildpackRef]>,
    stdio: ContainerStdio,
}

/// Bundled context for exporting layers within a single `daypack build`.
struct ExportContext<'a> {
    project: &'a ProjectPaths,
    share_mode: ShareMode,
    restored_layers: &'a BTreeMap<(String, String), LayerBacking>,
    existing_images: &'a BTreeSet<String>,
}

/// Top-level `daypack` CNB platform orchestrator (`analyze` → `creator-lite` → `export` + `launch`, `inspect`, and `clean`).
#[derive(Debug, Clone)]
pub struct Daypack<R: ContainerRuntime> {
    store: Store,
    runtime: R,
    default_builder: String,
}

impl<R: ContainerRuntime> Daypack<R> {
    /// Creates a new [`Daypack`] platform using `store`, `runtime`, and `DEFAULT_BASE_IMAGE`.
    pub fn new(store: Store, runtime: R) -> Self {
        Self::with_default_builder(store, runtime, cnb::DEFAULT_BASE_IMAGE)
    }

    /// Creates a new [`Daypack`] platform with a custom default base/builder image.
    pub fn with_default_builder(
        store: Store,
        runtime: R,
        default_builder: impl Into<String>,
    ) -> Self {
        Self {
            store,
            runtime,
            default_builder: default_builder.into(),
        }
    }

    /// Executes the 5 CNB build phases (`analyze` on host → `detect`/`restore`/`build` in one
    /// `creator-lite` container → `export` on host).
    pub fn build(&self, opts: &BuildOptions) -> Result<BuildReport> {
        let total_start = Instant::now();
        let workspace = canonical_workspace(&opts.workspace)?;
        let project = self.store.project_paths(&workspace)?;
        let _lock = self.store.lock_project_exclusive(&project)?;
        self.store.ensure_project_dirs(&project)?;

        let project_desc = cnb::load_project_descriptor(&workspace)?;
        let resolved = cnb::resolve_build_config(
            &workspace,
            &opts.overrides,
            project_desc.as_ref(),
            &self.default_builder,
        )?;
        let creator = resolve_creator_mode(&opts.creator_mode)?;

        let phase_stdio = if opts.quiet {
            ContainerStdio::Capture
        } else {
            ContainerStdio::Stream
        };

        let mut timings = PhaseTimings::default();

        // Phase 1: analyze (host-side: analyzed.toml + /layers/sbom/launch/ + order.toml +
        // batched existing_images in Image mode + optional ephemeral RO CNB_CACHE_DIR).
        let t = Instant::now();
        let analyze_out = self.phase_analyze(
            &project,
            &resolved.image,
            resolved.buildpacks.as_deref(),
            opts.share_mode,
        )?;
        let platform_dir = create_temp_platform_dir(&resolved.env)?;
        timings.analyze = t.elapsed();

        let container_inputs = BuildContainerInputs {
            image: &resolved.image,
            workspace: &workspace,
            layers_dir: &project.layers_dir,
            platform_dir: platform_dir.path(),
            cache_dir: analyze_out.cache_dir.as_ref().map(TempDirGuard::path),
            buildpacks: resolved.buildpacks.as_deref(),
            stdio: phase_stdio,
        };

        // Phases 2–4: either single-container `creator-lite` or phased `detector` → host `restore` → `builder`.
        timings.execution = match &creator {
            ResolvedCreator::Binary(_) | ResolvedCreator::Image(_) => {
                let t = Instant::now();
                let spec = build_creator_lite_spec(&container_inputs, &creator);
                let creator_image = match &creator {
                    ResolvedCreator::Image(image_ref) => Some(image_ref.as_str()),
                    _ => None,
                };
                run_creator_lite_container(&self.runtime, &spec, creator_image, opts.quiet)?;
                BuildPhaseTimings::CreatorLite(t.elapsed())
            }
            ResolvedCreator::Disabled => {
                let t_detect = Instant::now();
                let detect_spec =
                    build_lifecycle_phase_spec(&container_inputs, "/cnb/lifecycle/detector");
                run_phase_container(&self.runtime, "detector", &detect_spec)?;
                let detect = t_detect.elapsed();

                let t_restore = Instant::now();
                creator::restore_layers(&project.layers_dir, container_inputs.cache_dir)?;
                let restore = t_restore.elapsed();

                let t_build = Instant::now();
                let build_spec =
                    build_lifecycle_phase_spec(&container_inputs, "/cnb/lifecycle/builder");
                run_phase_container(&self.runtime, "builder", &build_spec)?;
                let build = t_build.elapsed();

                BuildPhaseTimings::Phased {
                    detect,
                    restore,
                    build,
                }
            }
        };

        // Phase 5: export (host-side allowlist resolution + local/shared export).
        let t = Instant::now();
        let group: GroupToml = fsutil::read_toml(&project.layers_dir.join("group.toml"))?;
        let restored_layers =
            resolve_restored_from_analyzed(&project.layers_dir, &analyze_out.allowlist)?;
        let export_ctx = ExportContext {
            project: &project,
            share_mode: opts.share_mode,
            restored_layers: &restored_layers,
            existing_images: &analyze_out.existing_images,
        };
        let (manifest, layers) =
            self.phase_export(&export_ctx, &workspace, &resolved.image, &group)?;
        timings.export = t.elapsed();
        timings.total = total_start.elapsed();

        Ok(BuildReport {
            project_dir: project.root,
            creator,
            manifest,
            layers,
            timings,
        })
    }

    /// Executes CNB `launch` via `/cnb/lifecycle/launcher` with an interactive shell (`bash`).
    pub fn shell(&self, workspace: &Path) -> Result<i32> {
        self.exec(
            workspace,
            &["bash".to_string()],
            ContainerStdio::Interactive,
        )
    }

    /// Executes CNB `launch` via `/cnb/lifecycle/launcher` for an arbitrary command.
    pub fn exec(&self, workspace: &Path, command: &[String], stdio: ContainerStdio) -> Result<i32> {
        let canonical = canonical_workspace(workspace)?;
        let project = self.store.project_paths(&canonical)?;
        if !project.manifest_path.exists() {
            return Err(DaypackError::NotBuilt {
                workspace: canonical,
                manifest: project.manifest_path,
            });
        }
        let _lock = self.store.lock_project_shared(&project)?;
        let manifest =
            self.store
                .load_manifest(&project)?
                .ok_or_else(|| DaypackError::NotBuilt {
                    workspace: canonical.clone(),
                    manifest: project.manifest_path.clone(),
                })?;

        fs::create_dir_all(&project.home_dir).map_err(fsutil::io_err(&project.home_dir))?;

        let mut env = BTreeMap::new();
        env.insert("HOME".to_string(), "/home/cnb".to_string());
        env.insert(
            "CNB_PLATFORM_API".to_string(),
            cnb::PLATFORM_API.to_string(),
        );
        env.insert(
            "CNB_EXEC_ENV".to_string(),
            cnb::EXEC_ENV_DEVELOPMENT.to_string(),
        );

        let mut mounts = vec![
            MountSpec {
                kind: MountKind::Bind {
                    source: canonical.clone(),
                },
                destination: PathBuf::from("/workspace"),
                read_only: false,
            },
            MountSpec {
                kind: MountKind::Bind {
                    source: project.home_dir.clone(),
                },
                destination: PathBuf::from("/home/cnb"),
                read_only: false,
            },
            MountSpec {
                kind: MountKind::Bind {
                    source: project.layers_dir.join("config/metadata.toml"),
                },
                destination: PathBuf::from("/layers/config/metadata.toml"),
                read_only: true,
            },
        ];

        for layer_mount in &manifest.layers {
            let destination = PathBuf::from("/layers")
                .join(&layer_mount.buildpack)
                .join(&layer_mount.layer);
            let kind = match &layer_mount.backing {
                LayerBacking::Local { path } | LayerBacking::Bind { path, .. } => MountKind::Bind {
                    source: path.clone(),
                },
                LayerBacking::Image { reference, .. } => MountKind::Image {
                    reference: reference.clone(),
                },
            };
            mounts.push(MountSpec {
                kind,
                destination,
                read_only: true,
            });
        }

        let mut args = Vec::with_capacity(command.len() + 1);
        args.push("--".to_string());
        args.extend(command.iter().cloned());

        let spec = ContainerSpec {
            image: manifest.image,
            entrypoint: Some("/cnb/lifecycle/launcher".to_string()),
            args,
            env,
            workdir: Some(PathBuf::from("/workspace")),
            mounts,
            stdio,
        };

        let output = self.runtime.run(&spec)?;
        Ok(output.exit_code)
    }

    /// Performs read-only inspection of the last `daypack build` for `workspace`.
    pub fn inspect(&self, workspace: &Path) -> Result<InspectReport> {
        let canonical = canonical_workspace(workspace)?;
        let project = self.store.project_paths(&canonical)?;
        if !project.manifest_path.exists() {
            return Err(DaypackError::NotBuilt {
                workspace: canonical,
                manifest: project.manifest_path,
            });
        }
        let _lock = self.store.lock_project_shared(&project)?;
        let manifest =
            self.store
                .load_manifest(&project)?
                .ok_or_else(|| DaypackError::NotBuilt {
                    workspace: canonical.clone(),
                    manifest: project.manifest_path.clone(),
                })?;

        let meta_path = project.layers_dir.join("config/metadata.toml");
        let buildpacks = if meta_path.is_file() {
            let meta: LaunchMetadataToml = fsutil::read_toml(&meta_path)?;
            meta.buildpacks
        } else {
            Vec::new()
        };

        Ok(InspectReport {
            project_dir: project.root,
            manifest,
            buildpacks,
        })
    }

    /// Cleans project state for `workspace` without touching `/workspace` or `shared/`.
    pub fn clean(&self, workspace: &Path, include_home: bool) -> Result<PathBuf> {
        let canonical = canonical_workspace(workspace)?;
        let project = self.store.project_paths(&canonical)?;
        if !project.root.exists() {
            return Ok(project.root);
        }
        let _lock = self.store.lock_project_exclusive(&project)?;
        self.store.clean_project(&canonical, include_home)?;
        Ok(project.root)
    }

    fn phase_analyze(
        &self,
        project: &ProjectPaths,
        image: &str,
        buildpacks: Option<&[BuildpackRef]>,
        share_mode: ShareMode,
    ) -> Result<AnalyzeOutput> {
        // Clear any leftover /layers/sbom/launch staging from an interrupted prior run.
        let sbom_launch_root = project.layers_dir.join("sbom").join("launch");
        if sbom_launch_root.exists() {
            fs::remove_dir_all(&sbom_launch_root).map_err(fsutil::io_err(&sbom_launch_root))?;
        }

        let prior_manifest = self.store.load_manifest(project)?;
        let all_shared = if share_mode != ShareMode::Off {
            self.store.list_all_shared_layers(share_mode)?
        } else {
            Vec::new()
        };

        let existing_images =
            self.probe_existing_images(share_mode, prior_manifest.as_ref(), &all_shared)?;

        let mut state = AnalyzeState::default();

        let analyzed_metadata = self.seed_prior_layers(
            project,
            prior_manifest.as_ref(),
            share_mode,
            &existing_images,
            &sbom_launch_root,
            &mut state,
        )?;

        // Omit `distro` so unmodified `lifecycle` reads `/etc/os-release` from the actual builder image
        // (`spec/platform.md:1311`, `lifecycle/platform/target_data.go:55-57, 128-130`).
        let analyzed = AnalyzedToml {
            run_image: AnalyzedRunImage {
                image: image.to_string(),
                target: TargetData {
                    os: "linux".to_string(),
                    arch: host_oci_arch().to_string(),
                    distro: None,
                },
            },
            metadata: analyzed_metadata,
        };
        fsutil::write_toml_atomic(&project.layers_dir.join("analyzed.toml"), &analyzed)?;
        write_or_clear_order_toml(project, buildpacks)?;

        let cache_dir =
            self.stage_shared_cache(share_mode, all_shared, &existing_images, &mut state)?;

        Ok(AnalyzeOutput {
            allowlist: state.allowlist,
            existing_images,
            cache_dir,
        })
    }

    fn probe_existing_images(
        &self,
        share_mode: ShareMode,
        prior_manifest: Option<&ProjectManifest>,
        all_shared: &[SharedLayer],
    ) -> Result<BTreeSet<String>> {
        if share_mode != ShareMode::Image {
            return Ok(BTreeSet::new());
        }

        let mut candidate_refs = BTreeSet::new();
        if let Some(manifest) = prior_manifest {
            for mount in &manifest.layers {
                if let LayerBacking::Image { reference, .. } = &mount.backing {
                    candidate_refs.insert(reference.clone());
                }
            }
        }
        for shared in all_shared {
            if let LayerBacking::Image { reference, .. } = &shared.backing {
                candidate_refs.insert(reference.clone());
            }
        }

        if candidate_refs.is_empty() {
            return Ok(BTreeSet::new());
        }
        let refs: Vec<String> = candidate_refs.into_iter().collect();
        self.runtime.existing_images(&refs)
    }

    fn seed_prior_layers(
        &self,
        project: &ProjectPaths,
        prior_manifest: Option<&ProjectManifest>,
        share_mode: ShareMode,
        existing_images: &BTreeSet<String>,
        sbom_launch_root: &Path,
        state: &mut AnalyzeState,
    ) -> Result<Option<AnalyzedLayersMetadata>> {
        let Some(manifest) = prior_manifest else {
            return Ok(None);
        };

        let prior_bp_info = load_prior_buildpack_identities(&project.layers_dir)?;
        let mut prior_by_bp: BTreeMap<String, BTreeMap<String, AnalyzedLayerMetadata>> =
            BTreeMap::new();
        let mut prior_seq = 0usize;

        for mount in &manifest.layers {
            let Some(info) =
                self.prior_manifest_layer(project, mount, share_mode, existing_images)?
            else {
                continue;
            };
            let id = format!("p{prior_seq}");
            prior_seq += 1;

            if let Some(sbom_dir) = &info.sbom_dir {
                fsutil::stage_layer_sboms_to_launch(
                    sbom_dir,
                    sbom_launch_root,
                    &mount.buildpack,
                    &mount.layer,
                )?;
            }

            state.allowlist.insert(
                AllowlistKey {
                    buildpack: mount.buildpack.clone(),
                    layer: mount.layer.clone(),
                    id: id.clone(),
                },
                info.backing.clone(),
            );
            state
                .seen_backings
                .entry((mount.buildpack.clone(), mount.layer.clone()))
                .or_default()
                .push(info.backing);

            prior_by_bp
                .entry(mount.buildpack.clone())
                .or_default()
                .insert(
                    mount.layer.clone(),
                    AnalyzedLayerMetadata {
                        sha: id,
                        metadata: info.layer_toml.metadata,
                        build: false,
                        launch: true,
                        cache: false,
                    },
                );
        }

        if prior_by_bp.is_empty() {
            return Ok(None);
        }

        let buildpacks = prior_by_bp
            .into_iter()
            .map(|(escaped_bp, layers)| {
                let (key, version) = prior_bp_info
                    .get(&escaped_bp)
                    .cloned()
                    .unwrap_or_else(|| (escaped_bp, String::new()));
                AnalyzedBuildpackMetadata {
                    key,
                    version,
                    layers,
                }
            })
            .collect();
        Ok(Some(AnalyzedLayersMetadata { buildpacks }))
    }

    fn stage_shared_cache(
        &self,
        share_mode: ShareMode,
        all_shared: Vec<SharedLayer>,
        existing_images: &BTreeSet<String>,
        state: &mut AnalyzeState,
    ) -> Result<Option<TempDirGuard>> {
        if share_mode == ShareMode::Off {
            return Ok(None);
        }

        let mut shared_entries: Vec<(SharedLayerEntry, Option<PathBuf>)> = Vec::new();
        let mut shared_seq = 0usize;

        for shared in all_shared {
            let key = (shared.buildpack.clone(), shared.layer.clone());
            if state
                .seen_backings
                .get(&key)
                .is_some_and(|list| list.iter().any(|b| b == &shared.backing))
            {
                continue;
            }
            if let LayerBacking::Image { reference, .. } = &shared.backing
                && !existing_images.contains(runtime::normalize_image_ref(reference))
            {
                continue;
            }

            let id = format!("s{shared_seq}");
            shared_seq += 1;

            state.allowlist.insert(
                AllowlistKey {
                    buildpack: shared.buildpack.clone(),
                    layer: shared.layer.clone(),
                    id: id.clone(),
                },
                shared.backing.clone(),
            );
            state
                .seen_backings
                .entry(key)
                .or_default()
                .push(shared.backing);

            let sbom_src =
                self.store
                    .shared_sboms_dir(&shared.buildpack, &shared.layer, &shared.digest);
            let has_sboms = fsutil::has_layer_sboms(&sbom_src, &shared.layer)?;
            let sbom_rel = has_sboms.then(|| format!("sboms/{id}"));

            shared_entries.push((
                SharedLayerEntry {
                    id,
                    buildpack: shared.buildpack,
                    name: shared.layer,
                    sbom_dir: sbom_rel,
                    metadata: shared.layer_toml.metadata,
                },
                has_sboms.then_some(sbom_src),
            ));
        }

        if shared_entries.is_empty() {
            return Ok(None);
        }

        let guard = TempDirGuard::create("daypack-cache")?;
        let mut entries = Vec::with_capacity(shared_entries.len());
        for (entry, sbom_src) in shared_entries {
            if let (Some(src), Some(rel)) = (sbom_src, &entry.sbom_dir) {
                let dst = guard.path().join(rel);
                fs::create_dir_all(&dst).map_err(fsutil::io_err(&dst))?;
                fsutil::copy_layer_sboms(&src, &dst, &entry.name)?;
            }
            entries.push(entry);
        }
        let manifest = SharedLayersToml { layers: entries };
        fsutil::write_toml_atomic(&guard.path().join(SHARED_LAYERS_FILENAME), &manifest)?;
        Ok(Some(guard))
    }

    fn prior_manifest_layer(
        &self,
        project: &ProjectPaths,
        mount: &LaunchLayerMount,
        share_mode: ShareMode,
        existing_images: &BTreeSet<String>,
    ) -> Result<Option<PriorLayerInfo>> {
        let project_toml = project.exported_layer_toml_path(&mount.buildpack, &mount.layer);
        let project_sbom_dir = project.exported_bp_dir(&mount.buildpack);

        match &mount.backing {
            LayerBacking::Local { path } => {
                if !path.starts_with(&project.exported_dir)
                    || !path.is_dir()
                    || !project_toml.is_file()
                {
                    return Ok(None);
                }
                let saved: LayerToml = fsutil::read_toml(&project_toml)?;
                // When sharing is turned on for a daypack_share layer previously built locally,
                // let `shared/` or a fresh build promote it.
                if share_mode != ShareMode::Off && saved.is_daypack_shareable() {
                    return Ok(None);
                }
                Ok(Some(PriorLayerInfo {
                    layer_toml: saved,
                    backing: mount.backing.clone(),
                    sbom_dir: project_sbom_dir.is_dir().then_some(project_sbom_dir),
                }))
            }
            LayerBacking::Bind { digest, path } => {
                if share_mode != ShareMode::Bind || !path.is_dir() {
                    return Ok(None);
                }
                let shared_toml =
                    self.store
                        .shared_layer_toml_path(&mount.buildpack, &mount.layer, digest);
                let toml_path = if project_toml.is_file() {
                    project_toml
                } else if shared_toml.is_file() {
                    shared_toml
                } else {
                    return Ok(None);
                };
                let shared_sboms =
                    self.store
                        .shared_sboms_dir(&mount.buildpack, &mount.layer, digest);
                let sbom_dir = if fsutil::has_layer_sboms(&project_sbom_dir, &mount.layer)? {
                    Some(project_sbom_dir)
                } else if fsutil::has_layer_sboms(&shared_sboms, &mount.layer)? {
                    Some(shared_sboms)
                } else {
                    None
                };
                Ok(Some(PriorLayerInfo {
                    layer_toml: fsutil::read_toml(&toml_path)?,
                    backing: mount.backing.clone(),
                    sbom_dir,
                }))
            }
            LayerBacking::Image { digest, reference } => {
                if share_mode != ShareMode::Image
                    || !existing_images.contains(runtime::normalize_image_ref(reference))
                {
                    return Ok(None);
                }
                let shared_toml =
                    self.store
                        .shared_layer_toml_path(&mount.buildpack, &mount.layer, digest);
                let toml_path = if project_toml.is_file() {
                    project_toml
                } else if shared_toml.is_file() {
                    shared_toml
                } else {
                    return Ok(None);
                };
                let shared_sboms =
                    self.store
                        .shared_sboms_dir(&mount.buildpack, &mount.layer, digest);
                let sbom_dir = if fsutil::has_layer_sboms(&project_sbom_dir, &mount.layer)? {
                    Some(project_sbom_dir)
                } else if fsutil::has_layer_sboms(&shared_sboms, &mount.layer)? {
                    Some(shared_sboms)
                } else {
                    None
                };
                Ok(Some(PriorLayerInfo {
                    layer_toml: fsutil::read_toml(&toml_path)?,
                    backing: mount.backing.clone(),
                    sbom_dir,
                }))
            }
        }
    }

    fn phase_export(
        &self,
        ctx: &ExportContext<'_>,
        workspace: &Path,
        image: &str,
        group: &GroupToml,
    ) -> Result<(ProjectManifest, Vec<LayerReport>)> {
        let mut manifest_layers = Vec::new();
        let mut layer_reports = Vec::new();

        for elem in &group.group {
            let escaped_bp = cnb::escape_buildpack_id(&elem.id);
            let bp_dir = ctx.project.layers_dir.join(&escaped_bp);
            for entry in fsutil::sorted_dir_entries_if_exists(&bp_dir)? {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let Some(layer_name) = fsutil::layer_name_from_toml(&name) else {
                    continue;
                };
                if let Some((mount, report)) =
                    self.export_single_layer(ctx, &escaped_bp, layer_name)?
                {
                    manifest_layers.push(mount);
                    layer_reports.push(report);
                }
            }
        }

        let manifest = ProjectManifest {
            image: image.to_string(),
            share_mode: ctx.share_mode,
            workspace: workspace.to_path_buf(),
            layers: manifest_layers,
        };
        self.store.save_manifest(ctx.project, &manifest)?;
        Ok((manifest, layer_reports))
    }

    fn export_single_layer(
        &self,
        ctx: &ExportContext<'_>,
        escaped_bp: &str,
        layer_name: &str,
    ) -> Result<Option<(LaunchLayerMount, LayerReport)>> {
        let bp_dir = ctx.project.layers_dir.join(escaped_bp);
        let toml_path = bp_dir.join(format!("{layer_name}.toml"));
        let layer_toml: LayerToml = fsutil::read_toml(&toml_path)?;
        let types = layer_toml.flags();
        if !types.launch {
            return Ok(None);
        }

        let layer_dir = bp_dir.join(layer_name);
        let key = (escaped_bp.to_string(), layer_name.to_string());
        let is_reusable_launch = !types.build && !types.cache;

        let (outcome, backing) = if !layer_dir.exists() {
            let Some(existing) = ctx.restored_layers.get(&key) else {
                eprintln!(
                    "daypack warning: layer {escaped_bp}/{layer_name} declared launch=true without a directory or allowlisted restored layer; skipping"
                );
                return Ok(None);
            };
            // Persist any post-rebuild metadata/SBOM updates per spec/buildpack.md:321-322.
            if is_reusable_launch {
                persist_project_layer_metadata(
                    ctx.project,
                    &bp_dir,
                    escaped_bp,
                    layer_name,
                    &layer_toml,
                )?;
            }
            (LayerOutcome::Reused, existing.clone())
        } else if layer_toml.is_daypack_shareable()
            && is_reusable_launch
            && ctx.share_mode != ShareMode::Off
        {
            let backing = self.export_shared_layer(
                ctx,
                &bp_dir,
                escaped_bp,
                layer_name,
                &layer_dir,
                &layer_toml,
            )?;
            persist_project_layer_metadata(
                ctx.project,
                &bp_dir,
                escaped_bp,
                layer_name,
                &layer_toml,
            )?;
            (LayerOutcome::Built, backing)
        } else if is_reusable_launch {
            let backing =
                self.store
                    .store_local_exported(ctx.project, escaped_bp, layer_name, &layer_dir)?;
            persist_project_layer_metadata(
                ctx.project,
                &bp_dir,
                escaped_bp,
                layer_name,
                &layer_toml,
            )?;
            (LayerOutcome::Built, backing)
        } else {
            // cache=true or build=true launch layer stays in projects/<hash>/layers/<bp>/<layer>.
            (LayerOutcome::Built, LayerBacking::Local { path: layer_dir })
        };

        let mount = LaunchLayerMount {
            buildpack: escaped_bp.to_string(),
            layer: layer_name.to_string(),
            backing: backing.clone(),
        };
        let report = LayerReport {
            buildpack: escaped_bp.to_string(),
            layer: layer_name.to_string(),
            outcome,
            backing,
        };
        Ok(Some((mount, report)))
    }

    fn export_shared_layer(
        &self,
        ctx: &ExportContext<'_>,
        bp_dir: &Path,
        escaped_bp: &str,
        layer_name: &str,
        layer_dir: &Path,
        layer_toml: &LayerToml,
    ) -> Result<LayerBacking> {
        let digest = Store::hash_layer(layer_dir, layer_toml)?;
        let backing = match ctx.share_mode {
            ShareMode::Off => unreachable!(),
            ShareMode::Bind => self
                .store
                .store_shared_bind(escaped_bp, layer_name, &digest, layer_dir, layer_toml)?,
            ShareMode::Image => {
                let image_ref = format!("localhost/cnb-layer/{digest}");
                if !ctx
                    .existing_images
                    .contains(runtime::normalize_image_ref(&image_ref))
                {
                    self.runtime.build_layer_image(layer_dir, &image_ref)?;
                }
                let backing = self
                    .store
                    .record_shared_image(escaped_bp, layer_name, &digest, &image_ref, layer_toml)?;
                fs::remove_dir_all(layer_dir).map_err(fsutil::io_err(layer_dir))?;
                backing
            }
        };

        // Store immutable SBOMs alongside the shared entry for cross-project restore.
        let shared_sboms = self.store.shared_sboms_dir(escaped_bp, layer_name, &digest);
        if !shared_sboms.exists() {
            fsutil::copy_layer_sboms(bp_dir, &shared_sboms, layer_name)?;
        }

        Ok(backing)
    }
}

fn load_prior_buildpack_identities(
    layers_dir: &Path,
) -> Result<BTreeMap<String, (String, String)>> {
    let meta_path = layers_dir.join("config/metadata.toml");
    let mut map = BTreeMap::new();
    if meta_path.is_file() {
        let meta: LaunchMetadataToml = fsutil::read_toml(&meta_path)?;
        for bp in meta.buildpacks {
            map.insert(cnb::escape_buildpack_id(&bp.id), (bp.id, bp.version));
        }
    }
    Ok(map)
}

fn resolve_restored_from_analyzed(
    layers_dir: &Path,
    allowlist: &RestoreAllowlist,
) -> Result<BTreeMap<(String, String), LayerBacking>> {
    let analyzed_path = layers_dir.join("analyzed.toml");
    let analyzed: AnalyzedToml = fsutil::read_toml(&analyzed_path)?;
    let mut restored = BTreeMap::new();

    if let Some(meta) = analyzed.metadata {
        for bp in meta.buildpacks {
            let escaped_bp = cnb::escape_buildpack_id(&bp.key);
            for (layer_name, layer) in bp.layers {
                if layer.sha.is_empty() {
                    continue;
                }
                let allow_key = AllowlistKey {
                    buildpack: escaped_bp.clone(),
                    layer: layer_name.clone(),
                    id: layer.sha,
                };
                if let Some(backing) = allowlist.get(&allow_key) {
                    restored.insert((escaped_bp.clone(), layer_name), backing.clone());
                }
            }
        }
    }

    Ok(restored)
}

fn resolve_creator_mode(mode: &CreatorMode) -> Result<ResolvedCreator> {
    resolve_creator_mode_for_os(
        mode,
        cfg!(target_os = "linux"),
        default_creator_image(),
        || std::env::current_exe().map_err(fsutil::io_err("current_exe")),
    )
}

fn resolve_creator_mode_for_os(
    mode: &CreatorMode,
    is_linux_host: bool,
    default_image: Option<&str>,
    current_exe: impl FnOnce() -> Result<PathBuf>,
) -> Result<ResolvedCreator> {
    match mode {
        CreatorMode::Disabled => Ok(ResolvedCreator::Disabled),
        CreatorMode::Binary(path) => Ok(ResolvedCreator::Binary(validate_creator_binary(
            path,
            "--creator-bin / DAYPACK_CREATOR_BIN",
        )?)),
        CreatorMode::Image(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(DaypackError::InvalidConfig(
                    "--creator-image / DAYPACK_CREATOR_IMAGE must not be empty".to_string(),
                ));
            }
            Ok(ResolvedCreator::Image(trimmed.to_string()))
        }
        CreatorMode::Default => {
            if is_linux_host {
                let exe = current_exe()?;
                Ok(ResolvedCreator::Binary(validate_creator_binary(
                    &exe,
                    "host daypack executable",
                )?))
            } else if let Some(image_ref) = default_image {
                Ok(ResolvedCreator::Image(image_ref.to_string()))
            } else {
                Err(DaypackError::InvalidConfig(
                    "cannot run creator-lite with a non-Linux host binary and no default creator image; pass --no-creator, --creator-image <ref>, or --creator-bin <linux-elf>"
                        .to_string(),
                ))
            }
        }
    }
}

fn validate_creator_binary(path: &Path, label: &str) -> Result<PathBuf> {
    let canonical = fs::canonicalize(path).map_err(|_| {
        DaypackError::InvalidConfig(format!("{label} `{}` does not exist", path.display()))
    })?;
    if !canonical.is_file() {
        return Err(DaypackError::InvalidConfig(format!(
            "{label} `{}` is not a file",
            canonical.display()
        )));
    }
    let mut magic = [0u8; 4];
    let mut file = File::open(&canonical).map_err(fsutil::io_err(&canonical))?;
    match file.read_exact(&mut magic) {
        Ok(()) if magic == *b"\x7fELF" => Ok(canonical),
        Ok(()) => Err(DaypackError::InvalidConfig(format!(
            "{label} `{}` is not a Linux ELF binary (expected \\x7fELF header); pass --no-creator, --creator-image <ref>, or a Linux ELF via --creator-bin",
            canonical.display()
        ))),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(DaypackError::InvalidConfig(format!(
                "{label} `{}` is not a Linux ELF binary (expected \\x7fELF header); pass --no-creator, --creator-image <ref>, or a Linux ELF via --creator-bin",
                canonical.display()
            )))
        }
        Err(err) => Err(fsutil::io_err(&canonical)(err)),
    }
}

fn persist_project_layer_metadata(
    project: &ProjectPaths,
    bp_dir: &Path,
    escaped_bp: &str,
    layer_name: &str,
    layer_toml: &LayerToml,
) -> Result<()> {
    let exported_toml = project.exported_layer_toml_path(escaped_bp, layer_name);
    fsutil::write_toml_atomic(&exported_toml, layer_toml)?;
    let exported_bp = project.exported_bp_dir(escaped_bp);
    fsutil::remove_layer_sboms(&exported_bp, layer_name)?;
    fsutil::copy_layer_sboms(bp_dir, &exported_bp, layer_name)?;
    Ok(())
}

fn canonical_workspace(workspace: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(workspace).map_err(fsutil::io_err(workspace))?;
    if !canonical.is_dir() {
        return Err(DaypackError::InvalidConfig(format!(
            "workspace `{}` is not a directory",
            canonical.display()
        )));
    }
    Ok(canonical)
}

fn write_or_clear_order_toml(
    project: &ProjectPaths,
    buildpacks: Option<&[BuildpackRef]>,
) -> Result<()> {
    let order_path = project.layers_dir.join("order.toml");
    if let Some(bps) = buildpacks {
        let order = cnb::build_order_toml(bps);
        fsutil::write_toml_atomic(&order_path, &order)?;
    } else if order_path.exists() {
        fs::remove_file(&order_path).map_err(fsutil::io_err(&order_path))?;
    }
    Ok(())
}

fn common_build_env_and_mounts(
    inputs: &BuildContainerInputs<'_>,
) -> (BTreeMap<String, String>, Vec<MountSpec>) {
    let mut env = BTreeMap::new();
    env.insert(
        "CNB_PLATFORM_API".to_string(),
        cnb::PLATFORM_API.to_string(),
    );
    env.insert(
        "CNB_EXEC_ENV".to_string(),
        cnb::EXEC_ENV_DEVELOPMENT.to_string(),
    );

    let mut mounts = vec![
        MountSpec {
            kind: MountKind::Bind {
                source: inputs.workspace.to_path_buf(),
            },
            destination: PathBuf::from("/workspace"),
            read_only: false,
        },
        MountSpec {
            kind: MountKind::Bind {
                source: inputs.layers_dir.to_path_buf(),
            },
            destination: PathBuf::from("/layers"),
            read_only: false,
        },
        MountSpec {
            kind: MountKind::Bind {
                source: inputs.platform_dir.to_path_buf(),
            },
            destination: PathBuf::from("/platform"),
            read_only: true,
        },
    ];

    if let Some(bps) = inputs.buildpacks {
        for bp in bps {
            if let BuildpackRef::LocalDir {
                path, id, version, ..
            } = bp
            {
                let dst = PathBuf::from("/cnb/buildpacks")
                    .join(cnb::escape_buildpack_id(id))
                    .join(version);
                mounts.push(MountSpec {
                    kind: MountKind::Bind {
                        source: path.clone(),
                    },
                    destination: dst,
                    read_only: true,
                });
            }
        }
    }

    (env, mounts)
}

fn build_creator_lite_spec(
    inputs: &BuildContainerInputs<'_>,
    creator: &ResolvedCreator,
) -> ContainerSpec {
    let (mut env, mut mounts) = common_build_env_and_mounts(inputs);

    let entrypoint = match creator {
        ResolvedCreator::Binary(path) => {
            mounts.push(MountSpec {
                kind: MountKind::Bind {
                    source: path.clone(),
                },
                destination: PathBuf::from(CONTAINER_DAYPACK_PATH),
                read_only: true,
            });
            CONTAINER_DAYPACK_PATH.to_string()
        }
        ResolvedCreator::Image(reference) => {
            mounts.push(MountSpec {
                kind: MountKind::Image {
                    reference: reference.clone(),
                },
                destination: PathBuf::from(CONTAINER_DAYPACK_IMAGE_DIR),
                read_only: true,
            });
            CONTAINER_DAYPACK_IMAGE_ENTRYPOINT.to_string()
        }
        ResolvedCreator::Disabled => {
            unreachable!("build_creator_lite_spec is only called for Binary or Image creator modes")
        }
    };

    if let Some(cache_src) = inputs.cache_dir {
        env.insert("CNB_CACHE_DIR".to_string(), CONTAINER_CACHE_DIR.to_string());
        mounts.push(MountSpec {
            kind: MountKind::Bind {
                source: cache_src.to_path_buf(),
            },
            destination: PathBuf::from(CONTAINER_CACHE_DIR),
            read_only: true,
        });
    }

    ContainerSpec {
        image: inputs.image.to_string(),
        entrypoint: Some(entrypoint),
        args: vec!["creator-lite".to_string()],
        env,
        workdir: Some(PathBuf::from("/workspace")),
        mounts,
        stdio: inputs.stdio,
    }
}

fn build_lifecycle_phase_spec(
    inputs: &BuildContainerInputs<'_>,
    entrypoint: &str,
) -> ContainerSpec {
    let (env, mounts) = common_build_env_and_mounts(inputs);
    ContainerSpec {
        image: inputs.image.to_string(),
        entrypoint: Some(entrypoint.to_string()),
        args: Vec::new(),
        env,
        workdir: Some(PathBuf::from("/workspace")),
        mounts,
        stdio: inputs.stdio,
    }
}

fn combined_container_output(out: runtime::ContainerOutput) -> String {
    if out.stderr.trim().is_empty() && !out.stdout.trim().is_empty() {
        out.stdout
    } else {
        out.stderr
    }
}

fn run_creator_lite_container<R: ContainerRuntime>(
    runtime: &R,
    spec: &ContainerSpec,
    creator_image: Option<&str>,
    quiet: bool,
) -> Result<()> {
    run_creator_lite_container_with_notice(runtime, spec, creator_image, quiet, |msg| {
        eprintln!("{msg}");
    })
}

fn run_creator_lite_container_with_notice<R: ContainerRuntime>(
    runtime: &R,
    spec: &ContainerSpec,
    creator_image: Option<&str>,
    quiet: bool,
    mut emit_notice: impl FnMut(&str),
) -> Result<()> {
    let mut out = runtime.run(spec)?;
    if out.exit_code != 0
        && let Some(image_ref) = creator_image
        && let Ok(existing) = runtime.existing_images(&[image_ref.to_string()])
        && !existing.contains(runtime::normalize_image_ref(image_ref))
    {
        if !quiet {
            emit_notice(&format!("pulling creator image {image_ref}..."));
        }
        runtime.pull_image(image_ref)?;
        out = runtime.run(spec)?;
    }

    if out.exit_code != 0 {
        let exit_code = out.exit_code;
        let mut combined = combined_container_output(out);
        if combined.contains("GLIBC_") || combined.contains("ld-linux") {
            let musl_target = format!("{}-unknown-linux-musl", std::env::consts::ARCH);
            combined.push_str(&format!(
                "\nhint: the host `daypack` binary appears dynamically linked against a newer glibc than the builder image; build a static musl binary (`cargo build --release --target {musl_target}`), pass `--no-creator`, or set `--creator-bin`"
            ));
        }
        return Err(DaypackError::ContainerFailed {
            command: "creator-lite".to_string(),
            exit_code: Some(exit_code),
            stderr: combined,
        });
    }
    Ok(())
}

fn run_phase_container<R: ContainerRuntime>(
    runtime: &R,
    phase_name: &str,
    spec: &ContainerSpec,
) -> Result<()> {
    let out = runtime.run(spec)?;
    if out.exit_code != 0 {
        let exit_code = out.exit_code;
        return Err(DaypackError::ContainerFailed {
            command: phase_name.to_string(),
            exit_code: Some(exit_code),
            stderr: combined_container_output(out),
        });
    }
    Ok(())
}

fn host_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn create_temp_platform_dir(env: &BTreeMap<String, String>) -> Result<TempDirGuard> {
    let guard = TempDirGuard::create("daypack-platform")?;
    let env_dir = guard.path().join("env");
    fs::create_dir_all(&env_dir).map_err(fsutil::io_err(&env_dir))?;
    for (k, v) in env {
        cnb::validate_env_name(k)?;
        let file_path = env_dir.join(k);
        fs::write(&file_path, v).map_err(fsutil::io_err(&file_path))?;
    }
    Ok(guard)
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&path).map_err(fsutil::io_err(&path))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cnb::LayerTypes;

    static LIFECYCLE_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(tag: &str) -> Self {
            let seq = LIFECYCLE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "daypack-lifecycle-unit-{tag}-{}-{seq}",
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

    struct DummyRuntime;
    impl ContainerRuntime for DummyRuntime {
        fn run(&self, _spec: &ContainerSpec) -> Result<crate::runtime::ContainerOutput> {
            unreachable!()
        }
        fn build_layer_image(&self, _layer_dir: &Path, _image_ref: &str) -> Result<()> {
            unreachable!()
        }
        fn existing_images(&self, _image_refs: &[String]) -> Result<BTreeSet<String>> {
            Ok(BTreeSet::new())
        }
        fn pull_image(&self, _image_ref: &str) -> Result<()> {
            unreachable!()
        }
    }

    fn make_layer_toml(ver: &str, extra: Option<(&str, &str)>) -> LayerToml {
        let mut metadata = toml::Table::new();
        metadata.insert("version".into(), toml::Value::String(ver.into()));
        metadata.insert("daypack_share".into(), toml::Value::Boolean(true));
        if let Some((k, v)) = extra {
            metadata.insert(k.into(), toml::Value::String(v.into()));
        }
        LayerToml {
            types: Some(LayerTypes {
                launch: true,
                build: false,
                cache: false,
            }),
            metadata,
        }
    }

    #[test]
    fn reused_layer_updates_metadata_and_sboms_cleaned_and_restored() {
        let root = TestTempDir::new("reuse-meta-sbom");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        let dp = Daypack::new(store.clone(), DummyRuntime);

        let bp_dir = project.layers_dir.join("hone_toy-jq");
        fs::create_dir_all(bp_dir.join("jq/bin")).unwrap();
        fs::write(bp_dir.join("jq/bin/jq"), "jq-bin").unwrap();
        fsutil::write_toml_atomic(
            &bp_dir.join("jq.toml"),
            &make_layer_toml("1.7", Some(("note", "v1"))),
        )
        .unwrap();
        fs::write(bp_dir.join("jq.sbom.cdx.json"), r#"{"bom":"v1"}"#).unwrap();

        // Also create a non-cached build-only layer with an SBOM to verify cleanup.
        fs::create_dir_all(bp_dir.join("scratch")).unwrap();
        fsutil::write_toml_atomic(
            &bp_dir.join("scratch.toml"),
            &LayerToml {
                types: Some(LayerTypes {
                    build: true,
                    cache: false,
                    launch: false,
                }),
                metadata: toml::Table::new(),
            },
        )
        .unwrap();
        fs::write(bp_dir.join("scratch.sbom.cdx.json"), r#"{"bom":"scratch"}"#).unwrap();

        let group = GroupToml {
            group: vec![cnb::GroupElement {
                id: "hone/toy-jq".to_string(),
                version: "0.1.0".to_string(),
                api: Some("0.12".to_string()),
            }],
        };
        fsutil::write_toml_atomic(&project.layers_dir.join("group.toml"), &group).unwrap();

        // Export 1: builds shared Bind layer + saves SBOM & project metadata.
        let ctx1 = ExportContext {
            project: &project,
            share_mode: ShareMode::Bind,
            restored_layers: &BTreeMap::new(),
            existing_images: &BTreeSet::new(),
        };
        let (_m1, _) = dp
            .phase_export(&ctx1, &ws, cnb::DEFAULT_BASE_IMAGE, &group)
            .unwrap();

        // Analyze + Restore before Build 2: scratch + scratch.sbom removed; jq.toml + jq.sbom restored.
        let a2 = dp
            .phase_analyze(&project, cnb::DEFAULT_BASE_IMAGE, None, ShareMode::Bind)
            .unwrap();
        crate::creator::restore_layers(
            &project.layers_dir,
            a2.cache_dir.as_ref().map(TempDirGuard::path),
        )
        .unwrap();
        let restored = resolve_restored_from_analyzed(&project.layers_dir, &a2.allowlist).unwrap();

        assert!(!bp_dir.join("scratch.sbom.cdx.json").exists());
        assert!(bp_dir.join("jq.sbom.cdx.json").is_file());

        // Simulate buildpack reusing jq (no jq/ dir) while updating metadata note -> "v2" and SBOM -> "v2".
        fsutil::write_toml_atomic(
            &bp_dir.join("jq.toml"),
            &make_layer_toml("1.7", Some(("note", "v2"))),
        )
        .unwrap();
        fs::write(bp_dir.join("jq.sbom.cdx.json"), r#"{"bom":"v2"}"#).unwrap();

        let ctx2 = ExportContext {
            project: &project,
            share_mode: ShareMode::Bind,
            restored_layers: &restored,
            existing_images: &BTreeSet::new(),
        };
        let (_m2, reports2) = dp
            .phase_export(&ctx2, &ws, cnb::DEFAULT_BASE_IMAGE, &group)
            .unwrap();
        assert_eq!(reports2[0].outcome, LayerOutcome::Reused);

        // Analyze + Restore before Build 3: must surface updated note="v2" and SBOM "v2"!
        let a3 = dp
            .phase_analyze(&project, cnb::DEFAULT_BASE_IMAGE, None, ShareMode::Bind)
            .unwrap();
        crate::creator::restore_layers(
            &project.layers_dir,
            a3.cache_dir.as_ref().map(TempDirGuard::path),
        )
        .unwrap();

        let restored_toml: LayerToml = fsutil::read_toml(&bp_dir.join("jq.toml")).unwrap();
        assert_eq!(
            restored_toml
                .metadata
                .get("note")
                .and_then(toml::Value::as_str),
            Some("v2")
        );
        assert_eq!(
            fs::read_to_string(bp_dir.join("jq.sbom.cdx.json")).unwrap(),
            r#"{"bom":"v2"}"#
        );
    }

    #[test]
    fn resolve_restored_from_analyzed_rejects_unallowlisted_and_cross_scoped_ids() {
        let root = TestTempDir::new("allowlist-unit");
        let layers = root.path();

        let mut allowlist = RestoreAllowlist::new();
        allowlist.insert(
            AllowlistKey {
                buildpack: "hone_toy-jq".to_string(),
                layer: "jq".to_string(),
                id: "p0".to_string(),
            },
            LayerBacking::Local {
                path: PathBuf::from("/legit"),
            },
        );

        let mut wrong_layer = BTreeMap::new();
        wrong_layer.insert(
            "other-layer".to_string(),
            AnalyzedLayerMetadata {
                sha: "p0".to_string(),
                metadata: toml::Table::new(),
                build: false,
                launch: true,
                cache: false,
            },
        );
        let mut wrong_bp_layers = BTreeMap::new();
        wrong_bp_layers.insert(
            "jq".to_string(),
            AnalyzedLayerMetadata {
                sha: "p0".to_string(),
                metadata: toml::Table::new(),
                build: false,
                launch: true,
                cache: false,
            },
        );
        let mut forged_layers = BTreeMap::new();
        forged_layers.insert(
            "jq".to_string(),
            AnalyzedLayerMetadata {
                sha: "forged-id".to_string(),
                metadata: toml::Table::new(),
                build: false,
                launch: true,
                cache: false,
            },
        );

        let analyzed = AnalyzedToml {
            run_image: AnalyzedRunImage {
                image: cnb::DEFAULT_BASE_IMAGE.to_string(),
                target: TargetData {
                    os: "linux".to_string(),
                    arch: "amd64".to_string(),
                    distro: None,
                },
            },
            metadata: Some(AnalyzedLayersMetadata {
                buildpacks: vec![
                    // Valid ID replayed under wrong layer name
                    AnalyzedBuildpackMetadata {
                        key: "hone/toy-jq".to_string(),
                        version: "0.1.0".to_string(),
                        layers: wrong_layer,
                    },
                    // Valid ID replayed under wrong buildpack
                    AnalyzedBuildpackMetadata {
                        key: "hone/other-bp".to_string(),
                        version: "0.1.0".to_string(),
                        layers: wrong_bp_layers,
                    },
                    // Unknown/forged ID under right buildpack & layer
                    AnalyzedBuildpackMetadata {
                        key: "hone/toy-jq".to_string(),
                        version: "0.1.0".to_string(),
                        layers: forged_layers,
                    },
                ],
            }),
        };
        fsutil::write_toml_atomic(&layers.join("analyzed.toml"), &analyzed).unwrap();

        let resolved = resolve_restored_from_analyzed(layers, &allowlist).unwrap();
        assert!(
            resolved.is_empty(),
            "allowlist must reject unknown IDs and valid IDs replayed under another buildpack or layer"
        );
    }

    #[test]
    fn resolve_creator_mode_validates_elf_and_os_defaults() {
        let dir = TestTempDir::new("creator-mode-resolution");

        let missing = dir.path().join("does-not-exist");
        let macho = dir.path().join("daypack-macho");
        fs::write(&macho, b"\xcf\xfa\xed\xfe\x00\x00\x00\x00").unwrap();
        let short_file = dir.path().join("short");
        fs::write(&short_file, b"elf").unwrap();
        let valid_elf = dir.path().join("daypack-elf");
        fs::write(&valid_elf, b"\x7fELF\x02\x01\x01\x00").unwrap();
        let canonical_elf = fs::canonicalize(&valid_elf).unwrap();

        // Explicit Binary validation rejects missing, directory, Mach-O, and short/non-ELF files.
        for bad in [&missing, dir.path(), &macho, &short_file] {
            let err = resolve_creator_mode_for_os(
                &CreatorMode::Binary(bad.to_path_buf()),
                true,
                None,
                || unreachable!(),
            )
            .unwrap_err();
            assert!(
                matches!(err, DaypackError::InvalidConfig(_)),
                "expected InvalidConfig for {bad:?}, got {err:?}"
            );
        }

        // Valid ELF succeeds on both Linux and non-Linux hosts.
        for is_linux in [true, false] {
            let resolved = resolve_creator_mode_for_os(
                &CreatorMode::Binary(valid_elf.clone()),
                is_linux,
                None,
                || unreachable!(),
            )
            .unwrap();
            assert_eq!(resolved, ResolvedCreator::Binary(canonical_elf.clone()));
        }

        // Linux Default uses current_exe (must be ELF).
        let linux_default =
            resolve_creator_mode_for_os(
                &CreatorMode::Default,
                true,
                None,
                || Ok(valid_elf.clone()),
            )
            .unwrap();
        assert_eq!(linux_default, ResolvedCreator::Binary(canonical_elf));

        // Non-Linux Default with no compiled-in image fails fast (strict dev behavior).
        let non_linux_dev =
            resolve_creator_mode_for_os(&CreatorMode::Default, false, None, || unreachable!())
                .unwrap_err();
        assert!(matches!(non_linux_dev, DaypackError::InvalidConfig(_)));

        // Non-Linux Default with compiled-in release image resolves to ResolvedCreator::Image.
        let non_linux_rel = resolve_creator_mode_for_os(
            &CreatorMode::Default,
            false,
            Some("ghcr.io/hone/daypack-creator:v0.1.0"),
            || unreachable!(),
        )
        .unwrap();
        assert_eq!(
            non_linux_rel,
            ResolvedCreator::Image("ghcr.io/hone/daypack-creator:v0.1.0".to_string())
        );

        // Explicit Image trims whitespace and rejects empty refs.
        let img = resolve_creator_mode_for_os(
            &CreatorMode::Image("  ghcr.io/hone/daypack-creator:v0.2.0  ".to_string()),
            false,
            None,
            || unreachable!(),
        )
        .unwrap();
        assert_eq!(
            img,
            ResolvedCreator::Image("ghcr.io/hone/daypack-creator:v0.2.0".to_string())
        );
        let empty_img = resolve_creator_mode_for_os(
            &CreatorMode::Image("   ".to_string()),
            true,
            None,
            || unreachable!(),
        )
        .unwrap_err();
        assert!(matches!(empty_img, DaypackError::InvalidConfig(_)));

        // Disabled resolves directly on any OS without touching current_exe.
        assert_eq!(
            resolve_creator_mode_for_os(&CreatorMode::Disabled, false, None, || unreachable!())
                .unwrap(),
            ResolvedCreator::Disabled
        );
    }

    #[test]
    fn pull_on_miss_checks_existing_images_once_respects_quiet_and_preserves_original_error() {
        use std::sync::Mutex;

        struct StubRuntime {
            run_results: Mutex<Vec<runtime::ContainerOutput>>,
            inspect_error: bool,
            inspect_calls: Mutex<Vec<Vec<String>>>,
            pull_calls: Mutex<Vec<String>>,
        }

        impl ContainerRuntime for StubRuntime {
            fn run(&self, _spec: &ContainerSpec) -> Result<runtime::ContainerOutput> {
                Ok(self.run_results.lock().unwrap().remove(0))
            }
            fn build_layer_image(&self, _layer_dir: &Path, _image_ref: &str) -> Result<()> {
                unreachable!()
            }
            fn existing_images(&self, image_refs: &[String]) -> Result<BTreeSet<String>> {
                self.inspect_calls.lock().unwrap().push(image_refs.to_vec());
                if self.inspect_error {
                    return Err(DaypackError::ContainerFailed {
                        command: "podman image inspect".to_string(),
                        exit_code: Some(125),
                        stderr: "daemon unreachable".to_string(),
                    });
                }
                Ok(BTreeSet::new())
            }
            fn pull_image(&self, image_ref: &str) -> Result<()> {
                self.pull_calls.lock().unwrap().push(image_ref.to_string());
                Ok(())
            }
        }

        let spec = ContainerSpec {
            image: "localhost/daypack-base:fedora44".to_string(),
            entrypoint: Some(CONTAINER_DAYPACK_IMAGE_ENTRYPOINT.to_string()),
            args: vec!["creator-lite".to_string()],
            env: BTreeMap::new(),
            workdir: None,
            mounts: Vec::new(),
            stdio: ContainerStdio::Capture,
        };
        let image_ref = "ghcr.io/hone/daypack-creator:v0.1.0";

        // Case 1: verbose cold miss emits exact RFC pull notice and calls existing_images once.
        let rt_verbose = StubRuntime {
            run_results: Mutex::new(vec![
                runtime::ContainerOutput {
                    exit_code: 126,
                    stdout: String::new(),
                    stderr: "image not known".to_string(),
                },
                runtime::ContainerOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                },
            ]),
            inspect_error: false,
            inspect_calls: Mutex::new(Vec::new()),
            pull_calls: Mutex::new(Vec::new()),
        };
        let mut notices = Vec::new();
        run_creator_lite_container_with_notice(&rt_verbose, &spec, Some(image_ref), false, |msg| {
            notices.push(msg.to_string())
        })
        .unwrap();
        assert_eq!(rt_verbose.inspect_calls.lock().unwrap().len(), 1);
        assert_eq!(
            rt_verbose.pull_calls.lock().unwrap().as_slice(),
            [image_ref]
        );
        assert_eq!(
            notices,
            vec![format!("pulling creator image {image_ref}...")]
        );

        // Case 2: quiet cold miss suppresses the pull notice.
        let rt_quiet = StubRuntime {
            run_results: Mutex::new(vec![
                runtime::ContainerOutput {
                    exit_code: 126,
                    stdout: String::new(),
                    stderr: "image not known".to_string(),
                },
                runtime::ContainerOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                },
            ]),
            inspect_error: false,
            inspect_calls: Mutex::new(Vec::new()),
            pull_calls: Mutex::new(Vec::new()),
        };
        let mut quiet_notices = Vec::new();
        run_creator_lite_container_with_notice(&rt_quiet, &spec, Some(image_ref), true, |msg| {
            quiet_notices.push(msg.to_string())
        })
        .unwrap();
        assert_eq!(rt_quiet.inspect_calls.lock().unwrap().len(), 1);
        assert!(quiet_notices.is_empty());

        // Case 3: if existing_images itself errors, original creator-lite failure is preserved.
        let rt_inspect_fail = StubRuntime {
            run_results: Mutex::new(vec![runtime::ContainerOutput {
                exit_code: 100,
                stdout: String::new(),
                stderr: "detector failed".to_string(),
            }]),
            inspect_error: true,
            inspect_calls: Mutex::new(Vec::new()),
            pull_calls: Mutex::new(Vec::new()),
        };
        let err = run_creator_lite_container_with_notice(
            &rt_inspect_fail,
            &spec,
            Some(image_ref),
            true,
            |_| {},
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "container command `creator-lite` failed with exit code 100: detector failed"
        );
    }
}
