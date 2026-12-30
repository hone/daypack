use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::cnb::{
    self, AnalyzedBuildpackMetadata, AnalyzedLayerMetadata, AnalyzedLayersMetadata,
    AnalyzedRunImage, AnalyzedToml, BuildpackId, BuildpackRef, CliBuildOverrides, EnvVarName,
    EscapedBuildpackId, GroupToml, LaunchBuildpackMetadata, LaunchMetadataToml, LayerName,
    LayerToml, TargetData,
};
use crate::creator::{
    self, CONTAINER_CACHE_DIR, CONTAINER_DAYPACK_IMAGE_DIR, CONTAINER_DAYPACK_IMAGE_ENTRYPOINT,
    CONTAINER_DAYPACK_PATH, CreatorLiteOutcome, HYDRATION_EXIT_CODE, HydrationRequest,
    HydrationRequestEntry, RestoreHandle, SHARED_LAYERS_FILENAME, SharedLayerEntry,
    SharedLayersToml,
};
use crate::error::{DaypackError, Result};
use crate::fsutil;
use crate::runtime::{self, ContainerRuntime, ContainerSpec, ContainerStdio, MountKind, MountSpec};
use crate::store::{
    self, CacheIndex, CacheIndexEntry, CloneOutcome, LaunchLayerMount, LayerBacking,
    ProjectManifest, ProjectPaths, ShareMode, SharedLayer, SharedLayerKey, Store,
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

/// Outcome for a single reported layer (launch or cache-only) during `daypack build`.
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
    pub buildpack: EscapedBuildpackId,
    /// Layer name.
    pub layer: LayerName,
    /// Whether this layer is included in `manifest.toml` for `launch` (`launch = true`).
    pub launch: bool,
    /// Whether the layer was reused or freshly built.
    pub outcome: LayerOutcome,
    /// Backing storage recorded in `manifest.toml` (or immutable `shared/` backing for `launch = false`).
    pub backing: LayerBacking,
}

/// Wall-clock breakdown of the middle build execution phases (`detect → restore → build`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildPhaseTimings {
    /// Single-container `creator-lite` duration (`detect` → `restore` → `build`).
    CreatorLite(Duration),
    /// Adaptive 2-container `creator-lite` duration when a cross-project `cache = true` layer
    /// required host CoW hydration (`creator-lite` detect+restore → host hydrate → `builder`).
    CreatorLiteHydrated {
        /// Container #1 (`creator-lite` `detector` + `restore_layers`) duration.
        detect_restore: Duration,
        /// Host-side allowlist validation + CoW hydration + initial `lstat` fingerprint duration.
        hydrate: Duration,
        /// Container #2 (`/cnb/lifecycle/builder`) duration.
        build: Duration,
    },
    /// Phased non-creator durations (`detector` container, host `restore` + inline hydration, `builder` container).
    Phased {
        /// Phase 2 (`detector` container) duration.
        detect: Duration,
        /// Phase 3 (host `restore_layers` + inline host hydration) duration.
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
    buildpack: EscapedBuildpackId,
    layer: LayerName,
    id: RestoreHandle,
}

struct AllowlistEntry {
    backing: LayerBacking,
    content_path: Option<PathBuf>,
    layer_toml: LayerToml,
    sbom_dir: Option<PathBuf>,
}

impl AllowlistEntry {
    fn is_cache(&self) -> bool {
        self.layer_toml.flags().cache
    }
}

type RestoreAllowlist = BTreeMap<AllowlistKey, AllowlistEntry>;

#[derive(Default)]
struct AnalyzeState {
    allowlist: RestoreAllowlist,
    seen_backings: BTreeMap<(EscapedBuildpackId, LayerName), Vec<LayerBacking>>,
}

/// Host-side state prepared by Phase 1 (`analyze`) and consumed by `creator-lite` and `export`.
struct AnalyzeOutput {
    /// Host-authoritative allowlist mapping `(escaped_bp, layer, opaque_id)` -> `AllowlistEntry`.
    allowlist: RestoreAllowlist,
    /// Normalized local layer image references fetched once in `ShareMode::Image`.
    existing_images: BTreeSet<String>,
    /// Disposable `lstat` cache index loaded from `projects/<hash>/cache-index.toml`.
    prior_cache_index: BTreeMap<(EscapedBuildpackId, LayerName), CacheIndexEntry>,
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
    restored_layers: &'a BTreeMap<(EscapedBuildpackId, LayerName), LayerBacking>,
    existing_images: &'a BTreeSet<String>,
    known_cache_states: &'a BTreeMap<(EscapedBuildpackId, LayerName), CacheIndexEntry>,
}

#[derive(Debug)]
struct ExportedLayer {
    mount: Option<LaunchLayerMount>,
    report: LayerReport,
    cache_entry: Option<CacheIndexEntry>,
}

struct ValidatedExportLayer {
    bp_dir: PathBuf,
    escaped_bp: EscapedBuildpackId,
    layer_name: LayerName,
    layer_dir: PathBuf,
    layer_toml: LayerToml,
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
    /// `creator-lite` container, or adaptively split into 2 containers when cross-project
    /// `cache = true` layers require host CoW hydration → `export` on host).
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

        // Phases 2–4: either single-container `creator-lite` (with adaptive host CoW hydration)
        // or phased `detector` → host `restore` (+ inline hydration) → `builder`.
        let mut warned_copy_fallback = false;
        let mut known_cache_states = analyze_out.prior_cache_index;
        timings.execution = match &creator {
            ResolvedCreator::Binary(_) | ResolvedCreator::Image(_) => {
                let t = Instant::now();
                let spec = build_creator_lite_spec(&container_inputs, &creator);
                let creator_image = match &creator {
                    ResolvedCreator::Image(image_ref) => Some(image_ref.as_str()),
                    _ => None,
                };
                match run_creator_lite_container(&self.runtime, &spec, creator_image, opts.quiet)? {
                    CreatorLiteOutcome::Completed => BuildPhaseTimings::CreatorLite(t.elapsed()),
                    CreatorLiteOutcome::NeedsHydration => {
                        let detect_restore = t.elapsed();
                        let t_hydrate = Instant::now();
                        let req = extract_hydration_requests(&project.layers_dir)?;
                        let hydrated = self.hydrate_from_allowlist(
                            &req.entries,
                            &analyze_out.allowlist,
                            &project,
                            &mut warned_copy_fallback,
                        )?;
                        known_cache_states.extend(hydrated);
                        let hydrate = t_hydrate.elapsed();

                        let t_build = Instant::now();
                        let build_spec =
                            build_lifecycle_phase_spec(&container_inputs, "/cnb/lifecycle/builder");
                        run_phase_container(&self.runtime, "builder", &build_spec)?;
                        let build = t_build.elapsed();

                        BuildPhaseTimings::CreatorLiteHydrated {
                            detect_restore,
                            hydrate,
                            build,
                        }
                    }
                }
            }
            ResolvedCreator::Disabled => {
                let t_detect = Instant::now();
                let detect_spec =
                    build_lifecycle_phase_spec(&container_inputs, "/cnb/lifecycle/detector");
                run_phase_container(&self.runtime, "detector", &detect_spec)?;
                let detect = t_detect.elapsed();

                let t_restore = Instant::now();
                let hydration =
                    creator::restore_layers(&project.layers_dir, container_inputs.cache_dir)?;
                if !hydration.entries.is_empty() {
                    let hydrated = self.hydrate_from_allowlist(
                        &hydration.entries,
                        &analyze_out.allowlist,
                        &project,
                        &mut warned_copy_fallback,
                    )?;
                    known_cache_states.extend(hydrated);
                }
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

        // Phase 5: export (host-side allowlist resolution + lstat-indexed cache + local/shared export).
        let t = Instant::now();
        let group: GroupToml = fsutil::read_toml_no_follow(&project.layers_dir.join("group.toml"))?;
        let restored_layers =
            resolve_restored_from_analyzed(&project.layers_dir, &analyze_out.allowlist)?;
        let export_ctx = ExportContext {
            project: &project,
            share_mode: opts.share_mode,
            restored_layers: &restored_layers,
            existing_images: &analyze_out.existing_images,
            known_cache_states: &known_cache_states,
        };
        let (manifest, layers) = self.phase_export(
            &export_ctx,
            &workspace,
            &resolved.image,
            &group,
            &mut warned_copy_fallback,
        )?;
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

        let config_dir = project.layers_dir.join("config");
        let meta_path = config_dir.join("metadata.toml");
        fsutil::ensure_real_dir_or_missing(&config_dir)?;
        fsutil::ensure_real_file_or_missing(&meta_path)?;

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
                kind: MountKind::Bind { source: meta_path },
                destination: PathBuf::from("/layers/config/metadata.toml"),
                read_only: true,
            },
        ];

        for layer_mount in &manifest.layers {
            let destination = PathBuf::from("/layers")
                .join(&layer_mount.buildpack)
                .join(&layer_mount.layer);
            let kind = match &layer_mount.backing {
                LayerBacking::Local { path } => {
                    if let Some(bp_dir) = path.parent() {
                        fsutil::ensure_real_dir_or_missing(bp_dir)?;
                    }
                    fsutil::ensure_real_dir_or_missing(path)?;
                    if !path.is_dir() {
                        return Err(DaypackError::InvalidConfig(format!(
                            "local launch layer `{}/{}` directory missing: {}",
                            layer_mount.buildpack,
                            layer_mount.layer,
                            path.display()
                        )));
                    }
                    MountKind::Bind {
                        source: path.clone(),
                    }
                }
                LayerBacking::Bind { path, .. } => MountKind::Bind {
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

        let buildpacks = load_launch_metadata_no_follow(&project.layers_dir)?;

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
        // Clear any leftover /layers/sbom/launch staging from an interrupted prior run
        // (rejecting symlinks and safely handling read-only 0555 dirs).
        let sbom_dir = project.layers_dir.join("sbom");
        fsutil::ensure_real_dir_or_missing(&sbom_dir)?;
        let sbom_launch_root = sbom_dir.join("launch");
        fsutil::remove_entry_no_follow(&sbom_launch_root)?;

        let prior_manifest = self.store.load_manifest(project)?;
        let prior_cache_index = self
            .store
            .load_cache_index(project)?
            .entries
            .into_iter()
            .map(|e| ((e.buildpack.clone(), e.layer.clone()), e))
            .collect();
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
        let analyzed_path = project.layers_dir.join("analyzed.toml");
        fsutil::ensure_real_file_or_missing(&analyzed_path)?;
        fsutil::write_toml_atomic(&analyzed_path, &analyzed)?;
        write_or_clear_order_toml(project, buildpacks)?;

        let cache_dir =
            self.stage_shared_cache(share_mode, all_shared, &existing_images, &mut state)?;

        Ok(AnalyzeOutput {
            allowlist: state.allowlist,
            existing_images,
            prior_cache_index,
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
        let mut prior_by_bp: BTreeMap<
            EscapedBuildpackId,
            BTreeMap<LayerName, AnalyzedLayerMetadata>,
        > = BTreeMap::new();
        let mut prior_seq = 0usize;

        for mount in &manifest.layers {
            let Some(info) =
                self.prior_manifest_layer(project, mount, share_mode, existing_images)?
            else {
                continue;
            };
            // Never seed `cache = true` layers into `analyzed.toml` as `cache = false` prior
            // launch-only layers or deduplicate them out of `stage_shared_cache`.
            if info.layer_toml.flags().cache {
                continue;
            }
            let id = RestoreHandle::Prior(prior_seq);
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
                    id,
                },
                AllowlistEntry {
                    backing: info.backing.clone(),
                    content_path: None,
                    layer_toml: info.layer_toml.clone(),
                    sbom_dir: info.sbom_dir.clone(),
                },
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
                        sha: id.to_string(),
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

        let mut buildpacks = Vec::with_capacity(prior_by_bp.len());
        for (escaped_bp, layers) in prior_by_bp {
            let (key, version) = match prior_bp_info.get(&escaped_bp) {
                Some((id, ver)) => (id.clone(), ver.clone()),
                None => (BuildpackId::new(escaped_bp.as_str())?, String::new()),
            };
            buildpacks.push(AnalyzedBuildpackMetadata {
                key,
                version,
                layers,
            });
        }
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
            let key = (shared.key.buildpack.clone(), shared.key.layer.clone());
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

            let id = RestoreHandle::Shared(shared_seq);
            shared_seq += 1;

            let sbom_src = self.store.shared_sboms_dir(&shared.key);
            let has_sboms = fsutil::has_layer_sboms(&sbom_src, &shared.key.layer)?;
            let sbom_rel = has_sboms.then(|| format!("sboms/{id}"));

            let is_cache = shared.is_cache();
            state.allowlist.insert(
                AllowlistKey {
                    buildpack: shared.key.buildpack.clone(),
                    layer: shared.key.layer.clone(),
                    id,
                },
                AllowlistEntry {
                    backing: shared.backing.clone(),
                    content_path: shared.content_path.clone(),
                    layer_toml: shared.layer_toml.clone(),
                    sbom_dir: has_sboms.then(|| sbom_src.clone()),
                },
            );
            state
                .seen_backings
                .entry(key)
                .or_default()
                .push(shared.backing);

            shared_entries.push((
                SharedLayerEntry {
                    id,
                    buildpack: shared.key.buildpack,
                    name: shared.key.layer,
                    cache: is_cache,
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
            LayerBacking::Bind { path, .. } => {
                if share_mode != ShareMode::Bind || !store::is_real_dir_no_follow(path) {
                    return Ok(None);
                }
                self.load_shared_prior_info(mount, &project_toml, &project_sbom_dir)
            }
            LayerBacking::Image { reference, .. } => {
                if share_mode != ShareMode::Image
                    || !existing_images.contains(runtime::normalize_image_ref(reference))
                {
                    return Ok(None);
                }
                self.load_shared_prior_info(mount, &project_toml, &project_sbom_dir)
            }
        }
    }

    fn load_shared_prior_info(
        &self,
        mount: &LaunchLayerMount,
        project_toml: &Path,
        project_sbom_dir: &Path,
    ) -> Result<Option<PriorLayerInfo>> {
        let Some(key) = mount.shared_key() else {
            return Ok(None);
        };
        let shared_toml = self.store.shared_layer_toml_path(&key);
        let toml_path = if project_toml.is_file() {
            project_toml
        } else if shared_toml.is_file() {
            shared_toml.as_path()
        } else {
            return Ok(None);
        };
        let shared_sboms = self.store.shared_sboms_dir(&key);
        let sbom_dir = if fsutil::has_layer_sboms(project_sbom_dir, &mount.layer)? {
            Some(project_sbom_dir.to_path_buf())
        } else if fsutil::has_layer_sboms(&shared_sboms, &mount.layer)? {
            Some(shared_sboms)
        } else {
            None
        };
        Ok(Some(PriorLayerInfo {
            layer_toml: fsutil::read_toml(toml_path)?,
            backing: mount.backing.clone(),
            sbom_dir,
        }))
    }

    fn hydrate_from_allowlist(
        &self,
        requests: &[HydrationRequestEntry],
        allowlist: &RestoreAllowlist,
        project: &ProjectPaths,
        warned_copy_fallback: &mut bool,
    ) -> Result<BTreeMap<(EscapedBuildpackId, LayerName), CacheIndexEntry>> {
        let mut hydrated = BTreeMap::new();
        for req in requests {
            let allow_key = AllowlistKey {
                buildpack: req.buildpack.clone(),
                layer: req.layer.clone(),
                id: req.id,
            };
            let Some(entry) = allowlist.get(&allow_key) else {
                eprintln!(
                    "daypack warning: ignoring unauthorized hydration request for {}/{} (id={})",
                    req.buildpack, req.layer, req.id
                );
                continue;
            };
            if !entry.is_cache() {
                eprintln!(
                    "daypack warning: ignoring non-cache hydration request for {}/{} (id={})",
                    req.buildpack, req.layer, req.id
                );
                continue;
            }
            let Some(content_dir) = &entry.content_path else {
                eprintln!(
                    "daypack warning: ignoring hydration request without content path for {}/{} (id={})",
                    req.buildpack, req.layer, req.id
                );
                continue;
            };

            let bp_dir = project.layers_dir.join(&req.buildpack);
            fsutil::ensure_real_dir_or_missing(&bp_dir)?;
            let outcome = self.store.hydrate_shared_layer(
                content_dir,
                &bp_dir,
                &req.layer,
                &entry.layer_toml,
                entry.sbom_dir.as_deref(),
            )?;
            emit_copy_fallback_warning_once(outcome, warned_copy_fallback);

            let layer_dir = bp_dir.join(&req.layer);
            let lstat_tree_hash = fsutil::fingerprint_dir_lstat(&layer_dir)?;
            let metadata_hash = store::hash_layer_metadata(&entry.layer_toml)?;
            let digest = match &entry.backing {
                LayerBacking::Bind { digest, .. } | LayerBacking::Image { digest, .. } => *digest,
                LayerBacking::Local { .. } => {
                    return Err(DaypackError::InvalidConfig(format!(
                        "allowlisted shared cache layer `{}/{}` unexpectedly has local backing",
                        req.buildpack, req.layer
                    )));
                }
            };
            hydrated.insert(
                (req.buildpack.clone(), req.layer.clone()),
                CacheIndexEntry {
                    buildpack: req.buildpack.clone(),
                    layer: req.layer.clone(),
                    digest,
                    metadata_hash,
                    lstat_tree_hash,
                },
            );
        }
        Ok(hydrated)
    }

    fn phase_export(
        &self,
        ctx: &ExportContext<'_>,
        workspace: &Path,
        image: &str,
        group: &GroupToml,
        warned_copy_fallback: &mut bool,
    ) -> Result<(ProjectManifest, Vec<LayerReport>)> {
        let mut manifest_layers = Vec::new();
        let mut layer_reports = Vec::new();
        let mut next_cache_entries = Vec::new();

        // Pass 1 (read-only): validate every buildpack and layer in `group` before mutating
        // `exported/` or `shared/`, so a later layer error cannot corrupt earlier exports.
        let mut validated: Vec<ValidatedExportLayer> = Vec::new();
        for elem in &group.group {
            let escaped_bp = elem.id.escaped();
            let bp_dir = ctx.project.layers_dir.join(&escaped_bp);
            fsutil::ensure_real_dir_or_missing(&bp_dir)?;
            for entry in fsutil::sorted_dir_entries_if_exists(&bp_dir)? {
                let name = entry.file_name().to_string_lossy().to_string();
                let Some(layer_name) = fsutil::layer_name_from_toml(&name) else {
                    continue;
                };
                let layer_name = layer_name?;
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).map_err(fsutil::io_err(&path))?;
                if meta.file_type().is_symlink() {
                    return Err(DaypackError::InvalidConfig(format!(
                        "refusing to read symlink layer TOML: {}",
                        path.display()
                    )));
                }
                if !meta.file_type().is_file() {
                    continue;
                }
                validated.push(validate_layer_for_export(
                    ctx.project,
                    escaped_bp.clone(),
                    layer_name,
                )?);
            }
        }

        // Pass 2 (mutating): export each pre-validated layer reusing the parsed `LayerToml`.
        for target in &validated {
            if let Some(exported) =
                self.export_validated_layer(ctx, target, warned_copy_fallback)?
            {
                if let Some(mount) = exported.mount {
                    manifest_layers.push(mount);
                }
                layer_reports.push(exported.report);
                if let Some(cache_entry) = exported.cache_entry {
                    next_cache_entries.push(cache_entry);
                }
            }
        }

        self.store.save_cache_index(
            ctx.project,
            &CacheIndex {
                entries: next_cache_entries,
            },
        )?;

        let manifest = ProjectManifest {
            image: image.to_string(),
            share_mode: ctx.share_mode,
            workspace: workspace.to_path_buf(),
            layers: manifest_layers,
        };
        self.store.save_manifest(ctx.project, &manifest)?;
        Ok((manifest, layer_reports))
    }

    #[cfg(test)]
    fn export_single_layer(
        &self,
        ctx: &ExportContext<'_>,
        escaped_bp: &EscapedBuildpackId,
        layer_name: &LayerName,
        warned_copy_fallback: &mut bool,
    ) -> Result<Option<ExportedLayer>> {
        let target =
            validate_layer_for_export(ctx.project, escaped_bp.clone(), layer_name.clone())?;
        self.export_validated_layer(ctx, &target, warned_copy_fallback)
    }

    fn export_validated_layer(
        &self,
        ctx: &ExportContext<'_>,
        target: &ValidatedExportLayer,
        warned_copy_fallback: &mut bool,
    ) -> Result<Option<ExportedLayer>> {
        let types = target.layer_toml.flags();

        // Missing non-launch `cache = true` / `build = true` layer directories: clean stale
        // `exported/` and skip (launch-required missing dirs were already rejected in Pass 1).
        if !target.layer_dir.is_dir() && types.cache && !types.launch {
            remove_stale_exported_layer(ctx.project, &target.escaped_bp, &target.layer_name)?;
            eprintln!(
                "daypack warning: layer {}/{} declared cache=true without a directory; skipping",
                target.escaped_bp, target.layer_name
            );
            return Ok(None);
        }

        let is_reusable_launch = !types.build && !types.cache && types.launch;
        if !is_reusable_launch {
            remove_stale_exported_layer(ctx.project, &target.escaped_bp, &target.layer_name)?;
        }

        // Shared `cache = true` fast-path (supports both `launch = true` and `launch = false`).
        if types.cache
            && target.layer_toml.is_daypack_shareable()
            && ctx.share_mode != ShareMode::Off
        {
            return self
                .export_cached_shared_layer(ctx, target, warned_copy_fallback)
                .map(Some);
        }

        if !types.launch {
            return Ok(None);
        }

        let key = (target.escaped_bp.clone(), target.layer_name.clone());

        let (outcome, backing) = if !target.layer_dir.exists() {
            let Some(existing) = ctx.restored_layers.get(&key) else {
                eprintln!(
                    "daypack warning: layer {}/{} declared launch=true without a directory or allowlisted restored layer; skipping",
                    target.escaped_bp, target.layer_name
                );
                return Ok(None);
            };
            // Persist any post-rebuild metadata/SBOM updates per spec/buildpack.md:321-322.
            persist_project_layer_metadata(
                ctx.project,
                &target.bp_dir,
                &target.escaped_bp,
                &target.layer_name,
                &target.layer_toml,
            )?;
            (LayerOutcome::Reused, existing.clone())
        } else if target.layer_toml.is_daypack_shareable()
            && is_reusable_launch
            && ctx.share_mode != ShareMode::Off
        {
            let backing = self.export_shared_layer(ctx, target)?;
            persist_project_layer_metadata(
                ctx.project,
                &target.bp_dir,
                &target.escaped_bp,
                &target.layer_name,
                &target.layer_toml,
            )?;
            (LayerOutcome::Built, backing)
        } else if is_reusable_launch {
            let backing = self.store.store_local_exported(
                ctx.project,
                &target.escaped_bp,
                &target.layer_name,
                &target.layer_dir,
            )?;
            persist_project_layer_metadata(
                ctx.project,
                &target.bp_dir,
                &target.escaped_bp,
                &target.layer_name,
                &target.layer_toml,
            )?;
            (LayerOutcome::Built, backing)
        } else {
            // cache=true (unshared/off) or build=true launch layer stays in projects/<hash>/layers/<bp>/<layer>.
            (
                LayerOutcome::Built,
                LayerBacking::Local {
                    path: target.layer_dir.clone(),
                },
            )
        };

        Ok(Some(build_exported_layer(
            target,
            types.launch,
            outcome,
            backing,
            None,
        )))
    }

    fn export_cached_shared_layer(
        &self,
        ctx: &ExportContext<'_>,
        target: &ValidatedExportLayer,
        warned_copy_fallback: &mut bool,
    ) -> Result<ExportedLayer> {
        let launch = target.layer_toml.flags().launch;
        let map_key = (target.escaped_bp.clone(), target.layer_name.clone());
        let lstat_tree_hash = fsutil::fingerprint_dir_lstat(&target.layer_dir)?;
        let metadata_hash = store::hash_layer_metadata(&target.layer_toml)?;
        let cache_hit = ctx.known_cache_states.get(&map_key).and_then(|known| {
            if known.lstat_tree_hash != lstat_tree_hash || known.metadata_hash != metadata_hash {
                return None;
            }
            let backing = self.store.resolve_shared_backing(
                &known.key(),
                ctx.share_mode,
                launch,
                ctx.existing_images,
            )?;
            Some((backing, known.clone()))
        });

        let (outcome, backing, cache_entry) = if let Some((backing, entry)) = cache_hit {
            (LayerOutcome::Reused, backing, entry)
        } else {
            let digest = Store::hash_layer(&target.layer_dir, &target.layer_toml)?;
            let shared_key =
                SharedLayerKey::new(target.escaped_bp.clone(), target.layer_name.clone(), digest);
            // Publish SBOMs before writing `layer.toml` (the commit marker read by `list_shared_layers`).
            self.copy_shared_sboms_if_absent(&target.bp_dir, &shared_key)?;
            let (bind_backing, clone_outcome) = self.store.store_shared_bind_cow(
                &shared_key,
                &target.layer_dir,
                &target.layer_toml,
            )?;
            emit_copy_fallback_warning_once(clone_outcome, warned_copy_fallback);

            let backing = if ctx.share_mode == ShareMode::Image && launch {
                self.ensure_shared_image(ctx, target, &shared_key)?
            } else {
                bind_backing
            };

            let entry = CacheIndexEntry {
                buildpack: target.escaped_bp.clone(),
                layer: target.layer_name.clone(),
                digest,
                metadata_hash,
                lstat_tree_hash,
            };
            (LayerOutcome::Built, backing, entry)
        };

        Ok(build_exported_layer(
            target,
            launch,
            outcome,
            backing,
            Some(cache_entry),
        ))
    }

    fn export_shared_layer(
        &self,
        ctx: &ExportContext<'_>,
        target: &ValidatedExportLayer,
    ) -> Result<LayerBacking> {
        let digest = Store::hash_layer(&target.layer_dir, &target.layer_toml)?;
        let shared_key =
            SharedLayerKey::new(target.escaped_bp.clone(), target.layer_name.clone(), digest);
        // Publish SBOMs before writing `layer.toml` (the commit marker read by `list_shared_layers`).
        self.copy_shared_sboms_if_absent(&target.bp_dir, &shared_key)?;
        let backing = match ctx.share_mode {
            ShareMode::Off => unreachable!(),
            ShareMode::Bind => {
                self.store
                    .store_shared_bind(&shared_key, &target.layer_dir, &target.layer_toml)?
            }
            ShareMode::Image => {
                let backing = self.ensure_shared_image(ctx, target, &shared_key)?;
                fsutil::remove_dir_all_writable(&target.layer_dir)?;
                backing
            }
        };

        Ok(backing)
    }

    fn ensure_shared_image(
        &self,
        ctx: &ExportContext<'_>,
        target: &ValidatedExportLayer,
        key: &SharedLayerKey,
    ) -> Result<LayerBacking> {
        let image_ref = format!("localhost/cnb-layer/{}", key.digest);
        if !ctx
            .existing_images
            .contains(runtime::normalize_image_ref(&image_ref))
        {
            self.runtime
                .build_layer_image(&target.layer_dir, &image_ref)?;
        }
        self.store
            .record_shared_image(key, &image_ref, &target.layer_toml)
    }

    fn copy_shared_sboms_if_absent(&self, bp_dir: &Path, key: &SharedLayerKey) -> Result<()> {
        if !fsutil::has_layer_sboms(bp_dir, &key.layer)? {
            return Ok(());
        }
        let shared_sboms = self.store.shared_sboms_dir(key);
        fsutil::publish_dir_write_once(&shared_sboms, "sboms", |stage_dir| {
            fsutil::copy_layer_sboms(bp_dir, stage_dir, &key.layer)
        })?;
        Ok(())
    }
}

fn validate_layer_for_export(
    project: &ProjectPaths,
    escaped_bp: EscapedBuildpackId,
    layer_name: LayerName,
) -> Result<ValidatedExportLayer> {
    let bp_dir = project.layers_dir.join(&escaped_bp);
    fsutil::ensure_real_dir_or_missing(&bp_dir)?;
    let toml_path = bp_dir.join(format!("{layer_name}.toml"));
    let layer_toml: LayerToml = fsutil::read_toml_no_follow(&toml_path)?;
    let types = layer_toml.flags();
    let layer_dir = bp_dir.join(&layer_name);
    fsutil::ensure_real_dir_or_missing(&layer_dir)?;
    // Reject symlinked or non-regular SBOM files uniformly on every export path (including warm cache hits).
    let _ = fsutil::has_layer_sboms(&bp_dir, &layer_name)?;

    if !layer_dir.is_dir() && (types.cache || types.build) && types.launch {
        let flag = if types.cache {
            "cache=true"
        } else {
            "build=true"
        };
        return Err(DaypackError::InvalidConfig(format!(
            "layer `{escaped_bp}/{layer_name}` declared {flag} and launch=true without a directory"
        )));
    }
    Ok(ValidatedExportLayer {
        bp_dir,
        escaped_bp,
        layer_name,
        layer_dir,
        layer_toml,
    })
}

fn remove_stale_exported_layer(
    project: &ProjectPaths,
    escaped_bp: &EscapedBuildpackId,
    layer_name: &LayerName,
) -> Result<()> {
    let exported_bp = project.exported_bp_dir(escaped_bp);
    let toml_path = exported_bp.join(format!("{layer_name}.toml"));
    if toml_path.exists() {
        fs::remove_file(&toml_path).map_err(fsutil::io_err(&toml_path))?;
    }
    fsutil::remove_layer_sboms(&exported_bp, layer_name)?;
    fsutil::remove_entry_no_follow(&exported_bp.join(layer_name))?;
    Ok(())
}

fn load_launch_metadata_no_follow(layers_dir: &Path) -> Result<Vec<LaunchBuildpackMetadata>> {
    let config_dir = layers_dir.join("config");
    fsutil::ensure_real_dir_or_missing(&config_dir)?;
    let meta_path = config_dir.join("metadata.toml");
    fsutil::ensure_real_file_or_missing(&meta_path)?;
    if meta_path.is_file() {
        let meta: LaunchMetadataToml = fsutil::read_toml_no_follow(&meta_path)?;
        Ok(meta.buildpacks)
    } else {
        Ok(Vec::new())
    }
}

fn load_prior_buildpack_identities(
    layers_dir: &Path,
) -> Result<BTreeMap<EscapedBuildpackId, (BuildpackId, String)>> {
    let mut map = BTreeMap::new();
    for bp in load_launch_metadata_no_follow(layers_dir)? {
        map.insert(bp.id.escaped(), (bp.id, bp.version));
    }
    Ok(map)
}

fn emit_copy_fallback_warning_once(outcome: CloneOutcome, warned: &mut bool) {
    if outcome == CloneOutcome::Copied && !*warned {
        eprintln!(
            "daypack warning: filesystem does not support CoW reflinks; fell back to full copy for shared cache layer(s)"
        );
        *warned = true;
    }
}

fn build_exported_layer(
    target: &ValidatedExportLayer,
    launch: bool,
    outcome: LayerOutcome,
    backing: LayerBacking,
    cache_entry: Option<CacheIndexEntry>,
) -> ExportedLayer {
    let mount = launch.then(|| LaunchLayerMount {
        buildpack: target.escaped_bp.clone(),
        layer: target.layer_name.clone(),
        backing: backing.clone(),
    });
    let report = LayerReport {
        buildpack: target.escaped_bp.clone(),
        layer: target.layer_name.clone(),
        launch,
        outcome,
        backing,
    };
    ExportedLayer {
        mount,
        report,
        cache_entry,
    }
}

fn for_each_analyzed_layer(
    layers_dir: &Path,
    mut f: impl FnMut(
        &EscapedBuildpackId,
        &LayerName,
        &AnalyzedLayerMetadata,
        Option<RestoreHandle>,
    ) -> Result<()>,
) -> Result<()> {
    let analyzed_path = layers_dir.join("analyzed.toml");
    let analyzed: AnalyzedToml = fsutil::read_toml_no_follow(&analyzed_path)?;
    if let Some(meta) = analyzed.metadata {
        for bp in meta.buildpacks {
            let escaped_bp = bp.key.escaped();
            for (layer_name, layer) in &bp.layers {
                if layer.sha.is_empty() {
                    continue;
                }
                let handle = layer.sha.parse::<RestoreHandle>().ok();
                f(&escaped_bp, layer_name, layer, handle)?;
            }
        }
    }
    Ok(())
}

fn extract_hydration_requests(layers_dir: &Path) -> Result<HydrationRequest> {
    let mut entries = Vec::new();
    for_each_analyzed_layer(layers_dir, |escaped_bp, layer_name, layer, handle| {
        if !layer.cache {
            return Ok(());
        }
        let Some(id) = handle else {
            eprintln!(
                "daypack warning: ignoring unauthorized hydration request for {escaped_bp}/{layer_name} (id={:?})",
                layer.sha
            );
            return Ok(());
        };
        entries.push(HydrationRequestEntry {
            buildpack: escaped_bp.clone(),
            layer: layer_name.clone(),
            id,
        });
        Ok(())
    })?;
    Ok(HydrationRequest { entries })
}

fn resolve_restored_from_analyzed(
    layers_dir: &Path,
    allowlist: &RestoreAllowlist,
) -> Result<BTreeMap<(EscapedBuildpackId, LayerName), LayerBacking>> {
    let mut restored = BTreeMap::new();
    for_each_analyzed_layer(layers_dir, |escaped_bp, layer_name, layer, handle| {
        if layer.cache {
            return Ok(());
        }
        let Some(id) = handle else {
            return Ok(());
        };
        let allow_key = AllowlistKey {
            buildpack: escaped_bp.clone(),
            layer: layer_name.clone(),
            id,
        };
        if let Some(entry) = allowlist.get(&allow_key)
            && !entry.is_cache()
        {
            restored.insert(
                (escaped_bp.clone(), layer_name.clone()),
                entry.backing.clone(),
            );
        }
        Ok(())
    })?;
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
    escaped_bp: &EscapedBuildpackId,
    layer_name: &LayerName,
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
    fsutil::ensure_real_file_or_missing(&order_path)?;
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
                    .join(id.escaped())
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
) -> Result<CreatorLiteOutcome> {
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
) -> Result<CreatorLiteOutcome> {
    let mut out = runtime.run(spec)?;
    if out.exit_code != 0
        && out.exit_code != HYDRATION_EXIT_CODE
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

    if out.exit_code == 0 {
        return Ok(CreatorLiteOutcome::Completed);
    }
    if out.exit_code == HYDRATION_EXIT_CODE {
        return Ok(CreatorLiteOutcome::NeedsHydration);
    }

    let exit_code = out.exit_code;
    let mut combined = combined_container_output(out);
    if combined.contains("GLIBC_") || combined.contains("ld-linux") {
        let musl_target = format!("{}-unknown-linux-musl", std::env::consts::ARCH);
        combined.push_str(&format!(
            "\nhint: the host `daypack` binary appears dynamically linked against a newer glibc than the builder image; build a static musl binary (`cargo build --release --target {musl_target}`), pass `--no-creator`, or set `--creator-bin`"
        ));
    }
    Err(DaypackError::ContainerFailed {
        command: "creator-lite".to_string(),
        exit_code: Some(exit_code),
        stderr: combined,
    })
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

fn create_temp_platform_dir(env: &BTreeMap<EnvVarName, String>) -> Result<TempDirGuard> {
    let guard = TempDirGuard::create("daypack-platform")?;
    let env_dir = guard.path().join("env");
    fs::create_dir_all(&env_dir).map_err(fsutil::io_err(&env_dir))?;
    for (k, v) in env {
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
    use crate::store::LayerDigest;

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
                id: BuildpackId::new("hone/toy-jq").unwrap(),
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
            known_cache_states: &BTreeMap::new(),
        };
        let (_m1, _) = dp
            .phase_export(&ctx1, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false)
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
            known_cache_states: &BTreeMap::new(),
        };
        let (_m2, reports2) = dp
            .phase_export(&ctx2, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false)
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
                buildpack: EscapedBuildpackId::new("hone_toy-jq").unwrap(),
                layer: LayerName::new("jq").unwrap(),
                id: RestoreHandle::Prior(0),
            },
            AllowlistEntry {
                backing: LayerBacking::Local {
                    path: PathBuf::from("/legit"),
                },
                content_path: None,
                layer_toml: LayerToml::default(),
                sbom_dir: None,
            },
        );
        allowlist.insert(
            AllowlistKey {
                buildpack: EscapedBuildpackId::new("hone_toy-jq").unwrap(),
                layer: LayerName::new("cached-jq").unwrap(),
                id: RestoreHandle::Shared(0),
            },
            AllowlistEntry {
                backing: LayerBacking::Bind {
                    digest: LayerDigest::from_bytes([0xc0; 32]),
                    path: PathBuf::from("/shared/cached-jq/content"),
                },
                content_path: Some(PathBuf::from("/shared/cached-jq/content")),
                layer_toml: LayerToml {
                    types: Some(LayerTypes {
                        launch: false,
                        build: true,
                        cache: true,
                    }),
                    metadata: toml::Table::new(),
                },
                sbom_dir: None,
            },
        );

        let mut wrong_layer = BTreeMap::new();
        wrong_layer.insert(
            LayerName::new("other-layer").unwrap(),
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
            LayerName::new("jq").unwrap(),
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
            LayerName::new("jq").unwrap(),
            AnalyzedLayerMetadata {
                sha: "forged-id".to_string(),
                metadata: toml::Table::new(),
                build: false,
                launch: true,
                cache: false,
            },
        );
        forged_layers.insert(
            LayerName::new("cached-jq").unwrap(),
            AnalyzedLayerMetadata {
                sha: "s0".to_string(),
                metadata: toml::Table::new(),
                build: false,
                launch: false,
                cache: true,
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
                        key: BuildpackId::new("hone/toy-jq").unwrap(),
                        version: "0.1.0".to_string(),
                        layers: wrong_layer,
                    },
                    // Valid ID replayed under wrong buildpack
                    AnalyzedBuildpackMetadata {
                        key: BuildpackId::new("hone/other-bp").unwrap(),
                        version: "0.1.0".to_string(),
                        layers: wrong_bp_layers,
                    },
                    // Unknown/forged ID under right buildpack & layer
                    AnalyzedBuildpackMetadata {
                        key: BuildpackId::new("hone/toy-jq").unwrap(),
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
    fn hydrate_from_allowlist_rejects_forged_non_cache_and_cross_scoped_ids() {
        let root = TestTempDir::new("hydrate-allowlist");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        let content = root.path().join("shared-content");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&content).unwrap();
        fs::write(content.join("bin"), "legit-binary").unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        let dp = Daypack::new(store, DummyRuntime);

        let mut allowlist = RestoreAllowlist::new();
        let cached_layer_toml = |ver: &str| LayerToml {
            types: Some(LayerTypes {
                launch: true,
                build: true,
                cache: true,
            }),
            metadata: make_layer_toml(ver, None).metadata,
        };
        allowlist.insert(
            AllowlistKey {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("tool-rust").unwrap(),
                id: RestoreHandle::Shared(0),
            },
            AllowlistEntry {
                backing: LayerBacking::Bind {
                    digest: LayerDigest::from_bytes([0x01; 32]),
                    path: content.clone(),
                },
                content_path: Some(content.clone()),
                layer_toml: cached_layer_toml("1.82.0"),
                sbom_dir: None,
            },
        );
        allowlist.insert(
            AllowlistKey {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("tool-launch").unwrap(),
                id: RestoreHandle::Shared(1),
            },
            AllowlistEntry {
                backing: LayerBacking::Bind {
                    digest: LayerDigest::from_bytes([0x02; 32]),
                    path: content.clone(),
                },
                content_path: Some(content),
                layer_toml: make_layer_toml("1.0.0", None),
                sbom_dir: None,
            },
        );
        allowlist.insert(
            AllowlistKey {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("tool-no-content").unwrap(),
                id: RestoreHandle::Shared(2),
            },
            AllowlistEntry {
                backing: LayerBacking::Bind {
                    digest: LayerDigest::from_bytes([0x03; 32]),
                    path: PathBuf::from("/missing"),
                },
                content_path: None,
                layer_toml: cached_layer_toml("1.0.0"),
                sbom_dir: None,
            },
        );

        let requests = vec![
            // Forged/unknown ID
            HydrationRequestEntry {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("tool-rust").unwrap(),
                id: RestoreHandle::Shared(99),
            },
            // Valid ID replayed under wrong buildpack
            HydrationRequestEntry {
                buildpack: EscapedBuildpackId::new("hone_other").unwrap(),
                layer: LayerName::new("tool-rust").unwrap(),
                id: RestoreHandle::Shared(0),
            },
            // Valid ID replayed under wrong layer
            HydrationRequestEntry {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("wrong-layer").unwrap(),
                id: RestoreHandle::Shared(0),
            },
            // Non-cache allowlist entry
            HydrationRequestEntry {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("tool-launch").unwrap(),
                id: RestoreHandle::Shared(1),
            },
            // Cache entry with no content_path
            HydrationRequestEntry {
                buildpack: EscapedBuildpackId::new("hone_mise").unwrap(),
                layer: LayerName::new("tool-no-content").unwrap(),
                id: RestoreHandle::Shared(2),
            },
        ];

        let mut warned = false;
        let hydrated = dp
            .hydrate_from_allowlist(&requests, &allowlist, &project, &mut warned)
            .unwrap();
        assert!(hydrated.is_empty());
        assert!(
            fsutil::sorted_dir_entries_if_exists(&project.layers_dir)
                .unwrap()
                .is_empty()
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
            Some("ghcr.io/hone/daypack:v0.1.0"),
            || unreachable!(),
        )
        .unwrap();
        assert_eq!(
            non_linux_rel,
            ResolvedCreator::Image("ghcr.io/hone/daypack:v0.1.0".to_string())
        );

        // Explicit Image trims whitespace and rejects empty refs.
        let img = resolve_creator_mode_for_os(
            &CreatorMode::Image("  ghcr.io/hone/daypack:v0.2.0  ".to_string()),
            false,
            None,
            || unreachable!(),
        )
        .unwrap();
        assert_eq!(
            img,
            ResolvedCreator::Image("ghcr.io/hone/daypack:v0.2.0".to_string())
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
        let image_ref = "ghcr.io/hone/daypack:v0.1.0";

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

    #[test]
    fn export_removes_stale_exported_layer_for_cache_and_build_layers() {
        let root = TestTempDir::new("stale-exported");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        let dp = Daypack::new(store, DummyRuntime);

        let bp_dir = project.layers_dir.join("hone_mise");
        let exp_bp = project.exported_bp_dir(&EscapedBuildpackId::new("hone_mise").unwrap());
        fs::create_dir_all(bp_dir.join("tool/bin")).unwrap();
        fs::write(bp_dir.join("tool/bin/tool"), "v2").unwrap();
        fs::create_dir_all(exp_bp.join("tool/old")).unwrap();
        fs::write(exp_bp.join("tool/old/stale"), "stale").unwrap();
        fs::write(exp_bp.join("tool.sbom.cdx.json"), "{}").unwrap();
        fsutil::write_toml_atomic(
            &exp_bp.join("tool.toml"),
            &make_layer_toml("1.0", Some(("note", "stale-non-cache"))),
        )
        .unwrap();

        // Also seed a stale exported entry for a `build=true, cache=false, launch=true` layer.
        fs::create_dir_all(bp_dir.join("ephemeral")).unwrap();
        fs::write(bp_dir.join("ephemeral/tmp"), "x").unwrap();
        fsutil::write_toml_atomic(
            &bp_dir.join("ephemeral.toml"),
            &LayerToml {
                types: Some(LayerTypes {
                    launch: true,
                    build: true,
                    cache: false,
                }),
                metadata: toml::Table::new(),
            },
        )
        .unwrap();
        fsutil::write_toml_atomic(
            &exp_bp.join("ephemeral.toml"),
            &make_layer_toml("0.1", None),
        )
        .unwrap();

        let mut meta = toml::Table::new();
        meta.insert("version".into(), toml::Value::String("2.0".into()));
        meta.insert("daypack_share".into(), toml::Value::Boolean(true));
        fsutil::write_toml_atomic(
            &bp_dir.join("tool.toml"),
            &LayerToml {
                types: Some(LayerTypes {
                    launch: true,
                    build: true,
                    cache: true,
                }),
                metadata: meta,
            },
        )
        .unwrap();

        let group = GroupToml {
            group: vec![cnb::GroupElement {
                id: BuildpackId::new("hone/mise").unwrap(),
                version: "0.1.0".to_string(),
                api: Some("0.12".to_string()),
            }],
        };
        let ctx = ExportContext {
            project: &project,
            share_mode: ShareMode::Bind,
            restored_layers: &BTreeMap::new(),
            existing_images: &BTreeSet::new(),
            known_cache_states: &BTreeMap::new(),
        };
        dp.phase_export(&ctx, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false)
            .unwrap();

        assert!(!exp_bp.join("tool.toml").exists());
        assert!(!exp_bp.join("tool.sbom.cdx.json").exists());
        assert!(!exp_bp.join("tool").exists());
        assert!(!exp_bp.join("ephemeral.toml").exists());
    }

    #[test]
    fn export_single_layer_cache_and_type_matrix() {
        struct NoopImageRuntime;
        impl ContainerRuntime for NoopImageRuntime {
            fn run(&self, _spec: &ContainerSpec) -> Result<crate::runtime::ContainerOutput> {
                unreachable!()
            }
            fn build_layer_image(&self, _layer_dir: &Path, _image_ref: &str) -> Result<()> {
                Ok(())
            }
            fn existing_images(&self, _image_refs: &[String]) -> Result<BTreeSet<String>> {
                Ok(BTreeSet::new())
            }
            fn pull_image(&self, _image_ref: &str) -> Result<()> {
                unreachable!()
            }
        }

        let modes = [ShareMode::Off, ShareMode::Bind, ShareMode::Image];
        let mut case_idx = 0usize;

        for build in [false, true] {
            for cache in [false, true] {
                for launch in [false, true] {
                    for share in [false, true] {
                        for share_mode in modes {
                            for dir_present in [false, true] {
                                case_idx += 1;
                                let root = TestTempDir::new(&format!("matrix-{case_idx}"));
                                let data = root.path().join("data");
                                let ws = root.path().join("ws");
                                fs::create_dir_all(&ws).unwrap();

                                let store = Store::new(&data);
                                let project = store.project_paths(&ws).unwrap();
                                store.ensure_project_dirs(&project).unwrap();
                                let dp = Daypack::new(store, NoopImageRuntime);

                                let bp_dir = project.layers_dir.join("hone_bp");
                                fs::create_dir_all(&bp_dir).unwrap();
                                if dir_present {
                                    fs::create_dir_all(bp_dir.join("tool")).unwrap();
                                    fs::write(bp_dir.join("tool/bin"), "x").unwrap();
                                }

                                let mut metadata = toml::Table::new();
                                metadata
                                    .insert("version".into(), toml::Value::String("1.0".into()));
                                if share {
                                    metadata
                                        .insert("daypack_share".into(), toml::Value::Boolean(true));
                                }
                                fsutil::write_toml_atomic(
                                    &bp_dir.join("tool.toml"),
                                    &LayerToml {
                                        types: Some(LayerTypes {
                                            launch,
                                            build,
                                            cache,
                                        }),
                                        metadata,
                                    },
                                )
                                .unwrap();

                                // Seed a real prior exported layer directory so error paths prove
                                // `exported/` is preserved intact when validation fails.
                                let bp_id = EscapedBuildpackId::new("hone_bp").unwrap();
                                let tool_layer = LayerName::new("tool").unwrap();
                                let prior_exported = project.exported_bp_dir(&bp_id).join("tool");
                                fs::create_dir_all(&prior_exported).unwrap();
                                fs::write(prior_exported.join("prev"), "keep-me").unwrap();
                                let mut restored = BTreeMap::new();
                                restored.insert(
                                    (bp_id.clone(), tool_layer.clone()),
                                    LayerBacking::Local {
                                        path: prior_exported.clone(),
                                    },
                                );

                                let ctx = ExportContext {
                                    project: &project,
                                    share_mode,
                                    restored_layers: &restored,
                                    existing_images: &BTreeSet::new(),
                                    known_cache_states: &BTreeMap::new(),
                                };
                                let result =
                                    dp.export_single_layer(&ctx, &bp_id, &tool_layer, &mut false);
                                let label = format!(
                                    "b={build} c={cache} l={launch} share={share} mode={share_mode} dir={dir_present}"
                                );

                                if !dir_present && (cache || build) {
                                    if launch {
                                        assert!(
                                            matches!(result, Err(DaypackError::InvalidConfig(_))),
                                            "expected InvalidConfig for {label}, got {result:?}"
                                        );
                                        assert!(
                                            prior_exported.join("prev").is_file(),
                                            "failed export must leave previous exported/ dir intact for {label}"
                                        );
                                    } else {
                                        assert!(
                                            matches!(result, Ok(None)),
                                            "expected Ok(None) for {label}, got {result:?}"
                                        );
                                        assert!(
                                            !prior_exported.exists(),
                                            "stale exported/ dir must be removed for {label}"
                                        );
                                    }
                                    continue;
                                }

                                let exported = result.unwrap_or_else(|e| panic!("{label}: {e}"));
                                let shared_cached = cache && share && share_mode != ShareMode::Off;
                                if shared_cached {
                                    let exp = exported.expect(&label);
                                    assert_eq!(exp.report.launch, launch, "{label}");
                                    assert_eq!(exp.mount.is_some(), launch, "{label}");
                                    assert!(exp.cache_entry.is_some(), "{label}");
                                    assert_eq!(exp.report.outcome, LayerOutcome::Built, "{label}");
                                } else if !launch {
                                    assert!(exported.is_none(), "{label}");
                                } else {
                                    let exp = exported.expect(&label);
                                    assert!(exp.mount.is_some(), "{label}");
                                    assert!(exp.cache_entry.is_none(), "{label}");
                                    let expected_outcome = if dir_present {
                                        LayerOutcome::Built
                                    } else {
                                        LayerOutcome::Reused
                                    };
                                    assert_eq!(exp.report.outcome, expected_outcome, "{label}");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn phase_export_rejects_symlinks_for_bp_layer_toml_and_sbom() {
        let group = GroupToml {
            group: vec![cnb::GroupElement {
                id: BuildpackId::new("hone/bp").unwrap(),
                version: "0.1.0".to_string(),
                api: Some("0.12".to_string()),
            }],
        };

        let make_env = |tag: &str| {
            let root = TestTempDir::new(tag);
            let data = root.path().join("data");
            let ws = root.path().join("ws");
            let secret = root.path().join("secret");
            fs::create_dir_all(&ws).unwrap();
            fs::create_dir_all(&secret).unwrap();
            fs::write(secret.join("data"), "sensitive").unwrap();
            let store = Store::new(&data);
            let project = store.project_paths(&ws).unwrap();
            store.ensure_project_dirs(&project).unwrap();
            let dp = Daypack::new(store, DummyRuntime);
            (root, ws, secret, project, dp)
        };

        // 1. Symlinked /layers/<bp>
        {
            let (_root, ws, secret, project, dp) = make_env("sym-exp-bp");
            std::os::unix::fs::symlink(&secret, project.layers_dir.join("hone_bp")).unwrap();
            let ctx = ExportContext {
                project: &project,
                share_mode: ShareMode::Bind,
                restored_layers: &BTreeMap::new(),
                existing_images: &BTreeSet::new(),
                known_cache_states: &BTreeMap::new(),
            };
            assert!(matches!(
                dp.phase_export(&ctx, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false),
                Err(DaypackError::InvalidConfig(_))
            ));
        }

        // 2. Symlinked /layers/<bp>/<layer>.toml
        {
            let (_root, ws, secret, project, dp) = make_env("sym-exp-toml");
            let bp_dir = project.layers_dir.join("hone_bp");
            fs::create_dir_all(&bp_dir).unwrap();
            std::os::unix::fs::symlink(secret.join("data"), bp_dir.join("tool.toml")).unwrap();
            let ctx = ExportContext {
                project: &project,
                share_mode: ShareMode::Bind,
                restored_layers: &BTreeMap::new(),
                existing_images: &BTreeSet::new(),
                known_cache_states: &BTreeMap::new(),
            };
            assert!(matches!(
                dp.phase_export(&ctx, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false),
                Err(DaypackError::InvalidConfig(_))
            ));
        }

        // 3. Symlinked /layers/<bp>/<layer>
        {
            let (_root, ws, secret, project, dp) = make_env("sym-exp-layer");
            let bp_dir = project.layers_dir.join("hone_bp");
            fs::create_dir_all(&bp_dir).unwrap();
            fsutil::write_toml_atomic(&bp_dir.join("tool.toml"), &make_layer_toml("1.0", None))
                .unwrap();
            std::os::unix::fs::symlink(&secret, bp_dir.join("tool")).unwrap();
            let ctx = ExportContext {
                project: &project,
                share_mode: ShareMode::Bind,
                restored_layers: &BTreeMap::new(),
                existing_images: &BTreeSet::new(),
                known_cache_states: &BTreeMap::new(),
            };
            assert!(matches!(
                dp.phase_export(&ctx, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false),
                Err(DaypackError::InvalidConfig(_))
            ));
        }

        // 4. Symlinked /layers/<bp>/<layer>.sbom.cdx.json
        {
            let (_root, ws, secret, project, dp) = make_env("sym-exp-sbom");
            let bp_dir = project.layers_dir.join("hone_bp");
            fs::create_dir_all(bp_dir.join("tool")).unwrap();
            fs::write(bp_dir.join("tool/bin"), "ok").unwrap();
            fsutil::write_toml_atomic(&bp_dir.join("tool.toml"), &make_layer_toml("1.0", None))
                .unwrap();
            std::os::unix::fs::symlink(secret.join("data"), bp_dir.join("tool.sbom.cdx.json"))
                .unwrap();
            let ctx = ExportContext {
                project: &project,
                share_mode: ShareMode::Bind,
                restored_layers: &BTreeMap::new(),
                existing_images: &BTreeSet::new(),
                known_cache_states: &BTreeMap::new(),
            };
            assert!(matches!(
                dp.phase_export(&ctx, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false),
                Err(DaypackError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn emit_copy_fallback_warning_once_flips_once() {
        let mut warned = false;
        emit_copy_fallback_warning_once(CloneOutcome::Reflinked, &mut warned);
        assert!(!warned);
        emit_copy_fallback_warning_once(CloneOutcome::Copied, &mut warned);
        assert!(warned);
        emit_copy_fallback_warning_once(CloneOutcome::Copied, &mut warned);
        assert!(warned);
    }

    #[test]
    fn phase_analyze_exec_inspect_reject_symlinks_and_clean_readonly_sbom_staging() {
        use std::os::unix::fs::PermissionsExt;

        let root = TestTempDir::new("round4-symlinks");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        let secret = root.path().join("secret");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&secret).unwrap();
        fs::write(secret.join("secret.toml"), "buildpacks = []\n").unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        let dp = Daypack::new(store.clone(), DummyRuntime);

        // 1. Symlinked /layers/sbom rejected by phase_analyze.
        std::os::unix::fs::symlink(&secret, project.layers_dir.join("sbom")).unwrap();
        assert!(matches!(
            dp.phase_analyze(&project, cnb::DEFAULT_BASE_IMAGE, None, ShareMode::Bind),
            Err(DaypackError::InvalidConfig(_))
        ));
        fs::remove_file(project.layers_dir.join("sbom")).unwrap();

        // 2. Read-only 0555 /layers/sbom/launch cleaned safely without wedging.
        let launch_staging = project.layers_dir.join("sbom/launch/hone_bp/tool");
        fs::create_dir_all(&launch_staging).unwrap();
        fs::write(launch_staging.join("sbom.cdx.json"), "{}").unwrap();
        fs::set_permissions(
            project.layers_dir.join("sbom/launch"),
            fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        dp.phase_analyze(&project, cnb::DEFAULT_BASE_IMAGE, None, ShareMode::Bind)
            .unwrap();
        assert!(!project.layers_dir.join("sbom/launch").exists());

        // 3. Symlinked /layers/config/metadata.toml rejected by exec and inspect.
        store
            .save_manifest(
                &project,
                &ProjectManifest {
                    image: cnb::DEFAULT_BASE_IMAGE.to_string(),
                    share_mode: ShareMode::Bind,
                    workspace: fs::canonicalize(&ws).unwrap(),
                    layers: Vec::new(),
                },
            )
            .unwrap();
        fs::create_dir_all(project.layers_dir.join("config")).unwrap();
        std::os::unix::fs::symlink(
            secret.join("secret.toml"),
            project.layers_dir.join("config/metadata.toml"),
        )
        .unwrap();
        assert!(matches!(
            dp.inspect(&ws),
            Err(DaypackError::InvalidConfig(_))
        ));
        assert!(matches!(
            dp.exec(&ws, &["true".to_string()], ContainerStdio::Capture),
            Err(DaypackError::InvalidConfig(_))
        ));
    }

    #[test]
    fn cache_true_launch_false_missing_dir_removes_stale_exported_layer() {
        let root = TestTempDir::new("missing-cache-stale-exp");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        let dp = Daypack::new(store, DummyRuntime);

        let bp_dir = project.layers_dir.join("hone_bp");
        let exp_bp = project.exported_bp_dir(&EscapedBuildpackId::new("hone_bp").unwrap());
        fs::create_dir_all(&bp_dir).unwrap();
        fs::create_dir_all(exp_bp.join("tool")).unwrap();
        fs::write(exp_bp.join("tool/old"), "stale").unwrap();
        fs::write(exp_bp.join("tool.sbom.cdx.json"), "{}").unwrap();
        fsutil::write_toml_atomic(&exp_bp.join("tool.toml"), &make_layer_toml("1.0", None))
            .unwrap();

        fsutil::write_toml_atomic(
            &bp_dir.join("tool.toml"),
            &LayerToml {
                types: Some(LayerTypes {
                    launch: false,
                    build: true,
                    cache: true,
                }),
                metadata: toml::Table::new(),
            },
        )
        .unwrap();

        let ctx = ExportContext {
            project: &project,
            share_mode: ShareMode::Bind,
            restored_layers: &BTreeMap::new(),
            existing_images: &BTreeSet::new(),
            known_cache_states: &BTreeMap::new(),
        };
        let exported = dp
            .export_single_layer(
                &ctx,
                &EscapedBuildpackId::new("hone_bp").unwrap(),
                &LayerName::new("tool").unwrap(),
                &mut false,
            )
            .unwrap();
        assert!(exported.is_none());
        assert!(!exp_bp.join("tool").exists());
        assert!(!exp_bp.join("tool.toml").exists());
        assert!(!exp_bp.join("tool.sbom.cdx.json").exists());
    }

    #[test]
    fn exec_rejects_symlinked_local_layer_backing_with_zero_spawns() {
        let root = TestTempDir::new("exec-sym-local");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        let secret = root.path().join("secret");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&secret).unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        // DummyRuntime::run() is unreachable!(), proving 0 container spawns.
        let dp = Daypack::new(store.clone(), DummyRuntime);

        let canonical_ws = fs::canonicalize(&ws).unwrap();
        let bp_dir = project.layers_dir.join("hone_bp");
        let layer_dir = bp_dir.join("tool");

        // 1. Symlinked <layer> directory
        fs::create_dir_all(&bp_dir).unwrap();
        std::os::unix::fs::symlink(&secret, &layer_dir).unwrap();
        store
            .save_manifest(
                &project,
                &ProjectManifest {
                    image: cnb::DEFAULT_BASE_IMAGE.to_string(),
                    share_mode: ShareMode::Bind,
                    workspace: canonical_ws.clone(),
                    layers: vec![LaunchLayerMount {
                        buildpack: EscapedBuildpackId::new("hone_bp").unwrap(),
                        layer: LayerName::new("tool").unwrap(),
                        backing: LayerBacking::Local {
                            path: layer_dir.clone(),
                        },
                    }],
                },
            )
            .unwrap();
        assert!(matches!(
            dp.exec(&ws, &["true".to_string()], ContainerStdio::Capture),
            Err(DaypackError::InvalidConfig(_))
        ));

        // 2. Symlinked parent <bp> directory
        fs::remove_dir_all(&bp_dir).unwrap();
        std::os::unix::fs::symlink(&secret, &bp_dir).unwrap();
        assert!(matches!(
            dp.exec(&ws, &["true".to_string()], ContainerStdio::Capture),
            Err(DaypackError::InvalidConfig(_))
        ));

        // 3. Missing local directory
        fs::remove_file(&bp_dir).unwrap();
        fs::create_dir_all(&bp_dir).unwrap();
        assert!(matches!(
            dp.exec(&ws, &["true".to_string()], ContainerStdio::Capture),
            Err(DaypackError::InvalidConfig(_))
        ));
    }

    #[test]
    fn phase_export_rejects_symlink_sbom_on_warm_shared_cache_hit() {
        let root = TestTempDir::new("warm-sym-sbom");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        let secret = root.path().join("secret");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&secret).unwrap();
        fs::write(secret.join("sbom"), "secret").unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        let dp = Daypack::new(store.clone(), DummyRuntime);

        let bp_dir = project.layers_dir.join("hone_bp");
        fs::create_dir_all(bp_dir.join("tool")).unwrap();
        fs::write(bp_dir.join("tool/bin"), "v1").unwrap();
        let mut meta = toml::Table::new();
        meta.insert("version".into(), toml::Value::String("1.0".into()));
        meta.insert("daypack_share".into(), toml::Value::Boolean(true));
        fsutil::write_toml_atomic(
            &bp_dir.join("tool.toml"),
            &LayerToml {
                types: Some(LayerTypes {
                    launch: true,
                    build: true,
                    cache: true,
                }),
                metadata: meta,
            },
        )
        .unwrap();

        let group = GroupToml {
            group: vec![cnb::GroupElement {
                id: BuildpackId::new("hone/bp").unwrap(),
                version: "0.1.0".to_string(),
                api: Some("0.12".to_string()),
            }],
        };

        // First export populates cache-index.toml.
        let ctx1 = ExportContext {
            project: &project,
            share_mode: ShareMode::Bind,
            restored_layers: &BTreeMap::new(),
            existing_images: &BTreeSet::new(),
            known_cache_states: &BTreeMap::new(),
        };
        dp.phase_export(&ctx1, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false)
            .unwrap();
        let known: BTreeMap<(EscapedBuildpackId, LayerName), CacheIndexEntry> = store
            .load_cache_index(&project)
            .unwrap()
            .entries
            .into_iter()
            .map(|e| ((e.buildpack.clone(), e.layer.clone()), e))
            .collect();

        // Inject symlinked SBOM before warm export (would otherwise hit lstat fast-path).
        std::os::unix::fs::symlink(secret.join("sbom"), bp_dir.join("tool.sbom.cdx.json")).unwrap();
        let ctx2 = ExportContext {
            project: &project,
            share_mode: ShareMode::Bind,
            restored_layers: &BTreeMap::new(),
            existing_images: &BTreeSet::new(),
            known_cache_states: &known,
        };
        assert!(matches!(
            dp.phase_export(&ctx2, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false),
            Err(DaypackError::InvalidConfig(_))
        ));
    }

    #[test]
    fn phase_export_rejects_degenerate_toml_stems() {
        let group = GroupToml {
            group: vec![cnb::GroupElement {
                id: BuildpackId::new("hone/bp").unwrap(),
                version: "0.1.0".to_string(),
                api: Some("0.12".to_string()),
            }],
        };

        for bad_file in [".toml", "..toml", "...toml"] {
            let root = TestTempDir::new("exp-degen-toml");
            let data = root.path().join("data");
            let ws = root.path().join("ws");
            fs::create_dir_all(&ws).unwrap();

            let store = Store::new(&data);
            let project = store.project_paths(&ws).unwrap();
            store.ensure_project_dirs(&project).unwrap();
            let dp = Daypack::new(store, DummyRuntime);

            let bp_dir = project.layers_dir.join("hone_bp");
            fs::create_dir_all(&bp_dir).unwrap();
            fsutil::write_toml_atomic(&bp_dir.join(bad_file), &make_layer_toml("1.0", None))
                .unwrap();

            let ctx = ExportContext {
                project: &project,
                share_mode: ShareMode::Bind,
                restored_layers: &BTreeMap::new(),
                existing_images: &BTreeSet::new(),
                known_cache_states: &BTreeMap::new(),
            };
            assert!(
                matches!(
                    dp.phase_export(&ctx, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false),
                    Err(DaypackError::InvalidConfig(_))
                ),
                "expected InvalidConfig for `{bad_file}`"
            );
        }
    }

    #[test]
    fn warm_bind_launch_flip_invalidates_cache_index_and_promotes_new_digest() {
        let root = TestTempDir::new("launch-flip");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        let dp = Daypack::new(store.clone(), DummyRuntime);

        let bp_dir = project.layers_dir.join("hone_bp");
        fs::create_dir_all(bp_dir.join("tool")).unwrap();
        fs::write(bp_dir.join("tool/bin"), "same-bytes").unwrap();
        let mut meta = toml::Table::new();
        meta.insert("version".into(), toml::Value::String("1.0".into()));
        meta.insert("daypack_share".into(), toml::Value::Boolean(true));

        let group = GroupToml {
            group: vec![cnb::GroupElement {
                id: BuildpackId::new("hone/bp").unwrap(),
                version: "0.1.0".to_string(),
                api: Some("0.12".to_string()),
            }],
        };

        // Build 1: cache=true, launch=false
        fsutil::write_toml_atomic(
            &bp_dir.join("tool.toml"),
            &LayerToml {
                types: Some(LayerTypes {
                    launch: false,
                    build: true,
                    cache: true,
                }),
                metadata: meta.clone(),
            },
        )
        .unwrap();
        let ctx1 = ExportContext {
            project: &project,
            share_mode: ShareMode::Bind,
            restored_layers: &BTreeMap::new(),
            existing_images: &BTreeSet::new(),
            known_cache_states: &BTreeMap::new(),
        };
        let (m1, r1) = dp
            .phase_export(&ctx1, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false)
            .unwrap();
        assert!(m1.layers.is_empty());
        assert_eq!(r1[0].outcome, LayerOutcome::Built);
        let dig1 = match &r1[0].backing {
            LayerBacking::Bind { digest, .. } => *digest,
            other => panic!("expected Bind backing, got {other:?}"),
        };

        let known: BTreeMap<(EscapedBuildpackId, LayerName), CacheIndexEntry> = store
            .load_cache_index(&project)
            .unwrap()
            .entries
            .into_iter()
            .map(|e| ((e.buildpack.clone(), e.layer.clone()), e))
            .collect();

        // Build 2: flip ONLY launch=false -> launch=true (same bytes, same metadata).
        fsutil::write_toml_atomic(
            &bp_dir.join("tool.toml"),
            &LayerToml {
                types: Some(LayerTypes {
                    launch: true,
                    build: true,
                    cache: true,
                }),
                metadata: meta,
            },
        )
        .unwrap();
        let ctx2 = ExportContext {
            project: &project,
            share_mode: ShareMode::Bind,
            restored_layers: &BTreeMap::new(),
            existing_images: &BTreeSet::new(),
            known_cache_states: &known,
        };
        let (m2, r2) = dp
            .phase_export(&ctx2, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false)
            .unwrap();
        assert_eq!(m2.layers.len(), 1);
        assert_eq!(r2[0].outcome, LayerOutcome::Built);
        let dig2 = match &r2[0].backing {
            LayerBacking::Bind { digest, .. } => *digest,
            other => panic!("expected Bind backing, got {other:?}"),
        };
        assert_ne!(
            dig1, dig2,
            "flipping launch=false -> launch=true must invalidate cache-index and promote new digest"
        );
    }

    #[test]
    fn phase_export_prevalidates_all_layers_before_mutating_exported() {
        let root = TestTempDir::new("prevalidate-all");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        let dp = Daypack::new(store, DummyRuntime);

        let bp_dir = project.layers_dir.join("hone_bp");
        let exp_bp = project.exported_bp_dir(&EscapedBuildpackId::new("hone_bp").unwrap());
        let group = GroupToml {
            group: vec![cnb::GroupElement {
                id: BuildpackId::new("hone/bp").unwrap(),
                version: "0.1.0".to_string(),
                api: Some("0.12".to_string()),
            }],
        };

        // Build 1: export local launch-only layer `a` into exported/hone_bp/a/.
        fs::create_dir_all(bp_dir.join("a")).unwrap();
        fs::write(bp_dir.join("a/bin"), "v1").unwrap();
        let mut meta_a_local = toml::Table::new();
        meta_a_local.insert("version".into(), toml::Value::String("1.0".into()));
        fsutil::write_toml_atomic(
            &bp_dir.join("a.toml"),
            &LayerToml {
                types: Some(LayerTypes {
                    launch: true,
                    build: false,
                    cache: false,
                }),
                metadata: meta_a_local,
            },
        )
        .unwrap();
        let ctx1 = ExportContext {
            project: &project,
            share_mode: ShareMode::Bind,
            restored_layers: &BTreeMap::new(),
            existing_images: &BTreeSet::new(),
            known_cache_states: &BTreeMap::new(),
        };
        dp.phase_export(&ctx1, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false)
            .unwrap();
        assert!(exp_bp.join("a/bin").is_file());
        assert!(exp_bp.join("a.toml").is_file());

        // Build 2: `a` switches to cache=true (valid dir), `b` declares cache=true,launch=true WITHOUT dir.
        fs::create_dir_all(bp_dir.join("a")).unwrap();
        fs::write(bp_dir.join("a/bin"), "v2").unwrap();
        let mut meta_a_cache = toml::Table::new();
        meta_a_cache.insert("version".into(), toml::Value::String("2.0".into()));
        meta_a_cache.insert("daypack_share".into(), toml::Value::Boolean(true));
        fsutil::write_toml_atomic(
            &bp_dir.join("a.toml"),
            &LayerToml {
                types: Some(LayerTypes {
                    launch: true,
                    build: true,
                    cache: true,
                }),
                metadata: meta_a_cache,
            },
        )
        .unwrap();
        fsutil::write_toml_atomic(
            &bp_dir.join("b.toml"),
            &LayerToml {
                types: Some(LayerTypes {
                    launch: true,
                    build: true,
                    cache: true,
                }),
                metadata: toml::Table::new(),
            },
        )
        .unwrap();

        let err = dp
            .phase_export(&ctx1, &ws, cnb::DEFAULT_BASE_IMAGE, &group, &mut false)
            .unwrap_err();
        assert!(matches!(err, DaypackError::InvalidConfig(_)));
        assert_eq!(
            fs::read_to_string(exp_bp.join("a/bin")).unwrap(),
            "v1",
            "failing layer `b` must not delete prior exported/hone_bp/a/"
        );
        assert!(
            exp_bp.join("a.toml").is_file(),
            "failing layer `b` must not delete prior exported/hone_bp/a.toml"
        );
        assert!(
            !data.join("shared/hone_bp/a").exists(),
            "failing layer `b` must not promote layer `a` into shared/"
        );
    }

    #[test]
    fn prior_manifest_layer_refuses_symlinked_bind_directory() {
        let root = TestTempDir::new("prior-sym-bind");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        let target = root.path().join("target");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&target).unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();
        let dp = Daypack::new(store, DummyRuntime);

        let bp = EscapedBuildpackId::new("hone_bp").unwrap();
        let layer = LayerName::new("tool").unwrap();
        let digest = LayerDigest::from_bytes([0xab; 32]);
        let exported_toml = project.exported_layer_toml_path(&bp, &layer);
        fsutil::write_toml_atomic(&exported_toml, &make_layer_toml("1.0", None)).unwrap();

        let link_path = root.path().join("symlinked-content");
        std::os::unix::fs::symlink(&target, &link_path).unwrap();

        let sym_mount = LaunchLayerMount {
            buildpack: bp.clone(),
            layer: layer.clone(),
            backing: LayerBacking::Bind {
                digest,
                path: link_path,
            },
        };
        assert!(
            dp.prior_manifest_layer(&project, &sym_mount, ShareMode::Bind, &BTreeSet::new())
                .unwrap()
                .is_none()
        );

        let real_mount = LaunchLayerMount {
            buildpack: bp,
            layer,
            backing: LayerBacking::Bind {
                digest,
                path: target,
            },
        };
        assert!(
            dp.prior_manifest_layer(&project, &real_mount, ShareMode::Bind, &BTreeSet::new())
                .unwrap()
                .is_some()
        );
    }
}
