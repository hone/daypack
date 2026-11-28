use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::cnb::{
    self, AnalyzedRunImage, AnalyzedToml, BuildpackRef, CliBuildOverrides, GroupToml,
    LaunchBuildpackMetadata, LaunchMetadataToml, LayerToml, PlanToml, TargetData,
};
use crate::error::{DaypackError, Result};
use crate::fsutil;
use crate::runtime::{ContainerRuntime, ContainerSpec, ContainerStdio, MountKind, MountSpec};
use crate::store::{
    LaunchLayerMount, LayerBacking, ProjectManifest, ProjectPaths, ShareMode, Store,
};

static PLATFORM_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Options passed to [`Daypack::build`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOptions {
    /// Target project workspace directory.
    pub workspace: PathBuf,
    /// CLI overrides for builder, buildpacks, and env.
    pub overrides: CliBuildOverrides,
    /// Layer sharing strategy (`off`, `bind`, or `image`).
    pub share_mode: ShareMode,
    /// When `true`, capture `detector`/`builder` stdout/stderr silently instead of streaming live.
    pub quiet: bool,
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

/// Wall-clock duration breakdown across the 5 CNB build phases.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhaseTimings {
    /// Phase 1 (`analyze`) host duration.
    pub analyze: Duration,
    /// Phase 2 (`detect`) container duration.
    pub detect: Duration,
    /// Phase 3 (`restore`) host duration.
    pub restore: Duration,
    /// Phase 4 (`build`) container duration.
    pub build: Duration,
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
    /// Resulting `manifest.toml` written by `export`.
    pub manifest: ProjectManifest,
    /// Per-layer reuse/build outcomes.
    pub layers: Vec<LayerReport>,
    /// Phase-by-phase timing breakdown.
    pub timings: PhaseTimings,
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

/// Internal candidate considered during `phase_restore`.
#[derive(Debug, Clone)]
struct RestoreCandidate {
    layer_toml: LayerToml,
    backing: LayerBacking,
    sbom_dir: Option<PathBuf>,
}

/// Bundled context for exporting layers within a single `daypack build`.
struct ExportContext<'a> {
    project: &'a ProjectPaths,
    share_mode: ShareMode,
    restored_candidates: &'a BTreeMap<(String, String), LayerBacking>,
}

/// Top-level `daypack` CNB platform orchestrator (5 build phases + `launch`, `inspect`, and `clean`).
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

    /// Executes the 5 CNB build phases (`analyze` → `detect` → `restore` → `build` → `export`).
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

        let phase_stdio = if opts.quiet {
            ContainerStdio::Capture
        } else {
            ContainerStdio::Stream
        };

        let mut timings = PhaseTimings::default();

        // Phase 1: analyze (host-side)
        let t = Instant::now();
        phase_analyze(&project, &resolved.image)?;
        timings.analyze = t.elapsed();

        // Prepare ephemeral /platform/env dir for detect & build.
        let platform_dir = TempPlatformDir::create(&resolved.env)?;

        // Phase 2: detect (write/clear <layers>/order.toml + unmodified /cnb/lifecycle/detector)
        let t = Instant::now();
        write_or_clear_order_toml(&project, resolved.buildpacks.as_deref())?;
        let detect_spec = build_phase_spec(
            &resolved.image,
            "/cnb/lifecycle/detector",
            &workspace,
            &project.layers_dir,
            platform_dir.path(),
            resolved.buildpacks.as_deref(),
            phase_stdio,
        );
        run_lifecycle_phase(&self.runtime, "detector", &detect_spec)?;
        timings.detect = t.elapsed();

        // Phase 3: restore (host-side)
        let t = Instant::now();
        let group: GroupToml = fsutil::read_toml(&project.layers_dir.join("group.toml"))?;
        let plan_path = project.layers_dir.join("plan.toml");
        let plan: PlanToml = if plan_path.is_file() {
            fsutil::read_toml(&plan_path)?
        } else {
            PlanToml::default()
        };
        let prior_manifest = self.store.load_manifest(&project)?;
        let restored_candidates = self.phase_restore(
            &project,
            &group,
            &plan,
            prior_manifest.as_ref(),
            opts.share_mode,
        )?;
        timings.restore = t.elapsed();

        // Phase 4: build (unmodified /cnb/lifecycle/builder — zero shared mounts!)
        let t = Instant::now();
        let build_spec = build_phase_spec(
            &resolved.image,
            "/cnb/lifecycle/builder",
            &workspace,
            &project.layers_dir,
            platform_dir.path(),
            resolved.buildpacks.as_deref(),
            phase_stdio,
        );
        run_lifecycle_phase(&self.runtime, "builder", &build_spec)?;
        timings.build = t.elapsed();

        // Phase 5: export (host-side local/shared export)
        let t = Instant::now();
        let export_ctx = ExportContext {
            project: &project,
            share_mode: opts.share_mode,
            restored_candidates: &restored_candidates,
        };
        let (manifest, layers) =
            self.phase_export(&export_ctx, &workspace, &resolved.image, &group)?;
        timings.export = t.elapsed();
        timings.total = total_start.elapsed();

        Ok(BuildReport {
            project_dir: project.root,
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
                    workspace: canonical,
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

    fn phase_restore(
        &self,
        project: &ProjectPaths,
        group: &GroupToml,
        plan: &PlanToml,
        prior_manifest: Option<&ProjectManifest>,
        share_mode: ShareMode,
    ) -> Result<BTreeMap<(String, String), LayerBacking>> {
        // Step 1: Enforce spec/buildpack.md:280 cleanup (including SBOM files) on every buildpack dir.
        for entry in fsutil::sorted_dir_entries_if_exists(&project.layers_dir)? {
            let bp_path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "config" || !bp_path.is_dir() {
                continue;
            }
            clean_bp_layers_for_restore(&bp_path)?;
        }

        // Step 2: Restore <layer>.toml (minus [types]) and <layer>.sbom.* for eligible
        // build=false,cache=false,launch=true layers. Prior manifest candidates rank first on ties.
        let mut restored: BTreeMap<(String, String), LayerBacking> = BTreeMap::new();

        for elem in &group.group {
            let escaped_bp = cnb::escape_buildpack_id(&elem.id);
            let bp_dir = project.layers_dir.join(&escaped_bp);

            let by_layer =
                self.collect_restore_candidates(project, &escaped_bp, prior_manifest, share_mode)?;

            for (layer_name, candidates) in by_layer {
                let toml_path = bp_dir.join(format!("{layer_name}.toml"));
                if toml_path.exists() {
                    // Already occupied by a restored cache=true layer.
                    continue;
                }
                if let Some(best) = select_best_candidate(&candidates, plan, &elem.id) {
                    fs::create_dir_all(&bp_dir).map_err(fsutil::io_err(&bp_dir))?;
                    fsutil::write_toml_atomic(&toml_path, &best.layer_toml.without_types())?;
                    if let Some(sbom_dir) = &best.sbom_dir {
                        fsutil::copy_layer_sboms(sbom_dir, &bp_dir, &layer_name)?;
                    }
                    restored.insert((escaped_bp.clone(), layer_name), best.backing.clone());
                }
            }
        }

        Ok(restored)
    }

    fn collect_restore_candidates(
        &self,
        project: &ProjectPaths,
        escaped_bp: &str,
        prior_manifest: Option<&ProjectManifest>,
        share_mode: ShareMode,
    ) -> Result<BTreeMap<String, Vec<RestoreCandidate>>> {
        let mut by_layer: BTreeMap<String, Vec<RestoreCandidate>> = BTreeMap::new();

        // 1. Prior manifest.toml candidates first (tie-breaker winner for this project).
        if let Some(manifest) = prior_manifest {
            for mount in &manifest.layers {
                if mount.buildpack != escaped_bp {
                    continue;
                }
                if let Some(cand) = self.prior_manifest_candidate(project, mount, share_mode)? {
                    by_layer.entry(mount.layer.clone()).or_default().push(cand);
                }
            }
        }

        // 2. Shared store candidates (when sharing is enabled), deduplicating before probing Podman.
        if share_mode != ShareMode::Off {
            for cand in self.store.list_shared_candidates(escaped_bp, share_mode)? {
                let list = by_layer.entry(cand.layer.clone()).or_default();
                if list.iter().any(|existing| existing.backing == cand.backing) {
                    continue;
                }
                if let LayerBacking::Image { reference, .. } = &cand.backing
                    && !self.runtime.image_exists(reference)?
                {
                    continue;
                }
                let sbom_dir = self
                    .store
                    .shared_sboms_dir(escaped_bp, &cand.layer, &cand.digest);
                list.push(RestoreCandidate {
                    layer_toml: cand.layer_toml,
                    backing: cand.backing,
                    sbom_dir: sbom_dir.is_dir().then_some(sbom_dir),
                });
            }
        }

        Ok(by_layer)
    }

    fn prior_manifest_candidate(
        &self,
        project: &ProjectPaths,
        mount: &LaunchLayerMount,
        share_mode: ShareMode,
    ) -> Result<Option<RestoreCandidate>> {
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
                Ok(Some(RestoreCandidate {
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
                let sbom_dir = if project_sbom_dir.is_dir() {
                    Some(project_sbom_dir)
                } else if shared_sboms.is_dir() {
                    Some(shared_sboms)
                } else {
                    None
                };
                Ok(Some(RestoreCandidate {
                    layer_toml: fsutil::read_toml(&toml_path)?,
                    backing: mount.backing.clone(),
                    sbom_dir,
                }))
            }
            LayerBacking::Image { digest, reference } => {
                if share_mode != ShareMode::Image || !self.runtime.image_exists(reference)? {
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
                let sbom_dir = if project_sbom_dir.is_dir() {
                    Some(project_sbom_dir)
                } else if shared_sboms.is_dir() {
                    Some(shared_sboms)
                } else {
                    None
                };
                Ok(Some(RestoreCandidate {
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
                let Some(layer_name) = layer_name_from_toml(&name) else {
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
            let Some(existing) = ctx.restored_candidates.get(&key) else {
                eprintln!(
                    "daypack warning: layer {escaped_bp}/{layer_name} declared launch=true without a directory or restored candidate; skipping"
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
                &bp_dir,
                escaped_bp,
                layer_name,
                &layer_dir,
                &layer_toml,
                ctx.share_mode,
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
        bp_dir: &Path,
        escaped_bp: &str,
        layer_name: &str,
        layer_dir: &Path,
        layer_toml: &LayerToml,
        share_mode: ShareMode,
    ) -> Result<LayerBacking> {
        let digest = Store::hash_layer(layer_dir, layer_toml)?;
        let backing = match share_mode {
            ShareMode::Off => unreachable!(),
            ShareMode::Bind => self
                .store
                .store_shared_bind(escaped_bp, layer_name, &digest, layer_dir, layer_toml)?,
            ShareMode::Image => {
                let image_ref = format!("localhost/cnb-layer/{digest}");
                if !self.runtime.image_exists(&image_ref)? {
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

fn phase_analyze(project: &ProjectPaths, image: &str) -> Result<()> {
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
    };
    fsutil::write_toml_atomic(&project.layers_dir.join("analyzed.toml"), &analyzed)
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

fn build_phase_spec(
    image: &str,
    entrypoint: &str,
    workspace: &Path,
    layers_dir: &Path,
    platform_dir: &Path,
    buildpacks: Option<&[BuildpackRef]>,
    stdio: ContainerStdio,
) -> ContainerSpec {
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
                source: workspace.to_path_buf(),
            },
            destination: PathBuf::from("/workspace"),
            read_only: false,
        },
        MountSpec {
            kind: MountKind::Bind {
                source: layers_dir.to_path_buf(),
            },
            destination: PathBuf::from("/layers"),
            read_only: false,
        },
        MountSpec {
            kind: MountKind::Bind {
                source: platform_dir.to_path_buf(),
            },
            destination: PathBuf::from("/platform"),
            read_only: true,
        },
    ];

    if let Some(bps) = buildpacks {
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

    ContainerSpec {
        image: image.to_string(),
        entrypoint: Some(entrypoint.to_string()),
        args: Vec::new(),
        env,
        workdir: Some(PathBuf::from("/workspace")),
        mounts,
        stdio,
    }
}

fn run_lifecycle_phase<R: ContainerRuntime>(
    runtime: &R,
    name: &str,
    spec: &ContainerSpec,
) -> Result<()> {
    let out = runtime.run(spec)?;
    if out.exit_code != 0 {
        let mut combined = out.stderr;
        if combined.trim().is_empty() && !out.stdout.trim().is_empty() {
            combined = out.stdout;
        }
        return Err(DaypackError::ContainerFailed {
            command: name.to_string(),
            exit_code: Some(out.exit_code),
            stderr: combined,
        });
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
            && let Some(layer_name) = layer_name_from_toml(&name)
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

fn select_best_candidate<'a>(
    candidates: &'a [RestoreCandidate],
    plan: &PlanToml,
    bp_id: &str,
) -> Option<&'a RestoreCandidate> {
    if candidates.is_empty() {
        return None;
    }

    // Score each candidate by matching key/value pairs in plan.toml entries scoped to `bp_id`
    // (when `providers` is populated per Platform API; flat entries with empty `providers` match all).
    // Strict `>` preserves ordering on ties (prior manifest first, then newest shared/).
    let mut best_idx = 0usize;
    let mut best_score = 0usize;
    for (idx, cand) in candidates.iter().enumerate() {
        let mut score = 0usize;
        for entry in &plan.entries {
            if !entry.providers.is_empty() && !entry.providers.iter().any(|p| p.id == bp_id) {
                continue;
            }
            for (k, v) in &entry.metadata {
                if cand.layer_toml.metadata.get(k) == Some(v) {
                    score += 1;
                }
            }
            for req in &entry.requires {
                for (k, v) in &req.metadata {
                    if cand.layer_toml.metadata.get(k) == Some(v) {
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

    candidates.get(best_idx)
}

fn layer_name_from_toml(file_name: &str) -> Option<&str> {
    let stem = file_name.strip_suffix(".toml")?;
    if matches!(stem, "store" | "launch" | "build") {
        return None;
    }
    Some(stem)
}

fn host_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

struct TempPlatformDir {
    path: PathBuf,
}

impl TempPlatformDir {
    fn create(env: &BTreeMap<String, String>) -> Result<Self> {
        let seq = PLATFORM_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("daypack-platform-{}-{seq}", std::process::id()));
        let env_dir = path.join("env");
        fs::create_dir_all(&env_dir).map_err(fsutil::io_err(&env_dir))?;
        for (k, v) in env {
            cnb::validate_env_name(k)?;
            let file_path = env_dir.join(k);
            fs::write(&file_path, v).map_err(fsutil::io_err(&file_path))?;
        }
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempPlatformDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cnb::{LayerTypes, PlanEntry, PlanProvider, PlanRequire};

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
        fn image_exists(&self, _image_ref: &str) -> Result<bool> {
            Ok(true)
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
    fn empty_plan_prefers_prior_manifest_over_newer_shared_candidate() {
        let root = TestTempDir::new("empty-plan");
        let data = root.path().join("data");
        let ws = root.path().join("ws");
        let src_v1 = root.path().join("src-v1");
        let src_v2 = root.path().join("src-v2");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&src_v1).unwrap();
        fs::create_dir_all(&src_v2).unwrap();
        fs::write(src_v1.join("jq"), "1.7").unwrap();
        fs::write(src_v2.join("jq"), "1.7.1").unwrap();

        let store = Store::new(&data);
        let project = store.project_paths(&ws).unwrap();
        store.ensure_project_dirs(&project).unwrap();

        let b1 = store
            .store_shared_bind(
                "hone_toy-jq",
                "jq",
                "digest-v1",
                &src_v1,
                &make_layer_toml("1.7", None),
            )
            .unwrap();
        let _b2 = store
            .store_shared_bind(
                "hone_toy-jq",
                "jq",
                "digest-v2",
                &src_v2,
                &make_layer_toml("1.7.1", None),
            )
            .unwrap();

        let prior = ProjectManifest {
            image: cnb::DEFAULT_BASE_IMAGE.to_string(),
            share_mode: ShareMode::Bind,
            workspace: ws.clone(),
            layers: vec![LaunchLayerMount {
                buildpack: "hone_toy-jq".to_string(),
                layer: "jq".to_string(),
                backing: b1.clone(),
            }],
        };

        let dp = Daypack::new(store, DummyRuntime);
        let by_layer = dp
            .collect_restore_candidates(&project, "hone_toy-jq", Some(&prior), ShareMode::Bind)
            .unwrap();
        let selected =
            select_best_candidate(&by_layer["jq"], &PlanToml::default(), "hone/toy-jq").unwrap();
        assert_eq!(
            selected.backing, b1,
            "with empty plan.toml, project's own prior manifest version must win"
        );
    }

    #[test]
    fn select_best_candidate_ignores_other_buildpacks_plan_entries() {
        let c1 = RestoreCandidate {
            layer_toml: make_layer_toml("1.7", None),
            backing: LayerBacking::Local {
                path: PathBuf::from("/v1"),
            },
            sbom_dir: None,
        };
        let c2 = RestoreCandidate {
            layer_toml: make_layer_toml("1.7.1", None),
            backing: LayerBacking::Local {
                path: PathBuf::from("/v2"),
            },
            sbom_dir: None,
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

        let candidates = [c1.clone(), c2];
        let selected = select_best_candidate(&candidates, &plan, "hone/toy-jq").unwrap();
        assert_eq!(
            selected.backing, c1.backing,
            "unrelated buildpack plan metadata must not override candidate order"
        );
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

        // Export 1: builds shared Bind layer + saves SBOM & project metadata.
        let ctx1 = ExportContext {
            project: &project,
            share_mode: ShareMode::Bind,
            restored_candidates: &BTreeMap::new(),
        };
        let (m1, _) = dp
            .phase_export(&ctx1, &ws, cnb::DEFAULT_BASE_IMAGE, &group)
            .unwrap();

        // Restore before Build 2: scratch + scratch.sbom removed; jq.toml + jq.sbom restored.
        let restored = dp
            .phase_restore(
                &project,
                &group,
                &PlanToml::default(),
                Some(&m1),
                ShareMode::Bind,
            )
            .unwrap();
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
            restored_candidates: &restored,
        };
        let (m2, reports2) = dp
            .phase_export(&ctx2, &ws, cnb::DEFAULT_BASE_IMAGE, &group)
            .unwrap();
        assert_eq!(reports2[0].outcome, LayerOutcome::Reused);

        // Restore before Build 3: must surface updated note="v2" and SBOM "v2"!
        let _ = dp
            .phase_restore(
                &project,
                &group,
                &PlanToml::default(),
                Some(&m2),
                ShareMode::Bind,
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
}
