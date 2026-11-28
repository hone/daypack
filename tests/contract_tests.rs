use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use daypack::cnb::{
    self, AnalyzedToml, BuildpackRef, CliBuildOverrides, GroupToml, LayerToml, OrderToml, PlanToml,
    ProjectDescriptor, ResolvedBuildConfig,
};
use daypack::{
    BuildOptions, BuildReport, ContainerOutput, ContainerRuntime, ContainerSpec, ContainerStdio,
    Daypack, DaypackError, InspectReport, LayerBacking, LayerOutcome, LayerReport, MountKind,
    PhaseTimings, PodmanRuntime, ProjectManifest, ShareMode, Store,
};

// ---------------------------------------------------------------------------
// Test harness utilities (RAII temp dirs + in-process FakeRuntime)
// ---------------------------------------------------------------------------

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("daypack-contract-{prefix}-{pid}-{id}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_fixture_buildpack(dir: &Path, id: &str, version: &str) {
    fs::create_dir_all(dir.join("bin")).expect("create fixture bin dir");
    let toml = format!(
        "api = \"0.12\"\n\n[buildpack]\nid = \"{id}\"\nversion = \"{version}\"\nname = \"Test BP\"\n"
    );
    fs::write(dir.join("buildpack.toml"), toml).expect("write buildpack.toml");
}

#[derive(Debug, Clone, Default)]
struct BuilderEntrySnapshot {
    entries: BTreeSet<String>,
    layer_tomls: BTreeMap<String, LayerToml>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FakeScenario {
    ToyJq,
    MultiLayerTypes,
}

#[derive(Debug, Default)]
struct FakeState {
    run_specs: Vec<ContainerSpec>,
    built_images: Vec<(PathBuf, String)>,
    existing_images: BTreeSet<String>,
    detect_saw_order_toml: Vec<bool>,
    detect_saw_analyzed_toml: Vec<Option<AnalyzedToml>>,
    builder_snapshots: Vec<BuilderEntrySnapshot>,
    launch_exit_code: i32,
}

#[derive(Clone)]
struct FakeRuntime {
    scenario: FakeScenario,
    state: Arc<Mutex<FakeState>>,
}

impl FakeRuntime {
    fn new(scenario: FakeScenario) -> Self {
        Self {
            scenario,
            state: Arc::new(Mutex::new(FakeState::default())),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().expect("lock fake runtime state")
    }

    fn clear_run_specs(&self) {
        self.state().run_specs.clear();
    }

    fn set_launch_exit_code(&self, code: i32) {
        self.state().launch_exit_code = code;
    }

    fn find_bind_mount(spec: &ContainerSpec, dst: &str) -> Option<PathBuf> {
        spec.mounts.iter().find_map(|m| {
            if m.destination == Path::new(dst) {
                match &m.kind {
                    MountKind::Bind { source } => Some(source.clone()),
                    MountKind::Image { .. } => None,
                }
            } else {
                None
            }
        })
    }

    fn simulate_detect(&self, spec: &ContainerSpec) {
        let layers_dir = Self::find_bind_mount(spec, "/layers").expect("detect must mount /layers");
        let workspace_dir =
            Self::find_bind_mount(spec, "/workspace").expect("detect must mount /workspace");

        let order_exists = layers_dir.join("order.toml").exists();
        let analyzed = fs::read_to_string(layers_dir.join("analyzed.toml"))
            .ok()
            .and_then(|raw| toml::from_str::<AnalyzedToml>(&raw).ok());

        {
            let mut st = self.state();
            st.detect_saw_order_toml.push(order_exists);
            st.detect_saw_analyzed_toml.push(analyzed);
        }

        match self.scenario {
            FakeScenario::ToyJq => {
                let version = fs::read_to_string(workspace_dir.join(".jq-version"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "1.7.1".to_string());

                let group_toml =
                    "[[group]]\nid = \"hone/toy-jq\"\nversion = \"0.1.0\"\napi = \"0.12\"\n";
                let plan_toml = format!(
                    "[[entries]]\nname = \"jq\"\n\n[entries.metadata]\nversion = \"{version}\"\n"
                );
                fs::write(layers_dir.join("group.toml"), group_toml).expect("write group.toml");
                fs::write(layers_dir.join("plan.toml"), plan_toml).expect("write plan.toml");
            }
            FakeScenario::MultiLayerTypes => {
                let group_toml =
                    "[[group]]\nid = \"hone/multi\"\nversion = \"0.1.0\"\napi = \"0.12\"\n";
                let plan_toml = "[[entries]]\nname = \"multi\"\n";
                fs::write(layers_dir.join("group.toml"), group_toml).expect("write group.toml");
                fs::write(layers_dir.join("plan.toml"), plan_toml).expect("write plan.toml");
            }
        }
    }

    fn simulate_build(&self, spec: &ContainerSpec) {
        let layers_dir = Self::find_bind_mount(spec, "/layers").expect("build must mount /layers");
        let workspace_dir =
            Self::find_bind_mount(spec, "/workspace").expect("build must mount /workspace");

        let bp_id = match self.scenario {
            FakeScenario::ToyJq => "hone/toy-jq",
            FakeScenario::MultiLayerTypes => "hone/multi",
        };
        let bp_dir = layers_dir.join(bp_id.replace('/', "_"));
        fs::create_dir_all(&bp_dir).expect("create bp layers dir");

        // Snapshot bp_dir BEFORE buildpack runs (exact state produced by `restore`).
        let mut snap = BuilderEntrySnapshot::default();
        if let Ok(read_dir) = fs::read_dir(&bp_dir) {
            for entry in read_dir.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                snap.entries.insert(name.clone());
                if name.ends_with(".toml") && name != "store.toml" {
                    let raw = fs::read_to_string(entry.path()).expect("read layer toml");
                    let parsed: LayerToml = toml::from_str(&raw).expect("parse layer toml");
                    snap.layer_tomls.insert(name, parsed);
                }
            }
        }
        self.state().builder_snapshots.push(snap.clone());

        match self.scenario {
            FakeScenario::ToyJq => {
                let requested = fs::read_to_string(workspace_dir.join(".jq-version"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "1.7.1".to_string());

                let existing_ver = snap
                    .layer_tomls
                    .get("jq.toml")
                    .and_then(|l| l.metadata.get("version"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);

                let jq_toml_content = format!(
                    "[types]\nlaunch = true\ncache = false\n\n[metadata]\nversion = \"{requested}\"\ndaypack_share = true\n"
                );
                fs::write(bp_dir.join("jq.toml"), jq_toml_content).expect("write jq.toml");

                if existing_ver.as_deref() != Some(requested.as_str()) {
                    // Cache miss / version bump: create jq/bin/jq freely.
                    let bin_dir = bp_dir.join("jq").join("bin");
                    fs::create_dir_all(&bin_dir).expect("create jq/bin");
                    fs::write(
                        bin_dir.join("jq"),
                        format!("#!/bin/sh\necho jq-{requested}\n"),
                    )
                    .expect("write fake jq");
                }
                // On hit: intentionally do NOT create jq/ (spec/buildpack.md:319).
            }
            FakeScenario::MultiLayerTypes => {
                let is_second_build = snap.entries.contains("store.toml");
                if !is_second_build {
                    // 1. build=true, cache=true, launch=false
                    fs::create_dir_all(bp_dir.join("cached-build")).unwrap();
                    fs::write(bp_dir.join("cached-build/data.txt"), "build-cache-v1").unwrap();
                    fs::write(
                        bp_dir.join("cached-build.toml"),
                        "[types]\nbuild = true\ncache = true\nlaunch = false\n\n[metadata]\ntag = \"cb\"\n",
                    )
                    .unwrap();

                    // 2. build=false, cache=true, launch=true
                    fs::create_dir_all(bp_dir.join("cached-launch/bin")).unwrap();
                    fs::write(bp_dir.join("cached-launch/bin/tool"), "cl-v1").unwrap();
                    fs::write(
                        bp_dir.join("cached-launch.toml"),
                        "[types]\nbuild = false\ncache = true\nlaunch = true\n\n[metadata]\ntag = \"cl\"\n",
                    )
                    .unwrap();

                    // 3. build=true, cache=false, launch=false
                    fs::create_dir_all(bp_dir.join("ephemeral-build")).unwrap();
                    fs::write(bp_dir.join("ephemeral-build/tmp"), "ephemeral").unwrap();
                    fs::write(
                        bp_dir.join("ephemeral-build.toml"),
                        "[types]\nbuild = true\ncache = false\nlaunch = false\n",
                    )
                    .unwrap();

                    // 4. *.ignore (lifecycle renames all-false layers to <name>.ignore)
                    fs::create_dir_all(bp_dir.join("ignored.ignore")).unwrap();
                    fs::write(bp_dir.join("ignored.ignore/junk"), "ignore-me").unwrap();

                    // 5. build=false, cache=false, launch=true (local, NOT daypack_share)
                    fs::create_dir_all(bp_dir.join("local-launch/bin")).unwrap();
                    fs::write(bp_dir.join("local-launch/bin/local-tool"), "ll-v1").unwrap();
                    fs::write(
                        bp_dir.join("local-launch.toml"),
                        "[types]\nbuild = false\ncache = false\nlaunch = true\n\n[metadata]\nversion = \"1.0\"\n",
                    )
                    .unwrap();

                    // 6. Persistent buildpack store.toml
                    fs::write(bp_dir.join("store.toml"), "[metadata]\nseen = true\n").unwrap();
                } else {
                    // Second build: re-declare types; reuse local-launch without recreating its dir.
                    fs::write(
                        bp_dir.join("cached-build.toml"),
                        "[types]\nbuild = true\ncache = true\nlaunch = false\n\n[metadata]\ntag = \"cb\"\n",
                    )
                    .unwrap();
                    fs::write(
                        bp_dir.join("cached-launch.toml"),
                        "[types]\nbuild = false\ncache = true\nlaunch = true\n\n[metadata]\ntag = \"cl\"\n",
                    )
                    .unwrap();
                    fs::write(
                        bp_dir.join("local-launch.toml"),
                        "[types]\nbuild = false\ncache = false\nlaunch = true\n\n[metadata]\nversion = \"1.0\"\n",
                    )
                    .unwrap();
                }
            }
        }

        // Write standard /layers/config/metadata.toml as lifecycle builder does.
        let config_dir = layers_dir.join("config");
        fs::create_dir_all(&config_dir).expect("create config dir");
        let meta =
            format!("[[buildpacks]]\nid = \"{bp_id}\"\nversion = \"0.1.0\"\napi = \"0.12\"\n");
        fs::write(config_dir.join("metadata.toml"), meta).expect("write config/metadata.toml");
    }
}

impl ContainerRuntime for FakeRuntime {
    fn run(&self, spec: &ContainerSpec) -> daypack::Result<ContainerOutput> {
        self.state().run_specs.push(spec.clone());

        match spec.entrypoint.as_deref() {
            Some("/cnb/lifecycle/detector") => {
                self.simulate_detect(spec);
                Ok(ContainerOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            Some("/cnb/lifecycle/builder") => {
                self.simulate_build(spec);
                Ok(ContainerOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            Some("/cnb/lifecycle/launcher") => {
                let exit_code = self.state().launch_exit_code;
                Ok(ContainerOutput {
                    exit_code,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            other => Err(DaypackError::ContainerFailed {
                command: format!("unexpected entrypoint {other:?}"),
                exit_code: Some(127),
                stderr: "unknown entrypoint in FakeRuntime".to_string(),
            }),
        }
    }

    fn build_layer_image(&self, layer_dir: &Path, image_ref: &str) -> daypack::Result<()> {
        let mut st = self.state();
        st.built_images
            .push((layer_dir.to_path_buf(), image_ref.to_string()));
        st.existing_images.insert(image_ref.to_string());
        Ok(())
    }

    fn image_exists(&self, image_ref: &str) -> daypack::Result<bool> {
        Ok(self.state().existing_images.contains(image_ref))
    }
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

// ---------------------------------------------------------------------------
// INV-1: Send + Sync & Typed Error Propagation
// ---------------------------------------------------------------------------

// Checks INV-1: Public types are Send + Sync + 'static; invalid TOML and missing buildpack dirs return typed DaypackError without panicking.
#[test]
fn test_inv1_send_sync_and_typed_errors() {
    assert_send_sync_static::<DaypackError>();
    assert_send_sync_static::<PodmanRuntime>();
    assert_send_sync_static::<Store>();
    assert_send_sync_static::<Daypack<PodmanRuntime>>();
    assert_send_sync_static::<BuildOptions>();
    assert_send_sync_static::<BuildReport>();
    assert_send_sync_static::<LayerReport>();
    assert_send_sync_static::<PhaseTimings>();
    assert_send_sync_static::<ProjectManifest>();
    assert_send_sync_static::<InspectReport>();
    assert_send_sync_static::<ShareMode>();
    assert_send_sync_static::<ContainerSpec>();
    assert_send_sync_static::<ContainerStdio>();
    assert_send_sync_static::<ResolvedBuildConfig>();
    assert_send_sync_static::<LayerToml>();
    assert_send_sync_static::<PlanToml>();
    assert_eq!(ShareMode::default(), ShareMode::Bind);

    let ws = TempDir::new("inv1-bad-toml");
    fs::write(ws.path().join("project.toml"), "[[[ not valid toml").unwrap();
    let err = cnb::load_project_descriptor(ws.path()).unwrap_err();
    assert!(
        matches!(err, DaypackError::Toml { .. }),
        "expected Toml error, got {err:?}"
    );

    let missing_bp = ws.path().join("does-not-exist");
    let err = cnb::load_buildpack_descriptor(&missing_bp).unwrap_err();
    assert!(
        matches!(err, DaypackError::Io { .. }),
        "expected Io error, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// INV-2: Standard CNB / `pack` Configuration Precedence
// ---------------------------------------------------------------------------

// Checks INV-2: Build config strictly follows CLI > project.toml > default_builder and omits <layers>/order.toml when no buildpacks are overridden.
#[test]
fn test_inv2_cnb_config_precedence() {
    let ws = TempDir::new("inv2-ws");
    let data = TempDir::new("inv2-data");
    let bp_proj = TempDir::new("inv2-bp-proj");
    let bp_cli = TempDir::new("inv2-bp-cli");
    write_fixture_buildpack(bp_proj.path(), "hone/from-project", "0.1.0");
    write_fixture_buildpack(bp_cli.path(), "hone/from-cli", "0.2.0");

    // Case A: Neither CLI -b nor project.toml group -> buildpacks is None, builder defaults, no order.toml written.
    let resolved_default = cnb::resolve_build_config(
        ws.path(),
        &CliBuildOverrides::default(),
        None,
        "localhost/custom-builder:latest",
    )
    .expect("resolve default config");
    assert_eq!(resolved_default.image, "localhost/custom-builder:latest");
    assert_eq!(resolved_default.buildpacks, None);
    assert!(resolved_default.env.is_empty());

    let rt = FakeRuntime::new(FakeScenario::ToyJq);
    let daypack = Daypack::with_default_builder(
        Store::new(data.path()),
        rt.clone(),
        "localhost/custom-builder:latest",
    );
    daypack
        .build(&BuildOptions {
            workspace: ws.path().to_path_buf(),
            overrides: CliBuildOverrides::default(),
            share_mode: ShareMode::Off,
            quiet: true,
        })
        .expect("build with builder default order");
    assert_eq!(
        rt.state().detect_saw_order_toml,
        vec![false],
        "detector must not receive <layers>/order.toml when no buildpacks are overridden"
    );

    // Case B: project.toml populated + CLI overrides -> CLI wins on image, buildpacks, and colliding env keys.
    let project_toml = format!(
        r#"
[io.buildpacks]
builder = "localhost/project-builder:1"

[[io.buildpacks.group]]
uri = "{}"

[[io.buildpacks.build.env]]
name = "FOO"
value = "from-project"

[[io.buildpacks.build.env]]
name = "BAR"
value = "from-project"
"#,
        bp_proj.path().display()
    );
    fs::write(ws.path().join("project.toml"), project_toml).unwrap();
    let desc: ProjectDescriptor = cnb::load_project_descriptor(ws.path())
        .expect("parse project.toml")
        .expect("project.toml present");

    // With empty CLI, project.toml wins over default_builder.
    let from_project = cnb::resolve_build_config(
        ws.path(),
        &CliBuildOverrides::default(),
        Some(&desc),
        "localhost/default-builder:1",
    )
    .expect("resolve from project.toml");
    assert_eq!(from_project.image, "localhost/project-builder:1");
    assert_eq!(
        from_project.env.get("FOO").map(String::as_str),
        Some("from-project")
    );
    assert_eq!(
        from_project.env.get("BAR").map(String::as_str),
        Some("from-project")
    );
    assert!(matches!(
        from_project.buildpacks.as_deref(),
        Some([BuildpackRef::LocalDir { id, .. }]) if id == "hone/from-project"
    ));

    // With CLI overrides, CLI wins over project.toml while preserving non-colliding project env.
    let mut cli_env = BTreeMap::new();
    cli_env.insert("FOO".to_string(), "from-cli".to_string());
    let from_cli = cnb::resolve_build_config(
        ws.path(),
        &CliBuildOverrides {
            builder: Some("localhost/cli-builder:2".to_string()),
            buildpacks: vec![bp_cli.path().display().to_string()],
            env: cli_env,
        },
        Some(&desc),
        "localhost/default-builder:1",
    )
    .expect("resolve from CLI overrides");
    assert_eq!(from_cli.image, "localhost/cli-builder:2");
    assert_eq!(
        from_cli.env.get("FOO").map(String::as_str),
        Some("from-cli")
    );
    assert_eq!(
        from_cli.env.get("BAR").map(String::as_str),
        Some("from-project")
    );
    assert!(matches!(
        from_cli.buildpacks.as_deref(),
        Some([BuildpackRef::LocalDir { id, .. }]) if id == "hone/from-cli"
    ));
}

// ---------------------------------------------------------------------------
// INV-3: Strict 6-Phase Ordering & Pure CNB Spec Files
// ---------------------------------------------------------------------------

// Checks INV-3: build runs analyze -> detect -> restore -> build -> export in order with CNB_EXEC_ENV=development, CNB_PLATFORM_API=0.15, valid analyzed.toml, and pure CNB spec files.
#[test]
fn test_inv3_six_phase_ordering_and_pure_cnb_spec() {
    let ws = TempDir::new("inv3-ws");
    let data = TempDir::new("inv3-data");
    let bp = TempDir::new("inv3-bp");
    write_fixture_buildpack(bp.path(), "hone/toy-jq", "0.1.0");

    let rt = FakeRuntime::new(FakeScenario::ToyJq);
    let store = Store::new(data.path());
    let daypack = Daypack::new(store.clone(), rt.clone());

    let report = daypack
        .build(&BuildOptions {
            workspace: ws.path().to_path_buf(),
            overrides: CliBuildOverrides {
                buildpacks: vec![bp.path().display().to_string()],
                ..Default::default()
            },
            share_mode: ShareMode::Bind,
            quiet: true,
        })
        .expect("build succeeds");

    let st = rt.state();
    let entrypoints: Vec<Option<&str>> = st
        .run_specs
        .iter()
        .map(|s| s.entrypoint.as_deref())
        .collect();
    assert_eq!(
        entrypoints,
        vec![
            Some("/cnb/lifecycle/detector"),
            Some("/cnb/lifecycle/builder"),
        ],
        "build must run detector before builder"
    );

    // analyze must have written valid analyzed.toml BEFORE detect ran, omitting distro
    // so unmodified lifecycle infers distro from the actual builder image's /etc/os-release.
    let analyzed = st
        .detect_saw_analyzed_toml
        .first()
        .and_then(|a| a.as_ref())
        .expect("analyzed.toml must exist before detect");
    assert_eq!(analyzed.run_image.target.os, "linux");
    assert!(!analyzed.run_image.target.arch.is_empty());
    assert!(analyzed.run_image.target.distro.is_none());
    assert_eq!(st.detect_saw_order_toml, vec![true]);

    for spec in &st.run_specs {
        assert_eq!(
            spec.env.get("CNB_EXEC_ENV").map(String::as_str),
            Some("development")
        );
        assert_eq!(
            spec.env.get("CNB_PLATFORM_API").map(String::as_str),
            Some("0.15")
        );
    }

    // Verify pure CNB spec files on disk (parse cleanly into strict CNB structs).
    let project = store.project_paths(ws.path()).expect("project paths");
    let order: OrderToml =
        toml::from_str(&fs::read_to_string(project.layers_dir.join("order.toml")).unwrap())
            .expect("valid order.toml");
    assert_eq!(order.order.len(), 1);
    assert_eq!(order.order[0].group[0].id, "hone/toy-jq");

    let group: GroupToml =
        toml::from_str(&fs::read_to_string(project.layers_dir.join("group.toml")).unwrap())
            .expect("valid group.toml");
    assert_eq!(group.group[0].id, "hone/toy-jq");

    let plan: PlanToml =
        toml::from_str(&fs::read_to_string(project.layers_dir.join("plan.toml")).unwrap())
            .expect("valid plan.toml");
    assert_eq!(plan.entries[0].name, "jq");
    assert_eq!(report.manifest.layers.len(), 1);
}

// ---------------------------------------------------------------------------
// INV-4: Zero-EROFS & Shared Layer Immutability
// ---------------------------------------------------------------------------

// Checks INV-4: build never mounts shared/ or RO layer images; restore seeds <layer>.toml without [types] only; version bump writes freely under a new digest without mutating prior digest; launch mounts shared layers read_only.
#[test]
fn test_inv4_zero_erofs_and_shared_layer_immutability() {
    let ws = TempDir::new("inv4-ws");
    let data = TempDir::new("inv4-data");
    let bp = TempDir::new("inv4-bp");
    write_fixture_buildpack(bp.path(), "hone/toy-jq", "0.1.0");
    fs::write(ws.path().join(".jq-version"), "1.7\n").unwrap();

    let rt = FakeRuntime::new(FakeScenario::ToyJq);
    let daypack = Daypack::new(Store::new(data.path()), rt.clone());
    let opts = BuildOptions {
        workspace: ws.path().to_path_buf(),
        overrides: CliBuildOverrides {
            buildpacks: vec![bp.path().display().to_string()],
            ..Default::default()
        },
        share_mode: ShareMode::Bind,
        quiet: true,
    };

    // Build 1: jq 1.7
    let r1 = daypack.build(&opts).expect("build v1.7");
    let (digest_v1, path_v1) = match &r1.layers[0].backing {
        LayerBacking::Bind { digest, path } => (digest.clone(), path.clone()),
        other => panic!("expected Bind backing, got {other:?}"),
    };
    let v1_bin = fs::read_to_string(path_v1.join("bin/jq")).expect("read shared v1.7 binary");
    assert!(v1_bin.contains("jq-1.7"));

    // Bump version to 1.7.1 and rebuild.
    fs::write(ws.path().join(".jq-version"), "1.7.1\n").unwrap();
    let r2 = daypack.build(&opts).expect("build v1.7.1");
    assert_eq!(r2.layers[0].outcome, LayerOutcome::Built);

    let (digest_v2, path_v2) = match &r2.layers[0].backing {
        LayerBacking::Bind { digest, path } => (digest.clone(), path.clone()),
        other => panic!("expected Bind backing, got {other:?}"),
    };
    assert_ne!(
        digest_v1, digest_v2,
        "new version must produce a new digest"
    );
    assert_eq!(
        fs::read_to_string(path_v1.join("bin/jq")).unwrap(),
        v1_bin,
        "prior shared digest must remain immutable"
    );
    assert!(
        fs::read_to_string(path_v2.join("bin/jq"))
            .unwrap()
            .contains("jq-1.7.1")
    );

    // Check what builder saw during Build 2.
    {
        let st = rt.state();
        let shared_root = data.path().join("shared");
        for spec in &st.run_specs {
            for mount in &spec.mounts {
                match &mount.kind {
                    MountKind::Bind { source } => {
                        assert!(
                            !source.starts_with(&shared_root),
                            "build/detect must NEVER mount shared/: {source:?}"
                        );
                    }
                    MountKind::Image { reference } => {
                        panic!("build/detect must NEVER mount OCI layer image: {reference}");
                    }
                }
            }
        }

        let snap_v2 = &st.builder_snapshots[1];
        assert!(
            !snap_v2.entries.contains("jq"),
            "restore must NOT leave jq/ dir on disk before builder"
        );
        let restored_toml = snap_v2
            .layer_tomls
            .get("jq.toml")
            .expect("restore must seed jq.toml");
        assert!(
            restored_toml.types.is_none(),
            "restore must strip [types] per spec/buildpack.md:314"
        );
        assert_eq!(
            restored_toml
                .metadata
                .get("version")
                .and_then(|v| v.as_str()),
            Some("1.7")
        );
    }

    // Launch must mount the shared layer strictly read-only.
    rt.clear_run_specs();
    daypack
        .exec(
            ws.path(),
            &["jq".to_string(), "--version".to_string()],
            ContainerStdio::Capture,
        )
        .expect("exec succeeds");
    let st = rt.state();
    let launch_spec = st.run_specs.last().expect("launcher spec recorded");
    let jq_mount = launch_spec
        .mounts
        .iter()
        .find(|m| m.destination == Path::new("/layers/hone_toy-jq/jq"))
        .expect("shared jq layer mounted in launch");
    assert!(jq_mount.read_only, "shared layer mount must be read_only");
    assert_eq!(jq_mount.kind, MountKind::Bind { source: path_v2 });
}

// ---------------------------------------------------------------------------
// INV-5: Cross-Project Reuse & Share-Mode Soundness
// ---------------------------------------------------------------------------

// Checks INV-5: Project 2 reuses Project 1's shared layer with zero rebuild/re-export in Bind and Image modes; switching ShareMode never leaves an unbacked <layer>.toml behind.
#[test]
fn test_inv5_cross_project_reuse_and_share_mode_switching() {
    let repo_a = TempDir::new("inv5-repo-a");
    let repo_b = TempDir::new("inv5-repo-b");
    let data = TempDir::new("inv5-data");
    let bp = TempDir::new("inv5-bp");
    write_fixture_buildpack(bp.path(), "hone/toy-jq", "0.1.0");
    fs::write(repo_a.path().join(".jq-version"), "1.7.1\n").unwrap();
    fs::write(repo_b.path().join(".jq-version"), "1.7.1\n").unwrap();

    let rt = FakeRuntime::new(FakeScenario::ToyJq);
    let daypack = Daypack::new(Store::new(data.path()), rt.clone());
    let make_opts = |ws: &Path, share_mode: ShareMode| BuildOptions {
        workspace: ws.to_path_buf(),
        overrides: CliBuildOverrides {
            buildpacks: vec![bp.path().display().to_string()],
            ..Default::default()
        },
        share_mode,
        quiet: true,
    };

    // Part A: Bind mode cross-project reuse.
    let a_bind = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Bind))
        .unwrap();
    assert_eq!(a_bind.layers[0].outcome, LayerOutcome::Built);

    let b_bind = daypack
        .build(&make_opts(repo_b.path(), ShareMode::Bind))
        .unwrap();
    assert_eq!(
        b_bind.layers[0].outcome,
        LayerOutcome::Reused,
        "Repo B must reuse Repo A's shared Bind layer"
    );
    assert_eq!(b_bind.layers[0].backing, a_bind.layers[0].backing);

    // Part B: Image mode cross-project reuse (exactly 1 build_layer_image call across both repos).
    let a_img = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Image))
        .unwrap();
    assert_eq!(a_img.layers[0].outcome, LayerOutcome::Built);
    assert!(matches!(
        a_img.layers[0].backing,
        LayerBacking::Image { .. }
    ));
    assert_eq!(rt.state().built_images.len(), 1);

    let b_img = daypack
        .build(&make_opts(repo_b.path(), ShareMode::Image))
        .unwrap();
    assert_eq!(
        b_img.layers[0].outcome,
        LayerOutcome::Reused,
        "Repo B must reuse Repo A's shared OCI Image layer"
    );
    assert_eq!(b_img.layers[0].backing, a_img.layers[0].backing);
    assert_eq!(
        rt.state().built_images.len(),
        1,
        "cross-project reuse must not rebuild the OCI layer image"
    );

    // Part C: Switching Repo A from Image -> Off must rebuild locally, never reusing an unbacked image toml.
    let a_off = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Off))
        .unwrap();
    assert_eq!(a_off.layers[0].outcome, LayerOutcome::Built);
    match &a_off.layers[0].backing {
        LayerBacking::Local { path } => {
            assert!(
                path.join("bin/jq").exists(),
                "local backing must have real files on disk after switching Image -> Off"
            );
        }
        other => panic!("expected Local backing in Off mode, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// INV-6: Exact 8-Row CNB Layer Types Restoration & Launch Hygiene
// ---------------------------------------------------------------------------

// Checks INV-6: restore preserves cache=true (stripping [types]) and store.toml, removes *.ignore and other cache=false layers; export records only launch=true; launch mounts only config/metadata.toml + manifest.layers.
#[test]
fn test_inv6_eight_row_layer_types_and_launch_hygiene() {
    let ws = TempDir::new("inv6-ws");
    let data = TempDir::new("inv6-data");
    let bp = TempDir::new("inv6-bp");
    write_fixture_buildpack(bp.path(), "hone/multi", "0.1.0");

    let rt = FakeRuntime::new(FakeScenario::MultiLayerTypes);
    let store = Store::new(data.path());
    let daypack = Daypack::new(store.clone(), rt.clone());
    let opts = BuildOptions {
        workspace: ws.path().to_path_buf(),
        overrides: CliBuildOverrides {
            buildpacks: vec![bp.path().display().to_string()],
            ..Default::default()
        },
        share_mode: ShareMode::Bind,
        quiet: true,
    };

    // Build 1
    let r1 = daypack.build(&opts).expect("build 1");
    let launch_names: BTreeSet<&str> = r1
        .manifest
        .layers
        .iter()
        .map(|m| m.layer.as_str())
        .collect();
    assert_eq!(
        launch_names,
        BTreeSet::from(["cached-launch", "local-launch"]),
        "manifest must contain ONLY launch=true layers"
    );

    // Verify launch mounts ONLY config/metadata.toml + active launch layers (never wholesale /layers).
    rt.clear_run_specs();
    daypack
        .exec(ws.path(), &["true".to_string()], ContainerStdio::Capture)
        .expect("exec");
    {
        let st = rt.state();
        let launch_spec = st.run_specs.last().unwrap();
        let project = store.project_paths(ws.path()).unwrap();

        assert!(
            !launch_spec
                .mounts
                .iter()
                .any(|m| m.destination == Path::new("/layers")),
            "launch must NOT mount projects/<hash>/layers wholesale at /layers"
        );
        assert!(
            launch_spec.mounts.iter().any(|m| {
                m.destination == Path::new("/layers/config/metadata.toml")
                    && m.read_only
                    && m.kind
                        == MountKind::Bind {
                            source: project.layers_dir.join("config/metadata.toml"),
                        }
            }),
            "launch must mount config/metadata.toml RO"
        );
        assert!(
            launch_spec
                .mounts
                .iter()
                .any(|m| m.destination == Path::new("/layers/hone_multi/cached-launch"))
        );
        assert!(
            launch_spec
                .mounts
                .iter()
                .any(|m| m.destination == Path::new("/layers/hone_multi/local-launch"))
        );
        assert!(
            !launch_spec
                .mounts
                .iter()
                .any(|m| m.destination == Path::new("/layers/hone_multi/cached-build"))
        );
    }

    // Build 2: inspect exact state restore handed to builder.
    let r2 = daypack.build(&opts).expect("build 2");
    let snap2 = rt.state().builder_snapshots[1].clone();

    assert!(
        snap2.entries.contains("store.toml"),
        "store.toml must be preserved"
    );
    assert!(
        snap2.entries.contains("cached-build"),
        "cache=true dir must stay"
    );
    assert!(
        snap2.entries.contains("cached-launch"),
        "cache=true dir must stay"
    );
    assert!(
        snap2.layer_tomls["cached-build.toml"].types.is_none(),
        "[types] must be stripped on cache=true layer"
    );
    assert!(
        snap2.layer_tomls["cached-launch.toml"].types.is_none(),
        "[types] must be stripped on cache=true layer"
    );
    assert!(
        !snap2.entries.contains("ephemeral-build"),
        "cache=false build dir must be removed"
    );
    assert!(
        !snap2.entries.contains("ephemeral-build.toml"),
        "cache=false build toml must be removed"
    );
    assert!(
        !snap2.entries.contains("ignored.ignore"),
        "*.ignore dir must be removed"
    );
    assert!(
        !snap2.entries.contains("local-launch"),
        "build=false,cache=false,launch=true dir must NOT exist before builder"
    );
    assert!(
        snap2.layer_tomls["local-launch.toml"].types.is_none(),
        "local-launch.toml must be restored with [types] stripped"
    );

    let local_report = r2
        .layers
        .iter()
        .find(|l| l.layer == "local-launch")
        .expect("local-launch in build 2 report");
    assert_eq!(
        local_report.outcome,
        LayerOutcome::Reused,
        "local launch=true,cache=false layer must reuse projects/<hash>/exported/ on warm rebuild"
    );
}

// ---------------------------------------------------------------------------
// INV-7: Workspace Isolation & Non-Destructive Clean
// ---------------------------------------------------------------------------

// Checks INV-7: No files are created inside /workspace; clean removes only project state (preserving home when include_home=false) and never touches /workspace or shared/.
#[test]
fn test_inv7_workspace_isolation_and_non_destructive_clean() {
    let ws = TempDir::new("inv7-ws");
    let data = TempDir::new("inv7-data");
    let bp = TempDir::new("inv7-bp");
    write_fixture_buildpack(bp.path(), "hone/toy-jq", "0.1.0");
    fs::write(ws.path().join(".jq-version"), "1.7.1\n").unwrap();
    fs::write(ws.path().join("README.md"), "user code\n").unwrap();

    let rt = FakeRuntime::new(FakeScenario::ToyJq);
    let store = Store::new(data.path());
    let daypack = Daypack::new(store.clone(), rt);

    let report = daypack
        .build(&BuildOptions {
            workspace: ws.path().to_path_buf(),
            overrides: CliBuildOverrides {
                buildpacks: vec![bp.path().display().to_string()],
                ..Default::default()
            },
            share_mode: ShareMode::Bind,
            quiet: true,
        })
        .expect("build succeeds");

    // Workspace must remain spotless.
    let ws_files: BTreeSet<String> = fs::read_dir(ws.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(
        ws_files,
        BTreeSet::from([".jq-version".to_string(), "README.md".to_string()])
    );

    let shared_path = match &report.layers[0].backing {
        LayerBacking::Bind { path, .. } => path.clone(),
        other => panic!("expected Bind backing, got {other:?}"),
    };

    let project = store.project_paths(ws.path()).unwrap();
    fs::write(project.home_dir.join(".bashrc"), "export MY_PROMPT=1\n").unwrap();

    // Clean without include_home: wipes manifest/layers/exported, keeps home/ and shared/ and /workspace.
    daypack.clean(ws.path(), false).expect("clean without home");
    assert!(!project.manifest_path.exists());
    assert!(!project.layers_dir.exists());
    assert!(
        project.home_dir.join(".bashrc").exists(),
        "home must be preserved when include_home=false"
    );
    assert!(
        shared_path.join("bin/jq").exists(),
        "shared/ must never be touched by clean"
    );
    assert!(
        ws.path().join("README.md").exists(),
        "/workspace must never be touched by clean"
    );

    // Clean with include_home: removes home/ too, still keeps shared/ and /workspace.
    daypack.clean(ws.path(), true).expect("clean with home");
    assert!(!project.root.exists());
    assert!(shared_path.join("bin/jq").exists());
    assert!(ws.path().join("README.md").exists());
}

// ---------------------------------------------------------------------------
// INV-8: Idempotent Launch & Read-Only Inspect
// ---------------------------------------------------------------------------

// Checks INV-8: shell/exec read manifest.toml directly without detect/build, return NotBuilt when unbuilt, invoke /cnb/lifecycle/launcher; inspect is read-only and reports project_dir, manifest, and buildpacks.
#[test]
fn test_inv8_idempotent_launch_and_readonly_inspect() {
    let ws = TempDir::new("inv8-ws");
    let data = TempDir::new("inv8-data");
    let bp = TempDir::new("inv8-bp");
    write_fixture_buildpack(bp.path(), "hone/toy-jq", "0.1.0");

    let rt = FakeRuntime::new(FakeScenario::ToyJq);
    let daypack = Daypack::new(Store::new(data.path()), rt.clone());

    // Unbuilt workspace must return NotBuilt on inspect, shell, and exec.
    assert!(matches!(
        daypack.inspect(ws.path()),
        Err(DaypackError::NotBuilt { .. })
    ));
    assert!(matches!(
        daypack.shell(ws.path()),
        Err(DaypackError::NotBuilt { .. })
    ));
    assert!(matches!(
        daypack.exec(ws.path(), &["jq".to_string()], ContainerStdio::Capture),
        Err(DaypackError::NotBuilt { .. })
    ));

    // Build once.
    let build_report = daypack
        .build(&BuildOptions {
            workspace: ws.path().to_path_buf(),
            overrides: CliBuildOverrides {
                buildpacks: vec![bp.path().display().to_string()],
                ..Default::default()
            },
            share_mode: ShareMode::Bind,
            quiet: true,
        })
        .expect("build succeeds");

    // Inspect must not invoke any container and must report buildpacks & manifest accurately.
    rt.clear_run_specs();
    let inspected = daypack.inspect(ws.path()).expect("inspect succeeds");
    assert!(
        rt.state().run_specs.is_empty(),
        "inspect must be read-only (zero container runs)"
    );
    assert_eq!(inspected.project_dir, build_report.project_dir);
    assert_eq!(inspected.manifest, build_report.manifest);
    assert_eq!(inspected.buildpacks.len(), 1);
    assert_eq!(inspected.buildpacks[0].id, "hone/toy-jq");

    // Exec & shell must invoke ONLY /cnb/lifecycle/launcher and propagate exit codes.
    rt.set_launch_exit_code(42);
    let code = daypack
        .exec(
            ws.path(),
            &["jq".to_string(), "--version".to_string()],
            ContainerStdio::Capture,
        )
        .expect("exec returns exit code");
    assert_eq!(code, 42);

    rt.set_launch_exit_code(0);
    let shell_code = daypack.shell(ws.path()).expect("shell returns exit code");
    assert_eq!(shell_code, 0);

    let st = rt.state();
    assert_eq!(st.run_specs.len(), 2);
    assert_eq!(
        st.run_specs[0].entrypoint.as_deref(),
        Some("/cnb/lifecycle/launcher")
    );
    assert_eq!(st.run_specs[0].stdio, ContainerStdio::Capture);
    assert_eq!(
        st.run_specs[1].entrypoint.as_deref(),
        Some("/cnb/lifecycle/launcher")
    );
    assert_eq!(st.run_specs[1].stdio, ContainerStdio::Interactive);
}
