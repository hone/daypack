use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use daypack::cnb::{
    self, AnalyzedLayersMetadata, AnalyzedToml, BuildpackRef, CliBuildOverrides, GroupToml,
    LayerToml, OrderToml, PlanToml, ProjectDescriptor, ResolvedBuildConfig,
};
use daypack::creator::{
    self, CONTAINER_CACHE_DIR, CONTAINER_DAYPACK_IMAGE_DIR, CONTAINER_DAYPACK_IMAGE_ENTRYPOINT,
    CONTAINER_DAYPACK_PATH, CreatorLiteOutcome, HYDRATION_EXIT_CODE, HydrationRequest,
    HydrationRequestEntry, SHARED_LAYERS_FILENAME, SharedLayerEntry, SharedLayersToml,
};
use daypack::{
    BuildOptions, BuildPhaseTimings, BuildReport, CacheIndex, CacheIndexEntry, CloneOutcome,
    ContainerOutput, ContainerRuntime, ContainerSpec, ContainerStdio, CreatorLiteOptions,
    CreatorMode, Daypack, DaypackError, InspectReport, LayerBacking, LayerOutcome, LayerReport,
    MountKind, PhaseTimings, PodmanRuntime, ProjectManifest, ResolvedCreator, ShareMode,
    SharedLayer, Store, normalize_image_ref,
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

fn write_fake_elf(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, b"\x7fELF\x02\x01\x01\x00fake-linux-elf").expect("write synthetic ELF");
    path
}

#[derive(Debug, Clone, Default)]
struct BuilderEntrySnapshot {
    entries: BTreeSet<String>,
    layer_tomls: BTreeMap<String, LayerToml>,
    sbom_contents: BTreeMap<String, String>,
    sbom_launch_exists: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FakeScenario {
    ToyJq,
    MultiLayerTypes,
    SharedCacheToolchain,
}

#[derive(Debug, Default)]
struct FakeState {
    run_specs: Vec<ContainerSpec>,
    built_images: Vec<(PathBuf, String)>,
    pulled_images: Vec<String>,
    existing_images: BTreeSet<String>,
    existing_images_calls: Vec<Vec<String>>,
    detect_saw_order_toml: Vec<bool>,
    detect_saw_analyzed_toml: Vec<Option<AnalyzedToml>>,
    cache_shared_layers_raw: Vec<Option<String>>,
    builder_snapshots: Vec<BuilderEntrySnapshot>,
    builder_reused_layers: Vec<BTreeSet<String>>,
    tamper_analyzed_sha: Option<String>,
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

    fn clear_existing_images_calls(&self) {
        self.state().existing_images_calls.clear();
    }

    fn clear_pulled_images(&self) {
        self.state().pulled_images.clear();
    }

    fn find_image_mount(spec: &ContainerSpec, dst: &str) -> Option<(String, bool)> {
        spec.mounts.iter().find_map(|m| {
            if m.destination == Path::new(dst) {
                match &m.kind {
                    MountKind::Image { reference } => Some((reference.clone(), m.read_only)),
                    MountKind::Bind { .. } => None,
                }
            } else {
                None
            }
        })
    }

    fn remove_stored_image(&self, image_ref: &str) {
        let mut st = self.state();
        st.existing_images.remove(image_ref);
        st.existing_images.remove(&format!("{image_ref}:latest"));
    }

    fn set_launch_exit_code(&self, code: i32) {
        self.state().launch_exit_code = code;
    }

    fn set_tamper_analyzed_sha(&self, forged_sha: Option<String>) {
        self.state().tamper_analyzed_sha = forged_sha;
    }

    fn find_bind_mount(spec: &ContainerSpec, dst: &str) -> Option<(PathBuf, bool)> {
        spec.mounts.iter().find_map(|m| {
            if m.destination == Path::new(dst) {
                match &m.kind {
                    MountKind::Bind { source } => Some((source.clone(), m.read_only)),
                    MountKind::Image { .. } => None,
                }
            } else {
                None
            }
        })
    }

    fn simulate_detect(&self, layers_dir: &Path, workspace_dir: &Path) {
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
            FakeScenario::SharedCacheToolchain => {
                let group_toml =
                    "[[group]]\nid = \"hone/mise\"\nversion = \"0.1.0\"\napi = \"0.12\"\n";
                let mut requires = Vec::new();

                if let Ok(mise_ver) = fs::read_to_string(workspace_dir.join(".mise-cli")) {
                    let mise_ver = mise_ver.trim().to_string();
                    requires.push(format!(
                        "[[entries.requires]]\nname = \"mise\"\n[entries.requires.metadata]\nmise_cli = \"{mise_ver}\"\n"
                    ));
                }
                if let Ok(rust_ver) = fs::read_to_string(workspace_dir.join(".rust-spec")) {
                    let rust_ver = rust_ver.trim().to_string();
                    let mut meta_lines = vec![format!("version = \"{rust_ver}\"")];
                    if let Ok(target) = fs::read_to_string(workspace_dir.join(".rust-target")) {
                        meta_lines.push(format!("target = \"{}\"", target.trim()));
                    }
                    if let Ok(comps) = fs::read_to_string(workspace_dir.join(".rust-components")) {
                        let list: Vec<String> = comps
                            .lines()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|s| format!("\"{s}\""))
                            .collect();
                        meta_lines.push(format!("components = [{}]", list.join(", ")));
                    }
                    requires.push(format!(
                        "[[entries.requires]]\nname = \"tool-rust\"\n[entries.requires.metadata]\n{}\n",
                        meta_lines.join("\n")
                    ));
                }
                if let Ok(py_ver) = fs::read_to_string(workspace_dir.join(".python-spec")) {
                    let py_ver = py_ver.trim().to_string();
                    requires.push(format!(
                        "[[entries.requires]]\nname = \"tool-python\"\n[entries.requires.metadata]\nversion = \"{py_ver}\"\n"
                    ));
                }

                let plan_toml = if requires.is_empty() {
                    String::new()
                } else {
                    format!(
                        "[[entries]]\n[[entries.providers]]\nid = \"hone/mise\"\nversion = \"0.1.0\"\n{}",
                        requires.join("\n")
                    )
                };
                fs::write(layers_dir.join("group.toml"), group_toml).expect("write group.toml");
                fs::write(layers_dir.join("plan.toml"), plan_toml).expect("write plan.toml");
            }
        }
    }

    fn simulate_build(&self, layers_dir: &Path, workspace_dir: &Path) {
        let bp_id = match self.scenario {
            FakeScenario::ToyJq => "hone/toy-jq",
            FakeScenario::MultiLayerTypes => "hone/multi",
            FakeScenario::SharedCacheToolchain => "hone/mise",
        };
        let bp_dir = layers_dir.join(bp_id.replace('/', "_"));
        fs::create_dir_all(&bp_dir).expect("create bp layers dir");

        // Snapshot bp_dir BEFORE buildpack runs (exact state produced by in-container `restore_layers`).
        let mut snap = BuilderEntrySnapshot {
            sbom_launch_exists: layers_dir.join("sbom/launch").exists(),
            ..Default::default()
        };
        if let Ok(read_dir) = fs::read_dir(&bp_dir) {
            for entry in read_dir.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                snap.entries.insert(name.clone());
                if name.ends_with(".toml") && name != "store.toml" {
                    let raw = fs::read_to_string(entry.path()).expect("read layer toml");
                    let parsed: LayerToml = toml::from_str(&raw).expect("parse layer toml");
                    snap.layer_tomls.insert(name, parsed);
                } else if name.contains(".sbom.") {
                    let raw = fs::read_to_string(entry.path()).expect("read layer sbom");
                    snap.sbom_contents.insert(name, raw);
                }
            }
        }
        let tamper_sha = {
            let mut st = self.state();
            st.builder_snapshots.push(snap.clone());
            st.tamper_analyzed_sha.clone()
        };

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

                // Simulate a malicious/buggy buildpack tampering with `/layers/analyzed.toml`.
                if let Some(forged_sha) = tamper_sha {
                    let analyzed_path = layers_dir.join("analyzed.toml");
                    let raw = fs::read_to_string(&analyzed_path).expect("read analyzed.toml");
                    let mut analyzed: AnalyzedToml =
                        toml::from_str(&raw).expect("parse analyzed.toml");
                    if let Some(meta) = analyzed.metadata.as_mut() {
                        for bp in &mut meta.buildpacks {
                            for layer in bp.layers.values_mut() {
                                layer.sha = forged_sha.clone();
                            }
                        }
                    }
                    let rendered = toml::to_string(&analyzed).expect("serialize tampered analyzed");
                    fs::write(&analyzed_path, rendered).expect("write tampered analyzed.toml");
                }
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

                    // 5. build=false, cache=false, launch=true (local, NOT daypack_share) + SBOM
                    fs::create_dir_all(bp_dir.join("local-launch/bin")).unwrap();
                    fs::write(bp_dir.join("local-launch/bin/local-tool"), "ll-v1").unwrap();
                    fs::write(
                        bp_dir.join("local-launch.toml"),
                        "[types]\nbuild = false\ncache = false\nlaunch = true\n\n[metadata]\nversion = \"1.0\"\n",
                    )
                    .unwrap();
                    fs::write(
                        bp_dir.join("local-launch.sbom.cdx.json"),
                        r#"{"bom":"local-v1"}"#,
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
            FakeScenario::SharedCacheToolchain => {
                use std::os::unix::fs::PermissionsExt;

                let mut reused = BTreeSet::new();

                // Optional `mise` CLI build-only shared cache layer (build=true, cache=true, launch=false).
                if let Ok(mise_ver) = fs::read_to_string(workspace_dir.join(".mise-cli")) {
                    let mise_ver = mise_ver.trim().to_string();
                    let bin_path = bp_dir.join("mise/bin/mise");
                    let existing_ver = snap
                        .layer_tomls
                        .get("mise.toml")
                        .and_then(|l| l.metadata.get("mise_cli"))
                        .and_then(toml::Value::as_str);
                    if existing_ver == Some(mise_ver.as_str()) && bin_path.is_file() {
                        reused.insert("mise".to_string());
                    } else {
                        let layer_dir = bp_dir.join("mise");
                        if layer_dir.exists() {
                            fs::remove_dir_all(&layer_dir).unwrap();
                        }
                        fs::create_dir_all(layer_dir.join("bin")).unwrap();
                        fs::write(&bin_path, format!("#!/bin/sh\necho mise-{mise_ver}\n")).unwrap();
                        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
                    }
                    fs::write(
                        bp_dir.join("mise.toml"),
                        format!(
                            "[types]\nbuild = true\ncache = true\nlaunch = false\n\n[metadata]\nmise_cli = \"{mise_ver}\"\ndaypack_share = true\n"
                        ),
                    )
                    .unwrap();
                }

                // Optional `tool-rust` shared cache+build+launch layer.
                if let Ok(rust_ver) = fs::read_to_string(workspace_dir.join(".rust-spec")) {
                    let rust_ver = rust_ver.trim().to_string();
                    let target = fs::read_to_string(workspace_dir.join(".rust-target"))
                        .ok()
                        .map(|s| s.trim().to_string());
                    let comps: Option<Vec<String>> =
                        fs::read_to_string(workspace_dir.join(".rust-components"))
                            .ok()
                            .map(|raw| {
                                raw.lines()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string)
                                    .collect()
                            });

                    let mut expected_meta = toml::Table::new();
                    expected_meta.insert("version".into(), toml::Value::String(rust_ver.clone()));
                    if let Some(t) = &target {
                        expected_meta.insert("target".into(), toml::Value::String(t.clone()));
                    }
                    if let Some(cs) = &comps {
                        expected_meta.insert(
                            "components".into(),
                            toml::Value::Array(
                                cs.iter().cloned().map(toml::Value::String).collect(),
                            ),
                        );
                    }

                    let existing_matches =
                        snap.layer_tomls.get("tool-rust.toml").is_some_and(|l| {
                            let stripped: toml::Table = l
                                .metadata
                                .iter()
                                .filter(|(k, _)| !k.starts_with("daypack_"))
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect();
                            stripped == expected_meta
                        });

                    let bin_path = bp_dir.join("tool-rust/bin/rustc");
                    if existing_matches && bin_path.is_file() {
                        reused.insert("tool-rust".to_string());
                    } else {
                        let layer_dir = bp_dir.join("tool-rust");
                        if layer_dir.exists() {
                            fs::remove_dir_all(&layer_dir).unwrap();
                        }
                        fs::create_dir_all(layer_dir.join("bin")).unwrap();
                        fs::write(&bin_path, format!("#!/bin/sh\necho rustc-{rust_ver}\n"))
                            .unwrap();
                        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
                        fs::write(
                            bp_dir.join("tool-rust.sbom.cdx.json"),
                            format!("{{\"rust\":\"{rust_ver}\"}}"),
                        )
                        .unwrap();
                    }

                    if let Ok(payload) = fs::read_to_string(workspace_dir.join(".mutate-rust")) {
                        fs::write(&bin_path, payload).unwrap();
                    }
                    if workspace_dir.join(".chmod-rust").exists() {
                        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o700)).unwrap();
                    }
                    if workspace_dir.join(".delete-rust-dir").exists() {
                        fs::remove_dir_all(bp_dir.join("tool-rust")).unwrap();
                    }

                    expected_meta.insert("daypack_share".into(), toml::Value::Boolean(true));
                    if workspace_dir.join(".rust-daypack-notes").exists() {
                        expected_meta.insert(
                            "daypack_notes".into(),
                            toml::Value::String("ignored-by-exact-match".into()),
                        );
                    }
                    let mut out_toml = toml::Table::new();
                    let mut types_tbl = toml::Table::new();
                    types_tbl.insert("build".into(), toml::Value::Boolean(true));
                    types_tbl.insert("cache".into(), toml::Value::Boolean(true));
                    types_tbl.insert("launch".into(), toml::Value::Boolean(true));
                    out_toml.insert("types".into(), toml::Value::Table(types_tbl));
                    out_toml.insert("metadata".into(), toml::Value::Table(expected_meta));
                    fs::write(
                        bp_dir.join("tool-rust.toml"),
                        toml::to_string_pretty(&out_toml).unwrap(),
                    )
                    .unwrap();
                }

                // Optional `tool-python` shared cache+build+launch layer.
                if let Ok(py_ver) = fs::read_to_string(workspace_dir.join(".python-spec")) {
                    let py_ver = py_ver.trim().to_string();
                    let bin_path = bp_dir.join("tool-python/bin/python");
                    let existing_ver = snap
                        .layer_tomls
                        .get("tool-python.toml")
                        .and_then(|l| l.metadata.get("version"))
                        .and_then(toml::Value::as_str);
                    if existing_ver == Some(py_ver.as_str()) && bin_path.is_file() {
                        reused.insert("tool-python".to_string());
                    } else {
                        let layer_dir = bp_dir.join("tool-python");
                        if layer_dir.exists() {
                            fs::remove_dir_all(&layer_dir).unwrap();
                        }
                        fs::create_dir_all(layer_dir.join("bin")).unwrap();
                        fs::write(&bin_path, format!("#!/bin/sh\necho python-{py_ver}\n")).unwrap();
                        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
                    }
                    fs::write(
                        bp_dir.join("tool-python.toml"),
                        format!(
                            "[types]\nbuild = true\ncache = true\nlaunch = true\n\n[metadata]\nversion = \"{py_ver}\"\ndaypack_share = true\n"
                        ),
                    )
                    .unwrap();
                }

                // Optional `ephemeral-shared` layer (build=true, cache=false, launch=true, daypack_share=true).
                if workspace_dir.join(".ephemeral-build").exists() {
                    let layer_dir = bp_dir.join("ephemeral-shared");
                    fs::create_dir_all(layer_dir.join("bin")).unwrap();
                    fs::write(layer_dir.join("bin/eph"), "#!/bin/sh\necho eph\n").unwrap();
                    fs::write(
                        bp_dir.join("ephemeral-shared.toml"),
                        "[types]\nbuild = true\ncache = false\nlaunch = true\n\n[metadata]\nversion = \"1.0\"\ndaypack_share = true\n",
                    )
                    .unwrap();
                }

                self.state().builder_reused_layers.push(reused);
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
            Some(CONTAINER_DAYPACK_PATH)
                if spec.args.first().map(String::as_str) == Some("creator-lite") =>
            {
                let (bin_src, bin_ro) = Self::find_bind_mount(spec, CONTAINER_DAYPACK_PATH)
                    .expect("creator-lite must mount host daypack binary at /cnb/daypack");
                assert!(bin_ro, "/cnb/daypack must be mounted read-only");
                assert!(
                    bin_src.is_file(),
                    "/cnb/daypack source must be an existing file: {bin_src:?}"
                );

                let (layers_dir, layers_ro) = Self::find_bind_mount(spec, "/layers")
                    .expect("creator-lite must mount /layers");
                assert!(!layers_ro, "/layers must be mounted read-write");
                let (workspace_dir, _) = Self::find_bind_mount(spec, "/workspace")
                    .expect("creator-lite must mount /workspace");

                let cache_dir = spec.env.get("CNB_CACHE_DIR").map(|dst| {
                    let (src, ro) = Self::find_bind_mount(spec, dst)
                        .expect("CNB_CACHE_DIR env var must have matching bind mount");
                    assert!(ro, "CNB_CACHE_DIR must be mounted strictly read-only");
                    src
                });

                let raw_shared_layers = cache_dir
                    .as_ref()
                    .and_then(|dir| fs::read_to_string(dir.join(SHARED_LAYERS_FILENAME)).ok());
                self.state().cache_shared_layers_raw.push(raw_shared_layers);

                // Phase 2: detect
                self.simulate_detect(&layers_dir, &workspace_dir);
                // Phase 3: real in-process creator::restore_layers
                let hydration = creator::restore_layers(&layers_dir, cache_dir.as_deref())?;
                if !hydration.entries.is_empty() {
                    return Ok(ContainerOutput {
                        exit_code: HYDRATION_EXIT_CODE,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                // Phase 4: build
                self.simulate_build(&layers_dir, &workspace_dir);

                Ok(ContainerOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            Some(CONTAINER_DAYPACK_IMAGE_ENTRYPOINT)
                if spec.args.first().map(String::as_str) == Some("creator-lite") =>
            {
                let (image_ref, img_ro) = Self::find_image_mount(spec, CONTAINER_DAYPACK_IMAGE_DIR)
                    .expect("creator-image must mount OCI image at /cnb/daypack-bin");
                assert!(img_ro, "/cnb/daypack-bin must be mounted read-only");

                let norm_req = normalize_image_ref(&image_ref);
                let present = self
                    .state()
                    .existing_images
                    .iter()
                    .any(|stored| normalize_image_ref(stored) == norm_req);
                if !present {
                    // Simulate Podman 6.2.0 missing `--mount type=image` behavior (exit 126).
                    return Ok(ContainerOutput {
                        exit_code: 126,
                        stdout: String::new(),
                        stderr: format!(
                            "Error: creating image volume \"{image_ref}\":\"{CONTAINER_DAYPACK_IMAGE_DIR}\": {image_ref}: image not known"
                        ),
                    });
                }

                let (layers_dir, layers_ro) = Self::find_bind_mount(spec, "/layers")
                    .expect("creator-lite must mount /layers");
                assert!(!layers_ro, "/layers must be mounted read-write");
                let (workspace_dir, _) = Self::find_bind_mount(spec, "/workspace")
                    .expect("creator-lite must mount /workspace");

                let cache_dir = spec.env.get("CNB_CACHE_DIR").map(|dst| {
                    let (src, ro) = Self::find_bind_mount(spec, dst)
                        .expect("CNB_CACHE_DIR env var must have matching bind mount");
                    assert!(ro, "CNB_CACHE_DIR must be mounted strictly read-only");
                    src
                });

                let raw_shared_layers = cache_dir
                    .as_ref()
                    .and_then(|dir| fs::read_to_string(dir.join(SHARED_LAYERS_FILENAME)).ok());
                self.state().cache_shared_layers_raw.push(raw_shared_layers);

                self.simulate_detect(&layers_dir, &workspace_dir);
                let hydration = creator::restore_layers(&layers_dir, cache_dir.as_deref())?;
                if !hydration.entries.is_empty() {
                    return Ok(ContainerOutput {
                        exit_code: HYDRATION_EXIT_CODE,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                self.simulate_build(&layers_dir, &workspace_dir);

                Ok(ContainerOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            Some("/cnb/lifecycle/detector") => {
                let (layers_dir, layers_ro) =
                    Self::find_bind_mount(spec, "/layers").expect("detector must mount /layers");
                assert!(!layers_ro, "/layers must be mounted read-write");
                let (workspace_dir, _) = Self::find_bind_mount(spec, "/workspace")
                    .expect("detector must mount /workspace");
                self.simulate_detect(&layers_dir, &workspace_dir);
                Ok(ContainerOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            Some("/cnb/lifecycle/builder") => {
                let (layers_dir, layers_ro) =
                    Self::find_bind_mount(spec, "/layers").expect("builder must mount /layers");
                assert!(!layers_ro, "/layers must be mounted read-write");
                let (workspace_dir, _) = Self::find_bind_mount(spec, "/workspace")
                    .expect("builder must mount /workspace");
                self.simulate_build(&layers_dir, &workspace_dir);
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
                command: format!("unexpected entrypoint {other:?} args={:?}", spec.args),
                exit_code: Some(127),
                stderr: "unknown entrypoint in FakeRuntime".to_string(),
            }),
        }
    }

    fn build_layer_image(&self, layer_dir: &Path, image_ref: &str) -> daypack::Result<()> {
        let mut st = self.state();
        st.built_images
            .push((layer_dir.to_path_buf(), image_ref.to_string()));
        // Simulate Podman's real behavior: untagged build refs are stored with `:latest`.
        let stored_ref = if image_ref.contains(':') {
            image_ref.to_string()
        } else {
            format!("{image_ref}:latest")
        };
        st.existing_images.insert(stored_ref);
        Ok(())
    }

    fn existing_images(&self, image_refs: &[String]) -> daypack::Result<BTreeSet<String>> {
        let mut st = self.state();
        st.existing_images_calls.push(image_refs.to_vec());
        let matched = image_refs
            .iter()
            .filter_map(|req| {
                let norm_req = normalize_image_ref(req);
                st.existing_images
                    .iter()
                    .any(|stored| normalize_image_ref(stored) == norm_req)
                    .then(|| norm_req.to_string())
            })
            .collect();
        Ok(matched)
    }

    fn pull_image(&self, image_ref: &str) -> daypack::Result<()> {
        let mut st = self.state();
        st.pulled_images.push(image_ref.to_string());
        let stored_ref = if image_ref.contains(':') {
            image_ref.to_string()
        } else {
            format!("{image_ref}:latest")
        };
        st.existing_images.insert(stored_ref);
        Ok(())
    }
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

// ---------------------------------------------------------------------------
// INV-1: Send + Sync & Typed Error Propagation
// ---------------------------------------------------------------------------

// Checks INV-1: Public types (including 013 creator-mode/resolved-creator/phased timings and 015 cache-index/hydration/clone types) are Send + Sync + 'static; invalid TOML and missing buildpack dirs return typed DaypackError without panicking; ContainerFailed omits trailing `: ` when stderr is empty.
#[test]
fn test_inv1_send_sync_and_typed_errors() {
    assert_send_sync_static::<DaypackError>();
    assert_send_sync_static::<PodmanRuntime>();
    assert_send_sync_static::<Store>();
    assert_send_sync_static::<Daypack<PodmanRuntime>>();
    assert_send_sync_static::<BuildOptions>();
    assert_send_sync_static::<BuildPhaseTimings>();
    assert_send_sync_static::<BuildReport>();
    assert_send_sync_static::<CreatorMode>();
    assert_send_sync_static::<ResolvedCreator>();
    assert_send_sync_static::<LayerReport>();
    assert_send_sync_static::<PhaseTimings>();
    assert_send_sync_static::<ProjectManifest>();
    assert_send_sync_static::<InspectReport>();
    assert_send_sync_static::<ShareMode>();
    assert_send_sync_static::<SharedLayer>();
    assert_send_sync_static::<SharedLayersToml>();
    assert_send_sync_static::<SharedLayerEntry>();
    assert_send_sync_static::<CreatorLiteOptions>();
    assert_send_sync_static::<CreatorLiteOutcome>();
    assert_send_sync_static::<HydrationRequest>();
    assert_send_sync_static::<HydrationRequestEntry>();
    assert_send_sync_static::<CacheIndex>();
    assert_send_sync_static::<CacheIndexEntry>();
    assert_send_sync_static::<CloneOutcome>();
    assert_send_sync_static::<AnalyzedToml>();
    assert_send_sync_static::<AnalyzedLayersMetadata>();
    assert_send_sync_static::<ContainerSpec>();
    assert_send_sync_static::<ContainerStdio>();
    assert_send_sync_static::<ResolvedBuildConfig>();
    assert_send_sync_static::<LayerToml>();
    assert_send_sync_static::<PlanToml>();
    assert_eq!(ShareMode::default(), ShareMode::Bind);
    assert_eq!(CreatorMode::default(), CreatorMode::Default);

    // ContainerFailed formatting must drop the dangling `: ` when stderr is empty/whitespace.
    let empty_err = DaypackError::ContainerFailed {
        command: "creator-lite".to_string(),
        exit_code: Some(1),
        stderr: "   \n".to_string(),
    };
    assert_eq!(
        empty_err.to_string(),
        "container command `creator-lite` failed with exit code 1"
    );

    let with_stderr = DaypackError::ContainerFailed {
        command: "creator-lite".to_string(),
        exit_code: Some(126),
        stderr: "image not known".to_string(),
    };
    assert_eq!(
        with_stderr.to_string(),
        "container command `creator-lite` failed with exit code 126: image not known"
    );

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
    let elf_dir = TempDir::new("inv2-elf");
    let fake_elf = write_fake_elf(elf_dir.path(), "daypack");
    daypack
        .build(&BuildOptions {
            workspace: ws.path().to_path_buf(),
            overrides: CliBuildOverrides::default(),
            share_mode: ShareMode::Off,
            quiet: true,
            creator_mode: CreatorMode::Binary(fake_elf),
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
// INV-3: Single-Container `creator-lite` Ordering & Pure CNB Spec `/layers`
// ---------------------------------------------------------------------------

// Checks INV-3: build spawns exactly 1 container (`/cnb/daypack creator-lite`) running analyze -> detect -> restore -> build -> export with CNB_EXEC_ENV=development, CNB_PLATFORM_API=0.15, valid analyzed.toml, and pure CNB spec files in /layers.
#[test]
fn test_inv3_single_container_creator_lite_and_pure_cnb_spec() {
    let ws = TempDir::new("inv3-ws");
    let data = TempDir::new("inv3-data");
    let bp = TempDir::new("inv3-bp");
    let elf_dir = TempDir::new("inv3-elf");
    let fake_elf = write_fake_elf(elf_dir.path(), "daypack");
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
            creator_mode: CreatorMode::Binary(fake_elf.clone()),
        })
        .expect("build succeeds");

    assert!(matches!(report.creator, ResolvedCreator::Binary(_)));
    assert!(matches!(
        report.timings.execution,
        BuildPhaseTimings::CreatorLite(_)
    ));

    let st = rt.state();
    assert_eq!(
        st.run_specs.len(),
        1,
        "daypack build must spawn exactly 1 container (creator-lite), got {}",
        st.run_specs.len()
    );
    let spec = &st.run_specs[0];
    assert_eq!(spec.entrypoint.as_deref(), Some(CONTAINER_DAYPACK_PATH));
    assert_eq!(spec.args, vec!["creator-lite".to_string()]);
    assert_eq!(
        spec.env.get("CNB_EXEC_ENV").map(String::as_str),
        Some("development")
    );
    assert_eq!(
        spec.env.get("CNB_PLATFORM_API").map(String::as_str),
        Some("0.15")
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

    // Verify pure CNB spec files on disk (zero non-CNB files inside /layers).
    let project = store.project_paths(ws.path()).expect("project paths");
    let top_level_entries: BTreeSet<String> = fs::read_dir(&project.layers_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(
        top_level_entries,
        BTreeSet::from([
            "analyzed.toml".to_string(),
            "config".to_string(),
            "group.toml".to_string(),
            "hone_toy-jq".to_string(),
            "order.toml".to_string(),
            "plan.toml".to_string(),
        ]),
        "/layers must contain ONLY pure CNB spec files and buildpack dirs"
    );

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

    // On Linux hosts, CreatorMode::Default must self-mount current_exe() in 1 container.
    #[cfg(target_os = "linux")]
    {
        drop(st);
        rt.clear_run_specs();
        let default_report = daypack
            .build(&BuildOptions {
                workspace: ws.path().to_path_buf(),
                overrides: CliBuildOverrides {
                    buildpacks: vec![bp.path().display().to_string()],
                    ..Default::default()
                },
                share_mode: ShareMode::Bind,
                quiet: true,
                creator_mode: CreatorMode::Default,
            })
            .expect("Linux default creator-lite build succeeds");
        assert!(matches!(default_report.creator, ResolvedCreator::Binary(_)));
        assert_eq!(rt.state().run_specs.len(), 1);
    }
}

// ---------------------------------------------------------------------------
// INV-4: Zero-EROFS, Shared Layer Immutability & Allowlist Security
// ---------------------------------------------------------------------------

// Checks INV-4: build never mounts shared/ or exported/ or RO layer images; optional CNB_CACHE_DIR is RO without host paths and omitted in Off mode / empty shared store; version bump writes freely without mutating prior digest; tampered analyzed.toml sha never injects unauthorized LayerBacking; launch mounts shared layers read_only.
#[test]
fn test_inv4_zero_erofs_immutability_and_allowlist_security() {
    let ws = TempDir::new("inv4-ws");
    let data = TempDir::new("inv4-data");
    let bp = TempDir::new("inv4-bp");
    let elf_dir = TempDir::new("inv4-elf");
    let fake_elf = write_fake_elf(elf_dir.path(), "daypack");
    write_fixture_buildpack(bp.path(), "hone/toy-jq", "0.1.0");
    fs::write(ws.path().join(".jq-version"), "1.7\n").unwrap();

    let rt = FakeRuntime::new(FakeScenario::ToyJq);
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
        creator_mode: CreatorMode::Binary(fake_elf),
    };

    // Build 1 (cold, empty shared/): CNB_CACHE_DIR must NOT be mounted.
    let r1 = daypack.build(&opts).expect("build v1.7");
    assert!(
        !rt.state().run_specs[0].env.contains_key("CNB_CACHE_DIR"),
        "cold build with empty shared/ must not mount CNB_CACHE_DIR"
    );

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

    // Check what builder saw during Build 2 and verify zero shared/ or exported/ mounts.
    {
        let st = rt.state();
        let shared_root = data.path().join("shared");
        let project = store.project_paths(ws.path()).unwrap();
        for spec in &st.run_specs {
            for mount in &spec.mounts {
                match &mount.kind {
                    MountKind::Bind { source } => {
                        assert!(
                            !source.starts_with(&shared_root),
                            "build must NEVER mount shared/: {source:?}"
                        );
                        assert!(
                            !source.starts_with(&project.exported_dir),
                            "build must NEVER mount projects/<hash>/exported/: {source:?}"
                        );
                    }
                    MountKind::Image { reference } => {
                        panic!("build must NEVER mount OCI layer image: {reference}");
                    }
                }
            }
        }

        // If CNB_CACHE_DIR was mounted on Build 2, verify shared-layers.toml contains ZERO host paths.
        if let Some(Some(raw)) = st.cache_shared_layers_raw.get(1) {
            assert!(
                !raw.contains(&data.path().to_string_lossy().to_string()),
                "shared-layers.toml must NEVER leak host data_dir paths"
            );
            assert!(
                !raw.contains(&shared_root.to_string_lossy().to_string()),
                "shared-layers.toml must NEVER leak host shared/ paths"
            );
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

    // Tamper check: rogue buildpack rewrites analyzed.toml sha -> "/etc/shadow" on a warm reuse build.
    // Host export must reject the forged sha and never inject an unauthorized LayerBacking.
    rt.set_tamper_analyzed_sha(Some("/etc/shadow".to_string()));
    let r_tampered = daypack.build(&opts).expect("tampered build does not panic");
    rt.set_tamper_analyzed_sha(None);
    assert!(
        r_tampered.manifest.layers.is_empty(),
        "forged analyzed.toml sha must never be accepted as a valid LayerBacking"
    );

    // Rebuild cleanly so manifest is populated again, then verify launch mounts shared layer RO.
    let r_clean = daypack.build(&opts).expect("clean warm build succeeds");
    assert_eq!(r_clean.layers.len(), 1);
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
// INV-5: Cross-Project Reuse, Share-Mode Soundness & Batched Image Probing
// ---------------------------------------------------------------------------

// Checks INV-5: Project 2 reuses Project 1's shared layer with zero rebuild/re-export in Bind and Image modes; switching ShareMode never leaves an unbacked <layer>.toml; Image mode calls existing_images 0 times on cold builds (no image refs) and at most once batched with all deduplicated candidate refs when >= 1 exist (handling partial misses & :latest); Off/Bind never call existing_images.
#[test]
fn test_inv5_cross_project_reuse_share_modes_and_batched_image_probing() {
    // Verify `:latest` tag normalization contract directly.
    assert_eq!(
        normalize_image_ref("localhost/cnb-layer/abc123:latest"),
        "localhost/cnb-layer/abc123"
    );
    assert_eq!(
        normalize_image_ref("localhost/cnb-layer/abc123"),
        "localhost/cnb-layer/abc123"
    );
    assert_eq!(
        normalize_image_ref("localhost/cnb-layer/abc123:v2"),
        "localhost/cnb-layer/abc123:v2"
    );

    let repo_a = TempDir::new("inv5-repo-a");
    let repo_b = TempDir::new("inv5-repo-b");
    let data = TempDir::new("inv5-data");
    let bp = TempDir::new("inv5-bp");
    let elf_dir = TempDir::new("inv5-elf");
    let fake_elf = write_fake_elf(elf_dir.path(), "daypack");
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
        creator_mode: CreatorMode::Binary(fake_elf.clone()),
    };

    // Part A: Bind mode cross-project reuse (0 existing_images calls).
    rt.clear_existing_images_calls();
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
    assert!(
        rt.state().existing_images_calls.is_empty(),
        "Bind mode must never call existing_images"
    );

    // Part B: Image mode — cold build with 0 image refs must make 0 existing_images calls!
    rt.clear_existing_images_calls();
    let a_img_171 = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Image))
        .unwrap();
    assert_eq!(a_img_171.layers[0].outcome, LayerOutcome::Built);
    let img_ref_171 = match &a_img_171.layers[0].backing {
        LayerBacking::Image { reference, .. } => reference.clone(),
        other => panic!("expected Image backing, got {other:?}"),
    };
    assert!(
        rt.state().existing_images_calls.is_empty(),
        "Image mode cold build with zero candidate image refs must not spawn existing_images"
    );
    assert_eq!(rt.state().built_images.len(), 1);

    // Build a second version (1.7) in Repo A so shared/ now holds 2 image-backed versions.
    fs::write(repo_a.path().join(".jq-version"), "1.7\n").unwrap();
    rt.clear_existing_images_calls();
    let a_img_17 = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Image))
        .unwrap();
    assert_eq!(a_img_17.layers[0].outcome, LayerOutcome::Built);
    let img_ref_17 = match &a_img_17.layers[0].backing {
        LayerBacking::Image { reference, .. } => reference.clone(),
        other => panic!("expected Image backing, got {other:?}"),
    };
    assert_eq!(rt.state().built_images.len(), 2);
    assert_eq!(
        rt.state().existing_images_calls.len(),
        1,
        "Image mode build with prior manifest + shared entry must deduplicate into 1 existing_images call"
    );
    assert_eq!(
        rt.state().existing_images_calls[0],
        vec![img_ref_171.clone()]
    );

    // Repo B requests 1.7.1 (with 2 image entries in shared/): must reuse in 1 batched call with BOTH refs.
    rt.clear_existing_images_calls();
    let b_img = daypack
        .build(&make_opts(repo_b.path(), ShareMode::Image))
        .unwrap();
    assert_eq!(
        b_img.layers[0].outcome,
        LayerOutcome::Reused,
        "Repo B must reuse Repo A's shared OCI Image layer for 1.7.1"
    );
    assert_eq!(b_img.layers[0].backing, a_img_171.layers[0].backing);
    assert_eq!(
        rt.state().built_images.len(),
        2,
        "cross-project reuse must not rebuild the OCI layer image"
    );
    assert_eq!(
        rt.state().existing_images_calls.len(),
        1,
        "Image mode reuse across multiple shared layers must batch into 1 existing_images call"
    );
    let probed: BTreeSet<String> = rt.state().existing_images_calls[0]
        .iter()
        .cloned()
        .collect();
    assert_eq!(
        probed,
        BTreeSet::from([img_ref_17.clone(), img_ref_171.clone()]),
        "single batched call must probe all deduplicated candidate image refs"
    );

    // Partial-miss resilience: prune 1.7 from Podman storage while 1.7.1 still exists.
    // Repo B (wanting 1.7.1) still reuses 1.7.1 in 1 batched call; Repo A (wanting 1.7) cleanly rebuilds 1.7!
    rt.remove_stored_image(&img_ref_17);
    rt.clear_existing_images_calls();
    let b_after_prune = daypack
        .build(&make_opts(repo_b.path(), ShareMode::Image))
        .unwrap();
    assert_eq!(b_after_prune.layers[0].outcome, LayerOutcome::Reused);
    assert_eq!(rt.state().existing_images_calls.len(), 1);

    rt.clear_existing_images_calls();
    let a_after_prune = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Image))
        .unwrap();
    assert_eq!(
        a_after_prune.layers[0].outcome,
        LayerOutcome::Built,
        "pruned image ref must trigger clean rebuild instead of broken reuse"
    );
    assert_eq!(rt.state().existing_images_calls.len(), 1);

    // Part C: Switching Repo A from Image -> Off must rebuild locally, never mount CNB_CACHE_DIR, and never call existing_images.
    rt.clear_run_specs();
    rt.clear_existing_images_calls();
    let a_off = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Off))
        .unwrap();
    assert_eq!(a_off.layers[0].outcome, LayerOutcome::Built);
    assert!(
        rt.state().existing_images_calls.is_empty(),
        "Off mode must never call existing_images"
    );
    assert!(
        !rt.state().run_specs[0].env.contains_key("CNB_CACHE_DIR"),
        "Off mode must NEVER set CNB_CACHE_DIR"
    );
    assert!(
        !rt.state().run_specs[0]
            .mounts
            .iter()
            .any(|m| m.destination == Path::new(CONTAINER_CACHE_DIR)),
        "Off mode must NEVER mount CNB_CACHE_DIR"
    );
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

// Checks INV-6: in-container restore_layers preserves cache=true (stripping [types]) and store.toml, removes *.ignore and other cache=false layers, restores prior local launch layer metadata + SBOM via analyzed.toml and /layers/sbom/launch/ (cleaning up sbom/launch/); export records only launch=true; launch mounts only config/metadata.toml + manifest.layers.
#[test]
fn test_inv6_eight_row_layer_types_and_launch_hygiene() {
    let ws = TempDir::new("inv6-ws");
    let data = TempDir::new("inv6-data");
    let bp = TempDir::new("inv6-bp");
    let elf_dir = TempDir::new("inv6-elf");
    let fake_elf = write_fake_elf(elf_dir.path(), "daypack");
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
        creator_mode: CreatorMode::Binary(fake_elf),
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

    // Build 2: inspect exact state in-container restore_layers handed to builder.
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
    assert_eq!(
        snap2
            .sbom_contents
            .get("local-launch.sbom.cdx.json")
            .map(String::as_str),
        Some(r#"{"bom":"local-v1"}"#),
        "prior local layer SBOM must be restored via /layers/sbom/launch/"
    );
    assert!(
        !snap2.sbom_launch_exists,
        "restore_layers must clean up /layers/sbom/launch/ staging before builder"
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
    let elf_dir = TempDir::new("inv7-elf");
    let fake_elf = write_fake_elf(elf_dir.path(), "daypack");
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
            creator_mode: CreatorMode::Binary(fake_elf),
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

// Checks INV-8: shell/exec read manifest.toml directly without invoking creator-lite, return NotBuilt when unbuilt, invoke /cnb/lifecycle/launcher; inspect is read-only and reports project_dir, manifest, and buildpacks.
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
    let elf_dir = TempDir::new("inv8-elf");
    let fake_elf = write_fake_elf(elf_dir.path(), "daypack");
    let build_report = daypack
        .build(&BuildOptions {
            workspace: ws.path().to_path_buf(),
            overrides: CliBuildOverrides {
                buildpacks: vec![bp.path().display().to_string()],
                ..Default::default()
            },
            share_mode: ShareMode::Bind,
            quiet: true,
            creator_mode: CreatorMode::Binary(fake_elf),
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

// ---------------------------------------------------------------------------
// INV-9: `--no-creator` Phased Parity & Host-Only Cache
// ---------------------------------------------------------------------------

// Checks INV-9: CreatorMode::Disabled runs 2 containers (/cnb/lifecycle/detector then /cnb/lifecycle/builder) with host-side restore_layers, mounts neither /cnb/daypack* nor CNB_CACHE_DIR into either container, records ResolvedCreator::Disabled and BuildPhaseTimings::Phased, and preserves cross-project reuse, version-bump zero-EROFS, and allowlist tamper resistance.
#[test]
fn test_inv9_no_creator_phased_parity_and_host_cache() {
    let repo_a = TempDir::new("inv9-repo-a");
    let repo_b = TempDir::new("inv9-repo-b");
    let data = TempDir::new("inv9-data");
    let bp = TempDir::new("inv9-bp");
    write_fixture_buildpack(bp.path(), "hone/toy-jq", "0.1.0");
    fs::write(repo_a.path().join(".jq-version"), "1.7\n").unwrap();
    fs::write(repo_b.path().join(".jq-version"), "1.7\n").unwrap();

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
        creator_mode: CreatorMode::Disabled,
    };

    // Cold build in Repo A.
    let r_a = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Bind))
        .expect("phased cold build succeeds");
    assert_eq!(r_a.creator, ResolvedCreator::Disabled);
    assert!(matches!(
        r_a.timings.execution,
        BuildPhaseTimings::Phased { .. }
    ));
    assert_eq!(r_a.layers.len(), 1);
    assert_eq!(r_a.layers[0].outcome, LayerOutcome::Built);

    {
        let st = rt.state();
        assert_eq!(
            st.run_specs.len(),
            2,
            "--no-creator build must spawn exactly 2 containers (detector + builder)"
        );
        assert_eq!(
            st.run_specs[0].entrypoint.as_deref(),
            Some("/cnb/lifecycle/detector")
        );
        assert_eq!(
            st.run_specs[1].entrypoint.as_deref(),
            Some("/cnb/lifecycle/builder")
        );
        for spec in &st.run_specs {
            assert!(
                spec.args.is_empty(),
                "detector/builder containers must not pass creator-lite args"
            );
            assert!(
                !spec.env.contains_key("CNB_CACHE_DIR"),
                "--no-creator containers must never receive CNB_CACHE_DIR env"
            );
            assert!(
                !spec.mounts.iter().any(|m| {
                    m.destination == Path::new(CONTAINER_DAYPACK_PATH)
                        || m.destination == Path::new(CONTAINER_DAYPACK_IMAGE_DIR)
                        || m.destination == Path::new(CONTAINER_CACHE_DIR)
                }),
                "--no-creator containers must never mount /cnb/daypack* or CNB_CACHE_DIR"
            );
        }
    }

    // Cross-project reuse in Repo B (Bind mode) with host-side restore_layers.
    rt.clear_run_specs();
    let r_b = daypack
        .build(&make_opts(repo_b.path(), ShareMode::Bind))
        .expect("phased cross-project build succeeds");
    assert_eq!(r_b.creator, ResolvedCreator::Disabled);
    assert_eq!(r_b.layers[0].outcome, LayerOutcome::Reused);
    assert_eq!(r_b.layers[0].backing, r_a.layers[0].backing);
    assert_eq!(rt.state().run_specs.len(), 2);

    // Version bump in Repo A -> clean rebuild with zero EROFS.
    fs::write(repo_a.path().join(".jq-version"), "1.7.1\n").unwrap();
    let r_bump = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Bind))
        .expect("phased version bump succeeds");
    assert_eq!(r_bump.layers[0].outcome, LayerOutcome::Built);
    assert_ne!(r_bump.layers[0].backing, r_a.layers[0].backing);

    // Allowlist tamper resistance in --no-creator mode.
    rt.set_tamper_analyzed_sha(Some("/etc/shadow".to_string()));
    let r_tampered = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Bind))
        .expect("tampered phased build does not panic");
    rt.set_tamper_analyzed_sha(None);
    assert!(
        r_tampered.manifest.layers.is_empty(),
        "forged analyzed.toml sha must be rejected in --no-creator mode too"
    );

    // ShareMode::Image also works end-to-end under --no-creator.
    let r_img_a = daypack
        .build(&make_opts(repo_a.path(), ShareMode::Image))
        .expect("phased image build A succeeds");
    assert_eq!(r_img_a.layers[0].outcome, LayerOutcome::Built);
    let r_img_b = daypack
        .build(&make_opts(repo_b.path(), ShareMode::Image))
        .expect("phased image build B succeeds");
    assert_eq!(r_img_b.layers[0].outcome, LayerOutcome::Built);
    fs::write(repo_b.path().join(".jq-version"), "1.7.1\n").unwrap();
    let r_img_b_reuse = daypack
        .build(&make_opts(repo_b.path(), ShareMode::Image))
        .expect("phased image reuse B succeeds");
    assert_eq!(r_img_b_reuse.layers[0].outcome, LayerOutcome::Reused);
    assert_eq!(r_img_b_reuse.layers[0].backing, r_img_a.layers[0].backing);
}

// ---------------------------------------------------------------------------
// INV-10: `--creator-image` Mount Spec & Zero-Warm-Overhead Pull-on-Miss
// ---------------------------------------------------------------------------

// Checks INV-10: CreatorMode::Image mounts the OCI image RO at /cnb/daypack-bin with entrypoint /cnb/daypack-bin/daypack creator-lite; runs optimistically with 0 pull_image and 0 existing_images calls when present (in Bind/Off mode), pulls once and retries once when missing, and rejects empty image refs before spawning containers.
#[test]
fn test_inv10_creator_image_mount_and_pull_on_miss() {
    let ws = TempDir::new("inv10-ws");
    let data = TempDir::new("inv10-data");
    let bp = TempDir::new("inv10-bp");
    write_fixture_buildpack(bp.path(), "hone/toy-jq", "0.1.0");

    let rt = FakeRuntime::new(FakeScenario::ToyJq);
    let daypack = Daypack::new(Store::new(data.path()), rt.clone());
    let creator_ref = "ghcr.io/hone/daypack:v0.1.0";

    // Empty / whitespace image ref fails fast with 0 container runs.
    let empty_err = daypack
        .build(&BuildOptions {
            workspace: ws.path().to_path_buf(),
            overrides: CliBuildOverrides {
                buildpacks: vec![bp.path().display().to_string()],
                ..Default::default()
            },
            share_mode: ShareMode::Bind,
            quiet: true,
            creator_mode: CreatorMode::Image("   ".to_string()),
        })
        .unwrap_err();
    assert!(
        matches!(empty_err, DaypackError::InvalidConfig(_)),
        "expected InvalidConfig for empty creator image, got {empty_err:?}"
    );
    assert!(rt.state().run_specs.is_empty());

    let opts = BuildOptions {
        workspace: ws.path().to_path_buf(),
        overrides: CliBuildOverrides {
            buildpacks: vec![bp.path().display().to_string()],
            ..Default::default()
        },
        share_mode: ShareMode::Bind,
        quiet: true,
        creator_mode: CreatorMode::Image(creator_ref.to_string()),
    };

    // Cold build: creator image not in local storage -> optimistic attempt (exit 126) -> inspect -> 1 pull -> retry succeeds.
    let r1 = daypack
        .build(&opts)
        .expect("creator-image cold build pulls and succeeds");
    assert_eq!(r1.creator, ResolvedCreator::Image(creator_ref.to_string()));
    assert!(matches!(
        r1.timings.execution,
        BuildPhaseTimings::CreatorLite(_)
    ));
    assert_eq!(r1.layers[0].outcome, LayerOutcome::Built);

    {
        let st = rt.state();
        assert_eq!(
            st.pulled_images,
            vec![creator_ref.to_string()],
            "missing creator image must trigger exactly 1 pull_image call"
        );
        assert_eq!(
            st.run_specs.len(),
            2,
            "cold pull-on-miss runs optimistic attempt + 1 retry"
        );
        let spec = &st.run_specs[1];
        assert_eq!(
            spec.entrypoint.as_deref(),
            Some(CONTAINER_DAYPACK_IMAGE_ENTRYPOINT)
        );
        assert_eq!(spec.args, vec!["creator-lite".to_string()]);
        assert!(
            spec.mounts.iter().any(|m| {
                m.destination == Path::new(CONTAINER_DAYPACK_IMAGE_DIR)
                    && m.read_only
                    && m.kind
                        == MountKind::Image {
                            reference: creator_ref.to_string(),
                        }
            }),
            "creator-image must mount OCI image RO at /cnb/daypack-bin"
        );
    }

    // Warm build now that creator image is cached locally: 0 pull_image, 0 existing_images, 1 container run.
    rt.clear_run_specs();
    rt.clear_existing_images_calls();
    rt.clear_pulled_images();
    let r2 = daypack
        .build(&opts)
        .expect("creator-image warm build succeeds");
    assert_eq!(r2.layers[0].outcome, LayerOutcome::Reused);
    {
        let st = rt.state();
        assert!(
            st.pulled_images.is_empty(),
            "warm creator-image build must not call pull_image"
        );
        assert!(
            st.existing_images_calls.is_empty(),
            "warm creator-image build in Bind mode must not call existing_images (0 ms overhead)"
        );
        assert_eq!(
            st.run_specs.len(),
            1,
            "warm creator-image build must spawn exactly 1 container"
        );
    }
}

// ---------------------------------------------------------------------------
// INV-11: ELF Pre-Flight Validation & Strict Non-Linux Default Resolution
// ---------------------------------------------------------------------------

// Checks INV-11: CreatorMode::Binary rejects missing files, directories, and non-ELF files (e.g. Mach-O or text scripts) with InvalidConfig before spawning any container; non-Linux dev builds with CreatorMode::Default fail fast with InvalidConfig and 0 container spawns.
#[test]
fn test_inv11_elf_preflight_and_strict_non_linux_default() {
    let ws = TempDir::new("inv11-ws");
    let data = TempDir::new("inv11-data");
    let bp = TempDir::new("inv11-bp");
    let bins = TempDir::new("inv11-bins");
    write_fixture_buildpack(bp.path(), "hone/toy-jq", "0.1.0");

    let macho_bin = bins.path().join("daypack-macos");
    fs::write(&macho_bin, b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01").unwrap();
    let script_bin = bins.path().join("daypack.sh");
    fs::write(&script_bin, b"#!/bin/sh\necho hi\n").unwrap();
    let missing_bin = bins.path().join("does-not-exist");

    let rt = FakeRuntime::new(FakeScenario::ToyJq);
    let daypack = Daypack::new(Store::new(data.path()), rt.clone());

    for bad_path in [
        macho_bin,
        script_bin,
        missing_bin,
        bins.path().to_path_buf(),
    ] {
        let err = daypack
            .build(&BuildOptions {
                workspace: ws.path().to_path_buf(),
                overrides: CliBuildOverrides {
                    buildpacks: vec![bp.path().display().to_string()],
                    ..Default::default()
                },
                share_mode: ShareMode::Bind,
                quiet: true,
                creator_mode: CreatorMode::Binary(bad_path.clone()),
            })
            .unwrap_err();
        assert!(
            matches!(err, DaypackError::InvalidConfig(_)),
            "expected InvalidConfig for bad creator binary {bad_path:?}, got {err:?}"
        );
    }

    assert!(
        rt.state().run_specs.is_empty(),
        "ELF pre-flight failures must spawn 0 containers"
    );

    #[cfg(not(target_os = "linux"))]
    if daypack::default_creator_image().is_none() {
        let err = daypack
            .build(&BuildOptions {
                workspace: ws.path().to_path_buf(),
                overrides: CliBuildOverrides {
                    buildpacks: vec![bp.path().display().to_string()],
                    ..Default::default()
                },
                share_mode: ShareMode::Bind,
                quiet: true,
                creator_mode: CreatorMode::Default,
            })
            .unwrap_err();
        assert!(
            matches!(err, DaypackError::InvalidConfig(_)),
            "non-Linux dev default must fail fast with InvalidConfig, got {err:?}"
        );
        assert!(rt.state().run_specs.is_empty());
    }
}

// ---------------------------------------------------------------------------
// INV-12: Cross-Project `cache = true, build = true` Sharing & Adaptive Containers
// ---------------------------------------------------------------------------

// Checks INV-12: A build=true, cache=true, launch=true, daypack_share=true layer promotes to shared/ while keeping local /layers intact; warm builds stay 1 container (CreatorLite); Project 2 first build uses 2 containers (CreatorLiteHydrated) and sees writable hydrated dir on disk with zero reinstall; Project 2 warm build returns to 1 container; --no-creator hydrates inline in 2 containers.
#[test]
fn test_inv12_cross_project_cached_build_layer_sharing_and_adaptive_containers() {
    let repo_a = TempDir::new("inv12-repo-a");
    let repo_b = TempDir::new("inv12-repo-b");
    let repo_c = TempDir::new("inv12-repo-c");
    let data = TempDir::new("inv12-data");
    let bp = TempDir::new("inv12-bp");
    let bins = TempDir::new("inv12-bins");
    write_fixture_buildpack(bp.path(), "hone/mise", "0.1.0");
    let fake_elf = write_fake_elf(bins.path(), "daypack");

    fs::write(repo_a.path().join(".rust-spec"), "1.85.0\n").unwrap();
    fs::write(repo_b.path().join(".rust-spec"), "1.85.0\n").unwrap();
    fs::write(repo_c.path().join(".rust-spec"), "1.85.0\n").unwrap();

    let rt = FakeRuntime::new(FakeScenario::SharedCacheToolchain);
    let store = Store::new(data.path());
    let daypack = Daypack::new(store.clone(), rt.clone());

    let build_opts = |ws: &Path, creator_mode: CreatorMode| BuildOptions {
        workspace: ws.to_path_buf(),
        overrides: CliBuildOverrides {
            buildpacks: vec![bp.path().display().to_string()],
            ..Default::default()
        },
        share_mode: ShareMode::Bind,
        quiet: true,
        creator_mode,
    };

    // 1. Repo A cold build: 1 container (CreatorLite), promotes to shared/ while keeping local dir intact.
    let rep_a1 = daypack
        .build(&build_opts(
            repo_a.path(),
            CreatorMode::Binary(fake_elf.clone()),
        ))
        .expect("repo A cold build");
    assert_eq!(rt.state().run_specs.len(), 1);
    assert!(matches!(
        rep_a1.timings.execution,
        BuildPhaseTimings::CreatorLite(_)
    ));
    let rust_a1 = rep_a1
        .layers
        .iter()
        .find(|l| l.layer == "tool-rust")
        .expect("tool-rust reported");
    assert!(rust_a1.launch);
    assert_eq!(rust_a1.outcome, LayerOutcome::Built);
    let shared_digest = match &rust_a1.backing {
        LayerBacking::Bind { digest, path } => {
            assert!(path.starts_with(data.path().join("shared")));
            assert!(path.join("bin/rustc").is_file());
            digest.clone()
        }
        other => panic!("expected shared Bind backing, got {other:?}"),
    };
    let proj_a = store.project_paths(repo_a.path()).unwrap();
    assert!(
        proj_a
            .layers_dir
            .join("hone_mise/tool-rust/bin/rustc")
            .is_file(),
        "local cache=true layer must stay intact in projects/A/layers/ after promotion"
    );

    // 2. Repo A warm build: stays 1 container, reuses via lstat fast-path.
    rt.clear_run_specs();
    let rep_a2 = daypack
        .build(&build_opts(
            repo_a.path(),
            CreatorMode::Binary(fake_elf.clone()),
        ))
        .expect("repo A warm build");
    assert_eq!(rt.state().run_specs.len(), 1);
    assert!(matches!(
        rep_a2.timings.execution,
        BuildPhaseTimings::CreatorLite(_)
    ));
    let rust_a2 = rep_a2
        .layers
        .iter()
        .find(|l| l.layer == "tool-rust")
        .unwrap();
    assert_eq!(rust_a2.outcome, LayerOutcome::Reused);
    assert!(
        rt.state()
            .builder_reused_layers
            .last()
            .unwrap()
            .contains("tool-rust")
    );

    // 3. Repo B first build: 2 containers (CreatorLiteHydrated), zero reinstall, Reused on export.
    rt.clear_run_specs();
    let rep_b1 = daypack
        .build(&build_opts(
            repo_b.path(),
            CreatorMode::Binary(fake_elf.clone()),
        ))
        .expect("repo B cold hydrated build");
    assert_eq!(
        rt.state().run_specs.len(),
        2,
        "Repo B first cross-project cache hydration must run creator-lite then builder"
    );
    assert_eq!(
        rt.state().run_specs[1].entrypoint.as_deref(),
        Some("/cnb/lifecycle/builder")
    );
    assert!(matches!(
        rep_b1.timings.execution,
        BuildPhaseTimings::CreatorLiteHydrated { .. }
    ));
    assert!(
        rt.state()
            .builder_reused_layers
            .last()
            .unwrap()
            .contains("tool-rust"),
        "Repo B buildpack must see hydrated tool-rust/bin/rustc on disk and skip reinstall"
    );
    let rust_b1 = rep_b1
        .layers
        .iter()
        .find(|l| l.layer == "tool-rust")
        .unwrap();
    assert_eq!(rust_b1.outcome, LayerOutcome::Reused);
    assert_eq!(rust_b1.backing, rust_a1.backing);
    // Verify SBOM was hydrated alongside tool-rust.
    let snap_b1 = rt.state().builder_snapshots.last().unwrap().clone();
    assert!(
        snap_b1
            .sbom_contents
            .contains_key("tool-rust.sbom.cdx.json")
    );

    // 4. Repo B warm build #2: drops back to 1 container.
    rt.clear_run_specs();
    let rep_b2 = daypack
        .build(&build_opts(
            repo_b.path(),
            CreatorMode::Binary(fake_elf.clone()),
        ))
        .expect("repo B warm build");
    assert_eq!(rt.state().run_specs.len(), 1);
    assert!(matches!(
        rep_b2.timings.execution,
        BuildPhaseTimings::CreatorLite(_)
    ));
    assert_eq!(
        rep_b2
            .layers
            .iter()
            .find(|l| l.layer == "tool-rust")
            .unwrap()
            .outcome,
        LayerOutcome::Reused
    );

    // 5. Repo C with --no-creator: inline host hydration in 2 containers (detector -> builder).
    rt.clear_run_specs();
    let rep_c1 = daypack
        .build(&build_opts(repo_c.path(), CreatorMode::Disabled))
        .expect("repo C --no-creator hydrated build");
    assert_eq!(rt.state().run_specs.len(), 2);
    assert_eq!(
        rt.state().run_specs[0].entrypoint.as_deref(),
        Some("/cnb/lifecycle/detector")
    );
    assert_eq!(
        rt.state().run_specs[1].entrypoint.as_deref(),
        Some("/cnb/lifecycle/builder")
    );
    assert!(matches!(
        rep_c1.timings.execution,
        BuildPhaseTimings::Phased { .. }
    ));
    assert!(
        rt.state()
            .builder_reused_layers
            .last()
            .unwrap()
            .contains("tool-rust")
    );
    let rust_c1 = rep_c1
        .layers
        .iter()
        .find(|l| l.layer == "tool-rust")
        .unwrap();
    assert_eq!(rust_c1.outcome, LayerOutcome::Reused);
    assert!(matches!(
        &rust_c1.backing,
        LayerBacking::Bind { digest, .. } if digest == &shared_digest
    ));
}

// ---------------------------------------------------------------------------
// INV-13: `launch = false` Build-Only Shared Cache Promotion & Hydration
// ---------------------------------------------------------------------------

// Checks INV-13: A build=true, cache=true, launch=false, daypack_share=true layer is promoted to shared/, hydrated across projects during bin/build, indexed in cache-index.toml, reported with launch=false, and never added to manifest.toml or mounted at launch.
#[test]
fn test_inv13_launch_false_shared_cache_layer_promotion_and_hydration() {
    let repo_a = TempDir::new("inv13-repo-a");
    let repo_b = TempDir::new("inv13-repo-b");
    let data = TempDir::new("inv13-data");
    let bp = TempDir::new("inv13-bp");
    let bins = TempDir::new("inv13-bins");
    write_fixture_buildpack(bp.path(), "hone/mise", "0.1.0");
    let fake_elf = write_fake_elf(bins.path(), "daypack");

    for ws in [repo_a.path(), repo_b.path()] {
        fs::write(ws.join(".mise-cli"), "2026.12.0\n").unwrap();
        fs::write(ws.join(".rust-spec"), "1.85.0\n").unwrap();
    }

    let rt = FakeRuntime::new(FakeScenario::SharedCacheToolchain);
    let store = Store::new(data.path());
    let daypack = Daypack::new(store.clone(), rt.clone());

    let opts = |ws: &Path| BuildOptions {
        workspace: ws.to_path_buf(),
        overrides: CliBuildOverrides {
            buildpacks: vec![bp.path().display().to_string()],
            ..Default::default()
        },
        share_mode: ShareMode::Bind,
        quiet: true,
        creator_mode: CreatorMode::Binary(fake_elf.clone()),
    };

    let rep_a = daypack.build(&opts(repo_a.path())).expect("repo A build");
    let mise_a = rep_a
        .layers
        .iter()
        .find(|l| l.layer == "mise")
        .expect("launch=false shared cache layer must appear in BuildReport.layers");
    assert!(!mise_a.launch);
    assert_eq!(mise_a.outcome, LayerOutcome::Built);
    assert!(
        matches!(&mise_a.backing, LayerBacking::Bind { path, .. } if path.join("bin/mise").is_file())
    );
    assert!(
        !rep_a.manifest.layers.iter().any(|m| m.layer == "mise"),
        "launch=false layer must never appear in manifest.toml"
    );

    let proj_a = store.project_paths(repo_a.path()).unwrap();
    let idx_a = store.load_cache_index(&proj_a).unwrap();
    assert!(idx_a.entries.iter().any(|e| e.layer == "mise"));

    // Repo B hydrates `mise` and `tool-rust` without reinstalling either.
    let rep_b = daypack.build(&opts(repo_b.path())).expect("repo B build");
    let reused_b = rt.state().builder_reused_layers.last().unwrap().clone();
    assert!(reused_b.contains("mise"));
    assert!(reused_b.contains("tool-rust"));
    let mise_b = rep_b.layers.iter().find(|l| l.layer == "mise").unwrap();
    assert!(!mise_b.launch);
    assert_eq!(mise_b.outcome, LayerOutcome::Reused);
    assert!(!rep_b.manifest.layers.iter().any(|m| m.layer == "mise"));

    // Launch Repo B: verify `mise` is NEVER mounted into `/cnb/lifecycle/launcher`.
    rt.clear_run_specs();
    daypack
        .exec(
            repo_b.path(),
            &["rustc".to_string(), "--version".to_string()],
            ContainerStdio::Capture,
        )
        .expect("launch exec");
    let launch_spec = &rt.state().run_specs[0];
    assert!(
        !launch_spec
            .mounts
            .iter()
            .any(|m| m.destination == Path::new("/layers/hone_mise/mise")),
        "launch=false shared cache layer must never be mounted at launch"
    );
    assert!(
        launch_spec
            .mounts
            .iter()
            .any(|m| m.destination == Path::new("/layers/hone_mise/tool-rust") && m.read_only),
        "launch=true shared cache layer must be mounted RO at launch"
    );
}

// ---------------------------------------------------------------------------
// INV-14: Strict Exact Match Contract (M1)
// ---------------------------------------------------------------------------

// Checks INV-14: Cross-project shared/ selection requires strict exact equality on [metadata] minus daypack_* keys; rejects partial matches (wrong target), extra unrequested keys (components), and unrelated layers (no cross-repo bleed); version switches supersede non-matching local cached layers.
#[test]
fn test_inv14_strict_exact_match_rejects_partial_extra_keys_and_bleed() {
    let repo_a = TempDir::new("inv14-repo-a");
    let repo_b = TempDir::new("inv14-repo-b");
    let repo_c = TempDir::new("inv14-repo-c");
    let repo_d = TempDir::new("inv14-repo-d");
    let repo_e = TempDir::new("inv14-repo-e");
    let data = TempDir::new("inv14-data");
    let bp = TempDir::new("inv14-bp");
    let bins = TempDir::new("inv14-bins");
    write_fixture_buildpack(bp.path(), "hone/mise", "0.1.0");
    let fake_elf = write_fake_elf(bins.path(), "daypack");

    // Repo A: tool-rust with version + target + components + ignored daypack_notes, plus tool-python.
    fs::write(repo_a.path().join(".rust-spec"), "1.85.0\n").unwrap();
    fs::write(repo_a.path().join(".rust-target"), "x86_64\n").unwrap();
    fs::write(repo_a.path().join(".rust-components"), "clippy\nrustfmt\n").unwrap();
    fs::write(repo_a.path().join(".rust-daypack-notes"), "1").unwrap();
    fs::write(repo_a.path().join(".python-spec"), "3.12.8\n").unwrap();

    let rt = FakeRuntime::new(FakeScenario::SharedCacheToolchain);
    let store = Store::new(data.path());
    let daypack = Daypack::new(store.clone(), rt.clone());

    let opts = |ws: &Path| BuildOptions {
        workspace: ws.to_path_buf(),
        overrides: CliBuildOverrides {
            buildpacks: vec![bp.path().display().to_string()],
            ..Default::default()
        },
        share_mode: ShareMode::Bind,
        quiet: true,
        creator_mode: CreatorMode::Binary(fake_elf.clone()),
    };

    daypack.build(&opts(repo_a.path())).expect("repo A build");

    // Repo B: asks ONLY for python 3.12.8 -> must hydrate ONLY tool-python (NO tool-rust bleed!).
    fs::write(repo_b.path().join(".python-spec"), "3.12.8\n").unwrap();
    daypack.build(&opts(repo_b.path())).expect("repo B build");
    let proj_b = store.project_paths(repo_b.path()).unwrap();
    assert!(
        proj_b
            .layers_dir
            .join("hone_mise/tool-python/bin/python")
            .is_file()
    );
    assert!(
        !proj_b.layers_dir.join("hone_mise/tool-rust").exists(),
        "unrelated tool-rust must never bleed into python-only Repo B"
    );
    assert!(
        !proj_b.layers_dir.join("hone_mise/tool-rust.toml").exists(),
        "unrelated tool-rust.toml must never bleed into python-only Repo B"
    );

    // Repo C: asks for rust 1.85.0 with target=aarch64 (partial match) -> MUST NOT hydrate (1 container).
    fs::write(repo_c.path().join(".rust-spec"), "1.85.0\n").unwrap();
    fs::write(repo_c.path().join(".rust-target"), "aarch64\n").unwrap();
    rt.clear_run_specs();
    let rep_c = daypack.build(&opts(repo_c.path())).expect("repo C build");
    assert_eq!(
        rt.state().run_specs.len(),
        1,
        "partial match (wrong target) must not trigger hydration"
    );
    assert_eq!(
        rep_c
            .layers
            .iter()
            .find(|l| l.layer == "tool-rust")
            .unwrap()
            .outcome,
        LayerOutcome::Built
    );

    // Repo D: asks for rust 1.85.0 + target=x86_64 WITHOUT components -> Repo A has extra key
    // `components = ["clippy", "rustfmt"]`, so M1 MUST reject it (1 container, built fresh).
    fs::write(repo_d.path().join(".rust-spec"), "1.85.0\n").unwrap();
    fs::write(repo_d.path().join(".rust-target"), "x86_64\n").unwrap();
    rt.clear_run_specs();
    let rep_d = daypack.build(&opts(repo_d.path())).expect("repo D build");
    assert_eq!(
        rt.state().run_specs.len(),
        1,
        "shared layer with extra unrequested `components` key must not hydrate into Repo D"
    );
    let rust_d_backing = rep_d
        .layers
        .iter()
        .find(|l| l.layer == "tool-rust")
        .unwrap()
        .backing
        .clone();

    // Repo E: exact match for Repo A (ignoring `daypack_notes` & `daypack_share`) -> MUST hydrate!
    fs::write(repo_e.path().join(".rust-spec"), "1.85.0\n").unwrap();
    fs::write(repo_e.path().join(".rust-target"), "x86_64\n").unwrap();
    fs::write(repo_e.path().join(".rust-components"), "clippy\nrustfmt\n").unwrap();
    rt.clear_run_specs();
    let rep_e1 = daypack.build(&opts(repo_e.path())).expect("repo E build 1");
    assert_eq!(
        rt.state().run_specs.len(),
        2,
        "exact match ignoring daypack_* keys must hydrate"
    );
    assert!(
        rt.state()
            .builder_reused_layers
            .last()
            .unwrap()
            .contains("tool-rust")
    );
    assert_eq!(
        rep_e1
            .layers
            .iter()
            .find(|l| l.layer == "tool-rust")
            .unwrap()
            .outcome,
        LayerOutcome::Reused
    );

    // Version/config switch in Repo E: drop `.rust-components` -> now matches Repo D's shared layer!
    // Must supersede non-matching local cached layer via host hydration.
    fs::remove_file(repo_e.path().join(".rust-components")).unwrap();
    rt.clear_run_specs();
    let rep_e2 = daypack
        .build(&opts(repo_e.path()))
        .expect("repo E switch build");
    assert_eq!(
        rt.state().run_specs.len(),
        2,
        "switching to a shared/ exact match must supersede stale local cached layer"
    );
    assert!(
        rt.state()
            .builder_reused_layers
            .last()
            .unwrap()
            .contains("tool-rust")
    );
    let rust_e2 = rep_e2
        .layers
        .iter()
        .find(|l| l.layer == "tool-rust")
        .unwrap();
    assert_eq!(rust_e2.outcome, LayerOutcome::Reused);
    assert_eq!(rust_e2.backing, rust_d_backing);
}

// ---------------------------------------------------------------------------
// INV-15: Tamper-Proof `lstat` Warm Export Fast-Path & Disposable `cache-index.toml`
// ---------------------------------------------------------------------------

// Checks INV-15: Unmodified warm exports reuse via host-only cache-index.toml while keeping manifest.toml strictly launch-only; file edits or chmod inside /layers invalidate lstat and promote a new immutable digest without mutating prior shared/; corrupt cache-index.toml recovers safely; daypack clean removes cache-index.toml.
#[test]
fn test_inv15_lstat_warm_export_tamper_detection_and_cache_index() {
    let ws = TempDir::new("inv15-ws");
    let data = TempDir::new("inv15-data");
    let bp = TempDir::new("inv15-bp");
    let bins = TempDir::new("inv15-bins");
    write_fixture_buildpack(bp.path(), "hone/mise", "0.1.0");
    let fake_elf = write_fake_elf(bins.path(), "daypack");

    fs::write(ws.path().join(".rust-spec"), "1.85.0\n").unwrap();

    let rt = FakeRuntime::new(FakeScenario::SharedCacheToolchain);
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
        creator_mode: CreatorMode::Binary(fake_elf),
    };

    // 1. Initial build creates cache-index.toml and leaves manifest.toml purely launch-only.
    let rep1 = daypack.build(&opts).expect("build 1");
    let proj = store.project_paths(ws.path()).unwrap();
    assert!(proj.cache_index_path.is_file());
    let manifest_raw = fs::read_to_string(&proj.manifest_path).unwrap();
    assert!(
        !manifest_raw.contains("lstat_tree_hash") && !manifest_raw.contains("cache_index"),
        "manifest.toml must stay strictly launch-only"
    );
    let (digest1, shared_path1) = match &rep1.layers[0].backing {
        LayerBacking::Bind { digest, path } => (digest.clone(), path.clone()),
        other => panic!("expected Bind backing, got {other:?}"),
    };
    let orig_bytes = fs::read(shared_path1.join("bin/rustc")).unwrap();

    // 2. Warm untouched build -> Reused with identical digest.
    let rep2 = daypack.build(&opts).expect("warm build");
    assert_eq!(rep2.layers[0].outcome, LayerOutcome::Reused);
    assert_eq!(rep2.layers[0].backing, rep1.layers[0].backing);

    // 3. In-place file mutation without changing metadata -> lstat catches tamper, promotes new digest.
    fs::write(
        ws.path().join(".mutate-rust"),
        "#!/bin/sh\necho tampered-rustc\n",
    )
    .unwrap();
    let rep3 = daypack.build(&opts).expect("mutated build");
    assert_eq!(rep3.layers[0].outcome, LayerOutcome::Built);
    let digest3 = match &rep3.layers[0].backing {
        LayerBacking::Bind { digest, .. } => digest.clone(),
        other => panic!("expected Bind backing, got {other:?}"),
    };
    assert_ne!(digest3, digest1, "in-place edit must produce a new digest");
    assert_eq!(
        fs::read(shared_path1.join("bin/rustc")).unwrap(),
        orig_bytes,
        "prior immutable shared/ digest must remain completely untouched"
    );
    fs::remove_file(ws.path().join(".mutate-rust")).unwrap();

    // 4. In-place chmod without changing content or metadata -> lstat catches mode/ctime tamper.
    fs::write(ws.path().join(".chmod-rust"), "1").unwrap();
    let rep4 = daypack.build(&opts).expect("chmod build");
    assert_eq!(rep4.layers[0].outcome, LayerOutcome::Built);
    let digest4 = match &rep4.layers[0].backing {
        LayerBacking::Bind { digest, .. } => digest.clone(),
        other => panic!("expected Bind backing, got {other:?}"),
    };
    assert_ne!(digest4, digest3, "chmod must produce a new digest");
    fs::remove_file(ws.path().join(".chmod-rust")).unwrap();

    // 5. Corrupt cache-index.toml -> next build degrades cleanly to full SHA-256 and repairs index.
    fs::write(&proj.cache_index_path, "[[[ corrupt toml").unwrap();
    let rep5 = daypack.build(&opts).expect("corrupt index recovery");
    assert_eq!(
        rep5.layers[0].backing, rep4.layers[0].backing,
        "full SHA-256 fallback must deduplicate against existing shared/ digest"
    );
    let repaired = store.load_cache_index(&proj).unwrap();
    assert_eq!(repaired.entries.len(), 1);
    assert_eq!(repaired.entries[0].digest, digest4);

    // 6. daypack clean (include_home = false) removes cache-index.toml while preserving home & shared.
    daypack.clean(ws.path(), false).expect("clean project");
    assert!(
        !proj.cache_index_path.exists(),
        "daypack clean must remove cache-index.toml"
    );
    assert!(shared_path1.join("bin/rustc").is_file());
}

// ---------------------------------------------------------------------------
// INV-16: `--share-mode=image` Dual Artifact & `launch = false` Image Skip
// ---------------------------------------------------------------------------

// Checks INV-16: In ShareMode::Image, cache=true launch=true layers retain shared/.../content/ AND build OCI image.ref; cache=true launch=false layers retain content/ with 0 build_layer_image calls; Repo B hydrates both from content/ with 0 build_layer_image calls and mounts launch=true via Image backing.
#[test]
fn test_inv16_image_mode_retains_content_for_cache_and_skips_launch_false_image() {
    let repo_a = TempDir::new("inv16-repo-a");
    let repo_b = TempDir::new("inv16-repo-b");
    let data = TempDir::new("inv16-data");
    let bp = TempDir::new("inv16-bp");
    let bins = TempDir::new("inv16-bins");
    write_fixture_buildpack(bp.path(), "hone/mise", "0.1.0");
    let fake_elf = write_fake_elf(bins.path(), "daypack");

    for ws in [repo_a.path(), repo_b.path()] {
        fs::write(ws.join(".mise-cli"), "2026.12.0\n").unwrap();
        fs::write(ws.join(".rust-spec"), "1.85.0\n").unwrap();
    }

    let rt = FakeRuntime::new(FakeScenario::SharedCacheToolchain);
    let daypack = Daypack::new(Store::new(data.path()), rt.clone());

    let opts = |ws: &Path| BuildOptions {
        workspace: ws.to_path_buf(),
        overrides: CliBuildOverrides {
            buildpacks: vec![bp.path().display().to_string()],
            ..Default::default()
        },
        share_mode: ShareMode::Image,
        quiet: true,
        creator_mode: CreatorMode::Binary(fake_elf.clone()),
    };

    // Repo A cold build in Image mode: only tool-rust builds an OCI image (0 for launch=false mise).
    let rep_a = daypack
        .build(&opts(repo_a.path()))
        .expect("repo A image build");
    assert_eq!(
        rt.state().built_images.len(),
        1,
        "only launch=true tool-rust should trigger build_layer_image (not launch=false mise)"
    );
    let rust_a = rep_a
        .layers
        .iter()
        .find(|l| l.layer == "tool-rust")
        .unwrap();
    let rust_digest = match &rust_a.backing {
        LayerBacking::Image { digest, .. } => digest.clone(),
        other => panic!("expected Image backing for tool-rust, got {other:?}"),
    };
    let mise_a = rep_a.layers.iter().find(|l| l.layer == "mise").unwrap();
    let mise_digest = match &mise_a.backing {
        LayerBacking::Bind { digest, .. } => digest.clone(),
        other => panic!("expected Bind/content backing for launch=false mise, got {other:?}"),
    };

    let rust_entry = data
        .path()
        .join("shared/hone_mise/tool-rust")
        .join(&rust_digest);
    assert!(rust_entry.join("content/bin/rustc").is_file());
    assert!(rust_entry.join("image.ref").is_file());

    let mise_entry = data.path().join("shared/hone_mise/mise").join(&mise_digest);
    assert!(mise_entry.join("content/bin/mise").is_file());
    assert!(
        !mise_entry.join("image.ref").exists(),
        "launch=false layer must not write image.ref"
    );

    // Repo B in Image mode: hydrates BOTH from shared/.../content/ with 0 new image builds!
    let rep_b = daypack
        .build(&opts(repo_b.path()))
        .expect("repo B image build");
    assert_eq!(
        rt.state().built_images.len(),
        1,
        "Repo B reuse must perform 0 additional build_layer_image calls"
    );
    let reused_b = rt.state().builder_reused_layers.last().unwrap().clone();
    assert!(reused_b.contains("mise"));
    assert!(reused_b.contains("tool-rust"));
    assert_eq!(
        rep_b.manifest.layers.len(),
        1,
        "manifest.toml must contain only launch=true tool-rust"
    );
    assert!(matches!(
        &rep_b.manifest.layers[0].backing,
        LayerBacking::Image { digest, .. } if digest == &rust_digest
    ));
}

// ---------------------------------------------------------------------------
// INV-17: CNB 8-Row Compliance (`build=true, cache=false`) & Atomic Hydration
// ---------------------------------------------------------------------------

// Checks INV-17: build=true, cache=false layers are never promoted to shared/ or restored; cache=true layer missing its directory at export is never falsely marked Reused; failed Store::hydrate_shared_layer leaves neither <layer>.toml nor partial directory contents.
#[test]
fn test_inv17_cnb_eight_row_compliance_and_atomic_hydration() {
    let repo_a = TempDir::new("inv17-repo-a");
    let data = TempDir::new("inv17-data");
    let bp = TempDir::new("inv17-bp");
    let bins = TempDir::new("inv17-bins");
    write_fixture_buildpack(bp.path(), "hone/mise", "0.1.0");
    let fake_elf = write_fake_elf(bins.path(), "daypack");

    // 1. build=true, cache=false, launch=true, daypack_share=true must stay project-local (not in shared/).
    fs::write(repo_a.path().join(".ephemeral-build"), "1").unwrap();
    let rt = FakeRuntime::new(FakeScenario::SharedCacheToolchain);
    let store = Store::new(data.path());
    let daypack = Daypack::new(store.clone(), rt.clone());

    let opts = BuildOptions {
        workspace: repo_a.path().to_path_buf(),
        overrides: CliBuildOverrides {
            buildpacks: vec![bp.path().display().to_string()],
            ..Default::default()
        },
        share_mode: ShareMode::Bind,
        quiet: true,
        creator_mode: CreatorMode::Binary(fake_elf),
    };

    let rep1 = daypack.build(&opts).expect("ephemeral build");
    let eph = rep1
        .layers
        .iter()
        .find(|l| l.layer == "ephemeral-shared")
        .expect("ephemeral launch layer present");
    assert!(
        matches!(eph.backing, LayerBacking::Local { .. }),
        "build=true, cache=false layer must not be promoted to shared/"
    );
    assert!(
        !data
            .path()
            .join("shared/hone_mise/ephemeral-shared")
            .exists()
    );

    // 2. cache=true, launch=true layer whose directory is deleted during bin/build MUST fail loudly
    //    (matching upstream lifecycle/phase/exporter.go:398), never falsely marked Reused.
    fs::write(repo_a.path().join(".rust-spec"), "1.85.0\n").unwrap();
    fs::write(repo_a.path().join(".delete-rust-dir"), "1").unwrap();
    let missing_err = daypack
        .build(&opts)
        .expect_err("cache=true, launch=true with missing directory must fail export");
    assert!(
        matches!(missing_err, DaypackError::InvalidConfig(_)),
        "expected InvalidConfig for missing cache=true launch=true dir, got {missing_err:?}"
    );

    // 3. Store::hydrate_shared_layer with missing source content_dir obeys spec/buildpack.md:348-350 ("both or neither").
    let staging = TempDir::new("inv17-hydrate-fail");
    let bp_dir = staging.path().join("hone_mise");
    fs::create_dir_all(&bp_dir).unwrap();
    let layer_toml: LayerToml = toml::from_str(
        "[types]\nbuild = true\ncache = true\nlaunch = true\n\n[metadata]\nversion = \"1.85.0\"\n",
    )
    .unwrap();
    let err = store
        .hydrate_shared_layer(
            &staging.path().join("does-not-exist"),
            &bp_dir,
            "tool-rust",
            &layer_toml,
            None,
        )
        .unwrap_err();
    assert!(matches!(err, DaypackError::Io { .. }));
    assert!(
        !bp_dir.join("tool-rust.toml").exists(),
        "failed hydration must not leave behind <layer>.toml"
    );
    assert!(
        !bp_dir.join("tool-rust").exists(),
        "failed hydration must not leave behind partial <layer>/"
    );
}

// ---------------------------------------------------------------------------
// INV-18: `010` Security Boundary, Pure `/layers`, & Hydration Anti-Spoofing
// ---------------------------------------------------------------------------

// Checks INV-18: Neither creator-lite nor builder ever mounts shared/, exported/, or cache-index.toml; /layers contains zero hidden/non-CNB files; run_creator_lite returns Err if detector/builder exits 75; SharedLayersToml & SharedLayerEntry reject unknown fields.
#[test]
fn test_inv18_hydration_security_boundary_and_anti_spoofing() {
    use std::os::unix::fs::PermissionsExt;

    let repo_a = TempDir::new("inv18-repo-a");
    let repo_b = TempDir::new("inv18-repo-b");
    let data = TempDir::new("inv18-data");
    let bp = TempDir::new("inv18-bp");
    let bins = TempDir::new("inv18-bins");
    write_fixture_buildpack(bp.path(), "hone/mise", "0.1.0");
    let fake_elf = write_fake_elf(bins.path(), "daypack");

    fs::write(repo_a.path().join(".rust-spec"), "1.85.0\n").unwrap();
    fs::write(repo_b.path().join(".rust-spec"), "1.85.0\n").unwrap();

    let rt = FakeRuntime::new(FakeScenario::SharedCacheToolchain);
    let store = Store::new(data.path());
    let daypack = Daypack::new(store.clone(), rt.clone());

    let opts = |ws: &Path| BuildOptions {
        workspace: ws.to_path_buf(),
        overrides: CliBuildOverrides {
            buildpacks: vec![bp.path().display().to_string()],
            ..Default::default()
        },
        share_mode: ShareMode::Bind,
        quiet: true,
        creator_mode: CreatorMode::Binary(fake_elf.clone()),
    };

    daypack.build(&opts(repo_a.path())).expect("repo A build");
    rt.clear_run_specs();
    daypack
        .build(&opts(repo_b.path()))
        .expect("repo B hydrated build");

    // 1. Neither container #1 (creator-lite) nor container #2 (builder) ever mounts shared/, exported/, or cache-index.toml.
    let shared_root = data.path().join("shared");
    let proj_b = store.project_paths(repo_b.path()).unwrap();
    assert_eq!(rt.state().run_specs.len(), 2);
    for spec in &rt.state().run_specs {
        for mount in &spec.mounts {
            if let MountKind::Bind { source } = &mount.kind {
                assert!(
                    !source.starts_with(&shared_root),
                    "build container must never mount shared/: {source:?}"
                );
                assert!(
                    !source.starts_with(&proj_b.exported_dir),
                    "build container must never mount exported/: {source:?}"
                );
                assert_ne!(
                    source, &proj_b.cache_index_path,
                    "build container must never mount cache-index.toml"
                );
            }
        }
    }

    // 2. Pure /layers: zero dotfiles / hidden files inside projects/B/layers/.
    for entry in fs::read_dir(&proj_b.layers_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.starts_with('.'),
            "unexpected hidden file in /layers: {name}"
        );
    }

    // 3. Hostile builder exiting with HYDRATION_EXIT_CODE (75) must return Err(ContainerFailed), NEVER Ok(NeedsHydration).
    let tmp = TempDir::new("inv18-spoof-75");
    let layers = tmp.path().join("layers");
    fs::create_dir_all(&layers).unwrap();
    fs::write(
        layers.join("analyzed.toml"),
        "[run-image]\nimage = \"base\"\n[run-image.target]\nos = \"linux\"\narch = \"amd64\"\n",
    )
    .unwrap();
    let detector = tmp.path().join("detector");
    let hostile_builder = tmp.path().join("builder");
    fs::write(
        &detector,
        format!(
            "#!/bin/sh\nprintf '[[group]]\\nid = \"hone/mise\"\\nversion = \"0.1.0\"\\n' > \"{}/group.toml\"\n",
            layers.display()
        ),
    )
    .unwrap();
    fs::write(
        &hostile_builder,
        format!("#!/bin/sh\nexit {HYDRATION_EXIT_CODE}\n"),
    )
    .unwrap();
    fs::set_permissions(&detector, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&hostile_builder, fs::Permissions::from_mode(0o755)).unwrap();

    let err = creator::run_creator_lite(&CreatorLiteOptions {
        layers_dir: layers,
        cache_dir: None,
        detector_path: detector,
        builder_path: hostile_builder,
    })
    .unwrap_err();
    assert!(matches!(
        err,
        DaypackError::ContainerFailed {
            command,
            exit_code: Some(code),
            ..
        } if command == "builder" && code == HYDRATION_EXIT_CODE
    ));

    // 4. SharedLayersToml and SharedLayerEntry reject unknown fields (deny_unknown_fields).
    assert!(
        toml::from_str::<SharedLayersToml>("unknown_top = true\n").is_err(),
        "SharedLayersToml must reject unknown fields"
    );
    assert!(
        toml::from_str::<SharedLayerEntry>(
            "id = \"s0\"\nbuildpack = \"hone_mise\"\nname = \"tool-rust\"\nunknown_nested = 1\n"
        )
        .is_err(),
        "SharedLayerEntry must reject unknown fields"
    );
}
