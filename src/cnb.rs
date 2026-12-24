use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{DaypackError, Result};
use crate::fsutil;

/// Default CNB Platform API version spoken by `daypack` (matching `lifecycle v0.21.29`).
pub const PLATFORM_API: &str = "0.15";

/// CNB execution environment set for `detect` and `build`.
pub const EXEC_ENV_DEVELOPMENT: &str = "development";

/// Default local base image tag built from `daypack/Containerfile`.
pub const DEFAULT_BASE_IMAGE: &str = "localhost/daypack-base:fedora44";

/// Escapes a CNB buildpack ID for filesystem paths by replacing `/` with `_`.
pub fn escape_buildpack_id(id: &str) -> String {
    id.replace('/', "_")
}

/// Validates that `name` is safe both as an environment variable name and as a single filename
/// inside `/platform/env` (preventing path traversal from `project.toml` or CLI `-e`).
pub fn validate_env_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains('=') || name.contains('\0') {
        return Err(DaypackError::InvalidConfig(format!(
            "invalid env var name `{name}`"
        )));
    }
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(part)), None) if part == std::ffi::OsStr::new(name) => Ok(()),
        _ => Err(DaypackError::InvalidConfig(format!(
            "env var name `{name}` must be a single filename component, not a path"
        ))),
    }
}

/// Parsed subset of a CNB `buildpack.toml` descriptor (`[buildpack]` + `api`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildpackDescriptor {
    /// Buildpack API version (e.g. `"0.12"`).
    pub api: String,
    /// Buildpack identity table.
    pub buildpack: BuildpackInfo,
}

/// `[buildpack]` identity fields in `buildpack.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildpackInfo {
    /// Buildpack ID (e.g. `"hone/toy-jq"`).
    pub id: String,
    /// Buildpack version (e.g. `"0.1.0"`).
    pub version: String,
    /// Optional human-readable buildpack name.
    pub name: Option<String>,
}

/// Parsed subset of CNB Project Descriptor `project.toml` (`spec/extensions/project-descriptor.md`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDescriptor {
    /// `[io.buildpacks]` configuration table.
    #[serde(default)]
    pub io: ProjectIoTable,
}

/// Wrapper table for `[io.buildpacks]` inside `project.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectIoTable {
    /// Buildpacks section.
    #[serde(default)]
    pub buildpacks: ProjectBuildpacksTable,
}

/// `[io.buildpacks]` fields in `project.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectBuildpacksTable {
    /// Optional default builder image reference.
    pub builder: Option<String>,
    /// Optional ordered buildpack group entries (`[[io.buildpacks.group]]`).
    #[serde(default)]
    pub group: Vec<ProjectGroupEntry>,
    /// Optional build-time configuration (`[io.buildpacks.build]`).
    #[serde(default)]
    pub build: ProjectBuildSection,
}

/// A single `[[io.buildpacks.group]]` entry in `project.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectGroupEntry {
    /// Buildpack ID (when referencing a buildpack already present in the builder).
    pub id: Option<String>,
    /// Buildpack version (optional when referencing a builder buildpack).
    pub version: Option<String>,
    /// Local path or `file://` URI to a buildpack directory (resolved relative to `workspace`).
    pub uri: Option<String>,
    /// Whether this buildpack is optional during detection.
    #[serde(default)]
    pub optional: bool,
}

/// `[io.buildpacks.build]` table inside `project.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectBuildSection {
    /// Build-time environment variables (`[[io.buildpacks.build.env]]`).
    #[serde(default)]
    pub env: Vec<EnvVar>,
}

/// Key/value environment variable entry in `project.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVar {
    /// Environment variable name.
    pub name: String,
    /// Environment variable value.
    pub value: String,
}

/// A resolved buildpack reference ready for mounting and `order.toml` generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildpackRef {
    /// Local directory buildpack mounted read-only at `/cnb/buildpacks/<escaped-id>/<version>`.
    LocalDir {
        /// Canonical host path to the buildpack directory.
        path: PathBuf,
        /// Buildpack ID read from `buildpack.toml`.
        id: String,
        /// Buildpack version read from `buildpack.toml`.
        version: String,
        /// Whether marked optional in `order.toml`.
        optional: bool,
    },
    /// Buildpack already baked into the target builder image's `/cnb/buildpacks/`.
    BuilderProvided {
        /// Buildpack ID.
        id: String,
        /// Optional buildpack version.
        version: Option<String>,
        /// Whether marked optional in `order.toml`.
        optional: bool,
    },
}

/// CLI overrides supplied to `daypack build`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliBuildOverrides {
    /// Optional `--builder <image>` override.
    pub builder: Option<String>,
    /// Ordered `-b` / `--buildpack` overrides (local dir paths, `file://...`, `urn:cnb:builder:<id>`, or `id[@version]`).
    pub buildpacks: Vec<String>,
    /// `--env KEY=VAL` build-time environment overrides.
    pub env: BTreeMap<String, String>,
}

/// Resolved build inputs after applying `CLI > project.toml > builder defaults` precedence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBuildConfig {
    /// Container image to run for `detect`, `build`, and `launch`.
    pub image: String,
    /// Explicit buildpack group override; when `None`, no `<layers>/order.toml` is written so `detector` uses `/cnb/order.toml`.
    pub buildpacks: Option<Vec<BuildpackRef>>,
    /// Merged `/platform/env` variables (CLI overrides `project.toml` on key collision).
    pub env: BTreeMap<String, String>,
}

/// CNB `order.toml` (`spec/platform.md#ordertoml-toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderToml {
    /// Ordered detection groups.
    pub order: Vec<OrderEntry>,
}

/// A single `[[order]]` group in `order.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderEntry {
    /// Buildpacks belonging to this detection group.
    pub group: Vec<OrderBuildpack>,
}

/// A buildpack item inside `[[order.group]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderBuildpack {
    /// Buildpack ID.
    pub id: String,
    /// Optional buildpack version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub optional: bool,
}

/// CNB `group.toml` written by `detector` (`spec/platform.md#grouptoml-toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupToml {
    /// Winning buildpack group.
    #[serde(default)]
    pub group: Vec<GroupElement>,
}

/// A single `[[group]]` entry in `group.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupElement {
    /// Buildpack ID.
    pub id: String,
    /// Buildpack version.
    pub version: String,
    /// Optional Buildpack API version.
    pub api: Option<String>,
}

/// CNB `plan.toml` written by `detector` (`spec/platform.md#plantoml-toml`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PlanToml {
    /// Resolved build plan entries.
    #[serde(default)]
    pub entries: Vec<PlanEntry>,
}

/// A single `[[entries]]` item in `plan.toml` (supports both Platform API `requires`/`providers` and flat metadata).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PlanEntry {
    /// Optional top-level dependency name (when flat buildpack-plan format is used).
    #[serde(default)]
    pub name: String,
    /// Free-form top-level dependency metadata.
    #[serde(default)]
    pub metadata: toml::Table,
    /// Platform API providers (`[[entries.providers]]`).
    #[serde(default)]
    pub providers: Vec<PlanProvider>,
    /// Platform API dependency requirements (`[[entries.requires]]`).
    #[serde(default)]
    pub requires: Vec<PlanRequire>,
}

/// A `[[entries.providers]]` element in Platform API `plan.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanProvider {
    /// Provider buildpack or extension ID.
    pub id: String,
    /// Provider version.
    #[serde(default)]
    pub version: String,
    /// Whether this provider is an image extension.
    #[serde(default)]
    pub extension: bool,
}

/// A `[[entries.requires]]` element in Platform API `plan.toml`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PlanRequire {
    /// Required dependency name (e.g. `"jq"`).
    pub name: String,
    /// Free-form requirement metadata (e.g. `version = "1.7.1"`).
    #[serde(default)]
    pub metadata: toml::Table,
}

/// CNB `analyzed.toml` written by `analyze`, updated by `restore`, and read by `detector`/`builder`/`export`
/// (`spec/platform.md#analyzedtoml-toml`, `lifecycle/platform/files/analyzed.go:13-29`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalyzedToml {
    /// Target run-image metadata so `detector`/`builder` populate `CNB_TARGET_*`.
    #[serde(rename = "run-image")]
    pub run_image: AnalyzedRunImage,
    /// Optional `[metadata]` table carrying previous/restored launch layer metadata and opaque handles (`sha`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<AnalyzedLayersMetadata>,
}

/// `[metadata]` table inside `analyzed.toml` (`lifecycle/platform/files/analyzed.go:67-76`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AnalyzedLayersMetadata {
    /// Per-buildpack launch layer metadata (`[[metadata.buildpacks]]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buildpacks: Vec<AnalyzedBuildpackMetadata>,
}

/// A `[[metadata.buildpacks]]` entry inside `analyzed.toml` (`lifecycle/buildpack/files.go:279-284`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AnalyzedBuildpackMetadata {
    /// Buildpack ID (`key` in CNB `spec/platform.md:1589`).
    pub key: String,
    /// Buildpack version.
    #[serde(default)]
    pub version: String,
    /// Launch layer entries keyed by layer name (`[metadata.buildpacks.layers.<name>]`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub layers: BTreeMap<String, AnalyzedLayerMetadata>,
}

/// A `[metadata.buildpacks.layers.<name>]` entry inside `analyzed.toml`
/// (`lifecycle/buildpack/files.go:286-289`, `lifecycle/buildpack/layermetadata.go:13-18`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AnalyzedLayerMetadata {
    /// Opaque handle or content digest identifying the backing layer artifact.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha: String,
    /// Free-form layer `[metadata]` table (`toml:"metadata"` in Go `lifecycle`).
    #[serde(default, skip_serializing_if = "toml::Table::is_empty")]
    pub metadata: toml::Table,
    /// Whether the layer is a build layer.
    #[serde(default)]
    pub build: bool,
    /// Whether the layer is a launch layer.
    #[serde(default)]
    pub launch: bool,
    /// Whether the layer is a cache layer.
    #[serde(default)]
    pub cache: bool,
}

/// `[run-image]` section of `analyzed.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzedRunImage {
    /// Run image reference.
    pub image: String,
    /// Target OS/architecture/optional distro data.
    pub target: TargetData,
}

/// `[run-image.target]` platform target metadata.
///
/// Leaving `distro` as `None` instructs unmodified `lifecycle` to infer distribution metadata
/// directly from the container image's `/etc/os-release` (`spec/platform.md:1311`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetData {
    /// Target OS (e.g. `"linux"`).
    pub os: String,
    /// Target CPU architecture in OCI format (e.g. `"amd64"`, `"arm64"`).
    pub arch: String,
    /// Optional target OS distribution info (`None` lets `lifecycle` read `/etc/os-release`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distro: Option<DistroData>,
}

/// `[run-image.target.distro]` distribution identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroData {
    /// Distro ID (e.g. `"fedora"`).
    pub name: String,
    /// Distro version (e.g. `"44"`).
    pub version: String,
}

/// CNB `<layer>.toml` Layer Content Metadata (`spec/buildpack.md#layer-content-metadata-toml`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LayerToml {
    /// Optional `[types]` flags (`None` when stripped before `build` per `spec/buildpack.md:314`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub types: Option<LayerTypes>,
    /// Free-form `[metadata]` table (including optional `daypack_share = true`).
    #[serde(default, skip_serializing_if = "toml::Table::is_empty")]
    pub metadata: toml::Table,
}

/// `[types]` table inside `<layer>.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerTypes {
    /// Available in launch environment.
    #[serde(default)]
    pub launch: bool,
    /// Available to subsequent buildpacks during build.
    #[serde(default)]
    pub build: bool,
    /// Persisted and restored across builds.
    #[serde(default)]
    pub cache: bool,
}

/// Returns a copy of `meta` with all `daypack_*` keys removed (identity-only metadata).
pub(crate) fn strip_daypack_keys(meta: &toml::Table) -> toml::Table {
    meta.iter()
        .filter(|(k, _)| !k.starts_with("daypack_"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Returns the non-empty `daypack_provides` binding declared in `metadata`, if present.
pub(crate) fn layer_provides(metadata: &toml::Table) -> Option<&str> {
    metadata
        .get("daypack_provides")
        .and_then(toml::Value::as_str)
        .filter(|s| !s.is_empty())
}

impl LayerToml {
    /// Returns a clone of this layer metadata with `[types]` removed (`spec/buildpack.md:314`).
    pub fn without_types(&self) -> Self {
        Self {
            types: None,
            metadata: self.metadata.clone(),
        }
    }

    /// Returns identity metadata with all `daypack_*` keys stripped.
    pub(crate) fn identity_metadata(&self) -> toml::Table {
        strip_daypack_keys(&self.metadata)
    }

    /// Returns `true` when `[metadata] daypack_share = true` is explicitly set.
    pub fn is_daypack_shareable(&self) -> bool {
        self.metadata
            .get("daypack_share")
            .and_then(toml::Value::as_bool)
            .unwrap_or(false)
    }

    /// Returns resolved [`LayerTypes`] flags, treating missing `[types]` as all `false`.
    pub fn flags(&self) -> LayerTypes {
        self.types.clone().unwrap_or_default()
    }
}

/// Parsed subset of `/layers/config/metadata.toml` written by `builder` (`spec/platform.md#metadatatoml-toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchMetadataToml {
    /// Buildpacks that participated in the build.
    #[serde(default)]
    pub buildpacks: Vec<LaunchBuildpackMetadata>,
}

/// A `[[buildpacks]]` entry in `config/metadata.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchBuildpackMetadata {
    /// Buildpack ID.
    pub id: String,
    /// Buildpack version.
    pub version: String,
    /// Buildpack API version.
    pub api: Option<String>,
}

/// Reads and parses `project.toml` from `workspace` if present, returning `Ok(None)` when absent.
pub fn load_project_descriptor(workspace: &Path) -> Result<Option<ProjectDescriptor>> {
    let path = workspace.join("project.toml");
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(fsutil::read_toml(&path)?))
}

/// Reads and parses `buildpack.toml` inside a local buildpack directory.
pub fn load_buildpack_descriptor(bp_dir: &Path) -> Result<BuildpackDescriptor> {
    fsutil::read_toml(&bp_dir.join("buildpack.toml"))
}

/// Resolves builder image, buildpack group, and build env using `CLI > project.toml > default_builder`.
pub fn resolve_build_config(
    workspace: &Path,
    cli: &CliBuildOverrides,
    project: Option<&ProjectDescriptor>,
    default_builder: &str,
) -> Result<ResolvedBuildConfig> {
    let image = cli
        .builder
        .clone()
        .or_else(|| project.and_then(|p| p.io.buildpacks.builder.clone()))
        .unwrap_or_else(|| default_builder.to_string());

    let mut env = BTreeMap::new();
    if let Some(proj) = project {
        for var in &proj.io.buildpacks.build.env {
            validate_env_name(&var.name)?;
            env.insert(var.name.clone(), var.value.clone());
        }
    }
    for (k, v) in &cli.env {
        validate_env_name(k)?;
        env.insert(k.clone(), v.clone());
    }

    let buildpacks = if !cli.buildpacks.is_empty() {
        let mut resolved = Vec::with_capacity(cli.buildpacks.len());
        for raw in &cli.buildpacks {
            resolved.push(resolve_cli_buildpack(workspace, raw)?);
        }
        Some(resolved)
    } else if let Some(proj) = project.filter(|p| !p.io.buildpacks.group.is_empty()) {
        let mut resolved = Vec::with_capacity(proj.io.buildpacks.group.len());
        for entry in &proj.io.buildpacks.group {
            resolved.push(resolve_project_group_entry(workspace, entry)?);
        }
        Some(resolved)
    } else {
        None
    };

    Ok(ResolvedBuildConfig {
        image,
        buildpacks,
        env,
    })
}

/// Builds a CNB `order.toml` containing a single group from resolved buildpack refs.
pub fn build_order_toml(buildpacks: &[BuildpackRef]) -> OrderToml {
    let group = buildpacks
        .iter()
        .map(|bp| match bp {
            BuildpackRef::LocalDir {
                id,
                version,
                optional,
                ..
            } => OrderBuildpack {
                id: id.clone(),
                version: Some(version.clone()),
                optional: *optional,
            },
            BuildpackRef::BuilderProvided {
                id,
                version,
                optional,
            } => OrderBuildpack {
                id: id.clone(),
                version: version.clone(),
                optional: *optional,
            },
        })
        .collect();
    OrderToml {
        order: vec![OrderEntry { group }],
    }
}

fn load_local_buildpack(resolved_path: PathBuf, optional: bool) -> Result<BuildpackRef> {
    let canonical = fs::canonicalize(&resolved_path).map_err(fsutil::io_err(&resolved_path))?;
    let desc = load_buildpack_descriptor(&canonical)?;
    Ok(BuildpackRef::LocalDir {
        path: canonical,
        id: desc.buildpack.id,
        version: desc.buildpack.version,
        optional,
    })
}

// CLI `-b` paths resolve against the current working directory first (matching `pack`),
// falling back to `workspace` if only present there.
fn resolve_cli_local_dir(workspace: &Path, raw: &str) -> Result<BuildpackRef> {
    let stripped = raw.strip_prefix("file://").unwrap_or(raw);
    let candidate = Path::new(stripped);
    let resolved_path = if candidate.is_absolute() || candidate.is_dir() {
        candidate.to_path_buf()
    } else {
        workspace.join(candidate)
    };
    load_local_buildpack(resolved_path, false)
}

// `project.toml` `uri` paths resolve strictly relative to `workspace` (unless absolute).
fn resolve_project_local_dir(workspace: &Path, raw: &str, optional: bool) -> Result<BuildpackRef> {
    let stripped = raw.strip_prefix("file://").unwrap_or(raw);
    let candidate = Path::new(stripped);
    let resolved_path = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        workspace.join(candidate)
    };
    load_local_buildpack(resolved_path, optional)
}

fn resolve_cli_buildpack(workspace: &Path, raw: &str) -> Result<BuildpackRef> {
    if let Some(id_spec) = raw.strip_prefix("urn:cnb:builder:") {
        return parse_builder_id_ref(id_spec);
    }

    if raw.starts_with("file://") {
        return resolve_cli_local_dir(workspace, raw);
    }

    let direct_path = Path::new(raw);
    if direct_path.is_dir() || workspace.join(direct_path).is_dir() {
        return resolve_cli_local_dir(workspace, raw);
    }

    // Explicit filesystem path shapes (absolute, `./`, `../`) that do not exist on disk
    // fail immediately as missing paths rather than being misread as buildpack IDs.
    if matches!(
        direct_path.components().next(),
        Some(Component::RootDir | Component::Prefix(_) | Component::CurDir | Component::ParentDir)
    ) {
        return resolve_cli_local_dir(workspace, raw);
    }

    parse_builder_id_ref(raw)
}

fn parse_builder_id_ref(raw: &str) -> Result<BuildpackRef> {
    let (id, version) = match raw.split_once('@') {
        Some((id, ver)) if !id.is_empty() && !ver.is_empty() => {
            (id.to_string(), Some(ver.to_string()))
        }
        Some(_) => {
            return Err(DaypackError::InvalidConfig(format!(
                "invalid buildpack reference `{raw}`"
            )));
        }
        None if !raw.is_empty() => (raw.to_string(), None),
        None => {
            return Err(DaypackError::InvalidConfig(
                "empty buildpack reference".to_string(),
            ));
        }
    };

    Ok(BuildpackRef::BuilderProvided {
        id,
        version,
        optional: false,
    })
}

fn resolve_project_group_entry(
    workspace: &Path,
    entry: &ProjectGroupEntry,
) -> Result<BuildpackRef> {
    if let Some(uri) = &entry.uri {
        return resolve_project_local_dir(workspace, uri, entry.optional);
    }
    if let Some(id) = &entry.id {
        return Ok(BuildpackRef::BuilderProvided {
            id: id.clone(),
            version: entry.version.clone(),
            optional: entry.optional,
        });
    }
    Err(DaypackError::InvalidConfig(
        "project.toml [[io.buildpacks.group]] entry must specify `uri` or `id`".to_string(),
    ))
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_id_replaces_slashes() {
        assert_eq!(escape_buildpack_id("hone/toy-jq"), "hone_toy-jq");
        assert_eq!(escape_buildpack_id("a/b/c"), "a_b_c");
    }

    #[test]
    fn validate_env_name_blocks_path_traversal_and_invalid_names() {
        assert!(validate_env_name("TOY_JQ_VERSION").is_ok());
        assert!(validate_env_name("FOO.BAR").is_ok());

        for bad in [
            "",
            "/home/you/.bashrc",
            "../../.bashrc",
            "../escape",
            "foo/bar",
            "FOO/",
            "FOO/.",
            ".",
            "..",
            "FOO=BAR",
            "FOO\0BAR",
        ] {
            let err = validate_env_name(bad).unwrap_err();
            assert!(
                matches!(err, DaypackError::InvalidConfig(_)),
                "expected InvalidConfig for `{bad}`, got {err:?}"
            );
        }
    }

    #[test]
    fn resolve_build_config_rejects_malicious_project_toml_env_name() {
        let proj = ProjectDescriptor {
            io: ProjectIoTable {
                buildpacks: ProjectBuildpacksTable {
                    build: ProjectBuildSection {
                        env: vec![EnvVar {
                            name: "/home/you/.bashrc".to_string(),
                            value: "pwned".to_string(),
                        }],
                    },
                    ..Default::default()
                },
            },
        };
        let err = resolve_build_config(
            Path::new("/tmp"),
            &CliBuildOverrides::default(),
            Some(&proj),
            DEFAULT_BASE_IMAGE,
        )
        .unwrap_err();
        assert!(matches!(err, DaypackError::InvalidConfig(_)));
    }

    #[test]
    fn layer_toml_helpers_follow_cnb_spec() {
        let mut metadata = toml::Table::new();
        metadata.insert("daypack_share".to_string(), toml::Value::Boolean(true));
        let layer = LayerToml {
            types: Some(LayerTypes {
                launch: true,
                build: false,
                cache: false,
            }),
            metadata,
        };
        assert!(layer.is_daypack_shareable());
        assert_eq!(
            layer.flags(),
            LayerTypes {
                launch: true,
                build: false,
                cache: false,
            }
        );

        let stripped = layer.without_types();
        assert!(stripped.types.is_none());
        assert_eq!(stripped.flags(), LayerTypes::default());
        assert!(stripped.is_daypack_shareable());
    }

    #[test]
    fn resolve_builder_provided_cli_ref() {
        let resolved = resolve_cli_buildpack(Path::new("/tmp"), "paketo-buildpacks/rust@1.2.3")
            .expect("parse id@ver");
        assert_eq!(
            resolved,
            BuildpackRef::BuilderProvided {
                id: "paketo-buildpacks/rust".to_string(),
                version: Some("1.2.3".to_string()),
                optional: false,
            }
        );

        let urn = resolve_cli_buildpack(Path::new("/tmp"), "urn:cnb:builder:hone/toy-jq@0.1.0")
            .expect("parse urn:cnb:builder");
        assert_eq!(
            urn,
            BuildpackRef::BuilderProvided {
                id: "hone/toy-jq".to_string(),
                version: Some("0.1.0".to_string()),
                optional: false,
            }
        );
    }

    #[test]
    fn build_order_omits_false_optional_and_none_version() {
        let order = build_order_toml(&[BuildpackRef::BuilderProvided {
            id: "hone/toy-jq".to_string(),
            version: None,
            optional: false,
        }]);
        let rendered = toml::to_string(&order).expect("serialize order.toml");
        assert!(rendered.contains("id = \"hone/toy-jq\""));
        assert!(!rendered.contains("optional"));
        assert!(!rendered.contains("version"));
    }
}
