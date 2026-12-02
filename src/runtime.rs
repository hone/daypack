use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{DaypackError, Result};
use crate::fsutil;

static CONTAINERFILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Mount transport used to expose a host path or OCI image inside a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountKind {
    /// Host bind mount.
    Bind {
        /// Absolute host source path (file or directory).
        source: PathBuf,
    },
    /// Local OCI image mount (`--mount type=image,...`).
    Image {
        /// Local OCI image reference (e.g. `localhost/cnb-layer/<sha256>`).
        reference: String,
    },
}

/// A single container mount specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    /// Transport and source for the mount.
    pub kind: MountKind,
    /// Absolute destination path inside the container.
    pub destination: PathBuf,
    /// Whether the mount is read-only.
    pub read_only: bool,
}

/// Controls how container standard streams are wired by [`ContainerRuntime::run`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ContainerStdio {
    /// Capture stdout and stderr into [`ContainerOutput`] without printing (`--quiet` / programmatic use).
    #[default]
    Capture,
    /// Stream stdout and stderr live to the terminal without allocating a TTY (default for `detect`/`build`).
    Stream,
    /// Inherit stdin/stdout/stderr interactively (`-i`, plus `-t` when `stdin().is_terminal()`; used by `shell`/`exec`).
    Interactive,
}

/// Complete, runtime-agnostic specification for invoking a one-shot container via [`ContainerRuntime::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSpec {
    /// OCI image reference to run.
    pub image: String,
    /// Optional container entrypoint override (e.g. `/cnb/lifecycle/detector`).
    pub entrypoint: Option<String>,
    /// Arguments passed to the entrypoint.
    pub args: Vec<String>,
    /// Environment variables passed into the container (`KEY=VALUE`).
    pub env: BTreeMap<String, String>,
    /// Container working directory (`--workdir`).
    pub workdir: Option<PathBuf>,
    /// Bind and OCI image mounts applied to the container.
    pub mounts: Vec<MountSpec>,
    /// Standard stream wiring mode (`Capture`, `Stream`, or `Interactive`).
    pub stdio: ContainerStdio,
}

/// Result returned by [`ContainerRuntime::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerOutput {
    /// Exit code returned by the container process (`0` on success).
    pub exit_code: i32,
    /// Captured stdout (empty when `stdio != ContainerStdio::Capture`).
    pub stdout: String,
    /// Captured stderr (empty when `stdio != ContainerStdio::Capture`).
    pub stderr: String,
}

/// Normalizes a local OCI image reference by stripping an implicit `:latest` tag.
pub fn normalize_image_ref(reference: &str) -> &str {
    reference.strip_suffix(":latest").unwrap_or(reference)
}

/// Abstraction over the container runtime (`podman` in production, fake in contract tests).
pub trait ContainerRuntime: Send + Sync {
    /// Executes a container described by `spec` and returns its exit status and captured output.
    fn run(&self, spec: &ContainerSpec) -> Result<ContainerOutput>;

    /// Builds a single-layer `FROM scratch` OCI image from `layer_dir` tagged as `image_ref`.
    fn build_layer_image(&self, layer_dir: &Path, image_ref: &str) -> Result<()>;

    /// Returns the subset of `image_refs` that currently exist in local container image storage,
    /// normalized via [`normalize_image_ref`].
    ///
    /// Implementations should batch lookups into a single runtime call (e.g., `podman image inspect`)
    /// and avoid spawning a subprocess when `image_refs` is empty.
    fn existing_images(&self, image_refs: &[String]) -> Result<BTreeSet<String>>;

    /// Pulls `image_ref` from a remote registry into local container image storage.
    fn pull_image(&self, image_ref: &str) -> Result<()>;
}

/// Rootless Podman implementation of [`ContainerRuntime`].
#[derive(Debug, Clone)]
pub struct PodmanRuntime {
    /// Executable name or path for `podman` (defaults to `"podman"`).
    binary: PathBuf,
}

impl PodmanRuntime {
    /// Creates a [`PodmanRuntime`] targeting the default `podman` binary on `PATH`.
    pub fn new() -> Self {
        Self {
            binary: PathBuf::from("podman"),
        }
    }

    /// Creates a [`PodmanRuntime`] targeting an explicit `podman` binary path.
    pub fn with_binary(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Renders the exact `podman run` CLI argument vector for `spec`, validating mount values
    /// against `,` injection (pure helper for diagnostics/testing).
    pub fn build_run_args(spec: &ContainerSpec, stdin_is_tty: bool) -> Result<Vec<String>> {
        let mut args = vec![
            "run".to_string(),
            "--rm".to_string(),
            "--userns=keep-id".to_string(),
            "--security-opt".to_string(),
            "label=disable".to_string(),
        ];

        if spec.stdio == ContainerStdio::Interactive {
            args.push("-i".to_string());
            if stdin_is_tty {
                args.push("-t".to_string());
            }
        }

        if let Some(workdir) = &spec.workdir {
            args.push("--workdir".to_string());
            args.push(workdir.to_string_lossy().into_owned());
        }

        for (k, v) in &spec.env {
            args.push("-e".to_string());
            args.push(format!("{k}={v}"));
        }

        for mount in &spec.mounts {
            let dst = mount.destination.to_string_lossy();
            reject_comma_in_mount(&dst, "mount destination")?;
            let mount_arg = match &mount.kind {
                MountKind::Bind { source } => {
                    let src = source.to_string_lossy();
                    reject_comma_in_mount(&src, "bind mount source")?;
                    if mount.read_only {
                        format!("type=bind,src={src},dst={dst},ro=true")
                    } else {
                        format!("type=bind,src={src},dst={dst}")
                    }
                }
                MountKind::Image { reference } => {
                    reject_comma_in_mount(reference, "image mount reference")?;
                    if mount.read_only {
                        format!("type=image,src={reference},dst={dst},rw=false")
                    } else {
                        format!("type=image,src={reference},dst={dst},rw=true")
                    }
                }
            };
            args.push("--mount".to_string());
            args.push(mount_arg);
        }

        if let Some(entrypoint) = &spec.entrypoint {
            args.push("--entrypoint".to_string());
            args.push(entrypoint.clone());
        }

        args.push(spec.image.clone());
        args.extend(spec.args.iter().cloned());
        Ok(args)
    }
    /// Renders the exact `podman image inspect` CLI argument vector for `image_refs`
    /// (pure helper for diagnostics/testing).
    pub fn build_inspect_images_args(image_refs: &[String]) -> Vec<String> {
        let mut args = Vec::with_capacity(image_refs.len() + 4);
        args.extend([
            "image".to_string(),
            "inspect".to_string(),
            "--format".to_string(),
            "{{range .RepoTags}}{{.}}{{\"\\n\"}}{{end}}".to_string(),
        ]);
        args.extend(image_refs.iter().cloned());
        args
    }

    /// Renders the exact `podman pull` CLI argument vector for `image_ref`
    /// (pure helper for diagnostics/testing).
    pub fn build_pull_args(image_ref: &str) -> Vec<String> {
        vec!["pull".to_string(), image_ref.to_string()]
    }
}

impl Default for PodmanRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl ContainerRuntime for PodmanRuntime {
    fn run(&self, spec: &ContainerSpec) -> Result<ContainerOutput> {
        let stdin_is_tty = std::io::stdin().is_terminal();
        let args = Self::build_run_args(spec, stdin_is_tty)?;

        let mut cmd = Command::new(&self.binary);
        cmd.args(&args);

        match spec.stdio {
            ContainerStdio::Interactive => {
                let status = cmd
                    .stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .status()
                    .map_err(fsutil::io_err(&self.binary))?;
                Ok(ContainerOutput {
                    exit_code: fsutil::status_exit_code(status),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            ContainerStdio::Stream => {
                let status = cmd
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .status()
                    .map_err(fsutil::io_err(&self.binary))?;
                Ok(ContainerOutput {
                    exit_code: fsutil::status_exit_code(status),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            ContainerStdio::Capture => {
                let output = cmd.output().map_err(fsutil::io_err(&self.binary))?;
                Ok(ContainerOutput {
                    exit_code: fsutil::status_exit_code(output.status),
                    stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                })
            }
        }
    }

    fn build_layer_image(&self, layer_dir: &Path, image_ref: &str) -> Result<()> {
        let seq = CONTAINERFILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let cf_path = std::env::temp_dir().join(format!(
            "daypack-layer-{}-{seq}.Containerfile",
            std::process::id()
        ));
        fs::write(&cf_path, "FROM scratch\nCOPY . /\n").map_err(fsutil::io_err(&cf_path))?;
        let _cleanup = TempFileGuard(cf_path.clone());

        let output = Command::new(&self.binary)
            .args([
                "build",
                "-q",
                "--no-cache",
                "-t",
                image_ref,
                "-f",
                &cf_path.to_string_lossy(),
                &layer_dir.to_string_lossy(),
            ])
            .output()
            .map_err(fsutil::io_err(&self.binary))?;

        if !output.status.success() {
            return Err(DaypackError::ContainerFailed {
                command: format!("podman build {image_ref}"),
                exit_code: Some(fsutil::status_exit_code(output.status)),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            });
        }
        Ok(())
    }

    fn existing_images(&self, image_refs: &[String]) -> Result<BTreeSet<String>> {
        if image_refs.is_empty() {
            return Ok(BTreeSet::new());
        }

        const INSPECT_CHUNK_SIZE: usize = 256;
        let mut found = BTreeSet::new();

        for chunk in image_refs.chunks(INSPECT_CHUNK_SIZE) {
            let args = Self::build_inspect_images_args(chunk);
            let output = Command::new(&self.binary)
                .args(&args)
                .output()
                .map_err(fsutil::io_err(&self.binary))?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !is_only_missing_image_errors(&stderr) {
                    return Err(DaypackError::ContainerFailed {
                        command: "podman image inspect".to_string(),
                        exit_code: Some(fsutil::status_exit_code(output.status)),
                        stderr: stderr.into_owned(),
                    });
                }
            }

            let stdout = String::from_utf8_lossy(&output.stdout);
            for raw_line in stdout.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with("<none>") {
                    continue;
                }
                found.insert(normalize_image_ref(line).to_string());
            }
        }

        Ok(found)
    }

    fn pull_image(&self, image_ref: &str) -> Result<()> {
        let args = Self::build_pull_args(image_ref);
        let output = Command::new(&self.binary)
            .args(&args)
            .output()
            .map_err(fsutil::io_err(&self.binary))?;

        if !output.status.success() {
            return Err(DaypackError::ContainerFailed {
                command: "podman pull".to_string(),
                exit_code: Some(fsutil::status_exit_code(output.status)),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            });
        }
        Ok(())
    }
}

fn is_only_missing_image_errors(stderr: &str) -> bool {
    let mut saw_line = false;
    for raw in stderr.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        saw_line = true;
        let lower = line.to_ascii_lowercase();
        let is_missing = lower.contains("image not known")
            || lower.contains("no such image")
            || lower.contains("unable to find image");
        if !is_missing {
            return false;
        }
    }
    saw_line
}

fn reject_comma_in_mount(value: &str, label: &str) -> Result<()> {
    if value.contains(',') {
        return Err(DaypackError::InvalidConfig(format!(
            "{label} `{value}` contains `,`, which is not allowed in Podman `--mount` options"
        )));
    }
    Ok(())
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_run_args_formats_bind_image_label_disable_and_stdio_correctly() {
        let mut env = BTreeMap::new();
        env.insert("CNB_EXEC_ENV".to_string(), "development".to_string());

        let spec = ContainerSpec {
            image: "localhost/daypack-base:fedora44".to_string(),
            entrypoint: Some("/cnb/lifecycle/launcher".to_string()),
            args: vec!["--".to_string(), "bash".to_string()],
            env,
            workdir: Some(PathBuf::from("/workspace")),
            mounts: vec![
                MountSpec {
                    kind: MountKind::Bind {
                        source: PathBuf::from("/host/ws"),
                    },
                    destination: PathBuf::from("/workspace"),
                    read_only: false,
                },
                MountSpec {
                    kind: MountKind::Bind {
                        source: PathBuf::from("/host/shared/jq"),
                    },
                    destination: PathBuf::from("/layers/hone_toy-jq/jq"),
                    read_only: true,
                },
                MountSpec {
                    kind: MountKind::Image {
                        reference: "localhost/cnb-layer/abc123".to_string(),
                    },
                    destination: PathBuf::from("/layers/hone_toy-jq/jq-img"),
                    read_only: true,
                },
            ],
            stdio: ContainerStdio::Interactive,
        };

        let with_tty = PodmanRuntime::build_run_args(&spec, true).unwrap();
        assert!(with_tty.contains(&"--userns=keep-id".to_string()));
        assert!(with_tty.contains(&"--security-opt".to_string()));
        assert!(with_tty.contains(&"label=disable".to_string()));
        assert!(with_tty.contains(&"-i".to_string()));
        assert!(with_tty.contains(&"-t".to_string()));
        assert!(with_tty.contains(&"type=bind,src=/host/ws,dst=/workspace".to_string()));
        assert!(with_tty.contains(
            &"type=bind,src=/host/shared/jq,dst=/layers/hone_toy-jq/jq,ro=true".to_string()
        ));
        assert!(with_tty.contains(
            &"type=image,src=localhost/cnb-layer/abc123,dst=/layers/hone_toy-jq/jq-img,rw=false"
                .to_string()
        ));

        let piped = PodmanRuntime::build_run_args(&spec, false).unwrap();
        assert!(piped.contains(&"-i".to_string()));
        assert!(!piped.contains(&"-t".to_string()));

        let mut stream_spec = spec.clone();
        stream_spec.stdio = ContainerStdio::Stream;
        let streamed = PodmanRuntime::build_run_args(&stream_spec, true).unwrap();
        assert!(!streamed.contains(&"-i".to_string()));
        assert!(!streamed.contains(&"-t".to_string()));
    }

    #[test]
    fn build_run_args_rejects_comma_in_mount_paths() {
        let spec = ContainerSpec {
            image: "localhost/daypack-base:fedora44".to_string(),
            entrypoint: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            workdir: None,
            mounts: vec![MountSpec {
                kind: MountKind::Bind {
                    source: PathBuf::from("/tmp/foo,ro=false"),
                },
                destination: PathBuf::from("/workspace"),
                read_only: true,
            }],
            stdio: ContainerStdio::Capture,
        };
        let err = PodmanRuntime::build_run_args(&spec, false).unwrap_err();
        assert!(matches!(err, DaypackError::InvalidConfig(_)));
    }

    #[test]
    fn normalize_image_ref_strips_only_trailing_latest() {
        assert_eq!(
            normalize_image_ref("localhost/cnb-layer/deadbeef:latest"),
            "localhost/cnb-layer/deadbeef"
        );
        assert_eq!(
            normalize_image_ref("localhost/cnb-layer/deadbeef"),
            "localhost/cnb-layer/deadbeef"
        );
        assert_eq!(
            normalize_image_ref("localhost/cnb-layer/deadbeef:1.7"),
            "localhost/cnb-layer/deadbeef:1.7"
        );
    }

    #[test]
    fn build_inspect_images_args_formats_inspect_template_and_refs() {
        let refs = vec![
            "localhost/cnb-layer/aaa".to_string(),
            "localhost/cnb-layer/bbb".to_string(),
        ];
        let args = PodmanRuntime::build_inspect_images_args(&refs);
        assert_eq!(
            args,
            vec![
                "image",
                "inspect",
                "--format",
                "{{range .RepoTags}}{{.}}{{\"\\n\"}}{{end}}",
                "localhost/cnb-layer/aaa",
                "localhost/cnb-layer/bbb",
            ]
        );
    }

    #[test]
    fn build_pull_args_formats_pull_command() {
        assert_eq!(
            PodmanRuntime::build_pull_args("ghcr.io/hone/daypack-creator:v0.1.0"),
            vec!["pull", "ghcr.io/hone/daypack-creator:v0.1.0"]
        );
    }

    #[test]
    fn existing_images_with_empty_slice_skips_binary_invocation() {
        let rt = PodmanRuntime::with_binary("/nonexistent/podman-should-not-run");
        let found = rt.existing_images(&[]).unwrap();
        assert!(found.is_empty());
    }

    #[test]
    fn missing_image_stderr_classifier_accepts_partial_misses_and_rejects_daemon_errors() {
        assert!(is_only_missing_image_errors(
            "Error: localhost/cnb-layer/abc: image not known\n"
        ));
        assert!(is_only_missing_image_errors(
            "Error: No such image: localhost/cnb-layer/abc\nError: localhost/cnb-layer/def: image not known\n"
        ));
        assert!(!is_only_missing_image_errors(""));
        assert!(!is_only_missing_image_errors(
            "Error: cannot connect to Podman socket: permission denied\n"
        ));
        assert!(!is_only_missing_image_errors(
            "Error: storage driver not found\n"
        ));
        assert!(!is_only_missing_image_errors(
            "Error: config file not found\n"
        ));
    }
}
