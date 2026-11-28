use std::path::PathBuf;
use thiserror::Error;

/// Errors returned by `daypack` platform, store, CNB spec, and container runtime operations.
#[derive(Debug, Error)]
pub enum DaypackError {
    /// Underlying filesystem or process I/O failure.
    #[error("I/O error at {path:?}: {source}")]
    Io {
        /// Optional filesystem path associated with the I/O failure.
        path: Option<PathBuf>,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse or serialize a CNB or daypack TOML document.
    #[error("TOML error for {context}: {detail}")]
    Toml {
        /// Human-readable file path or document label.
        context: String,
        /// Parse or serialization failure description.
        detail: String,
    },

    /// User-supplied configuration, workspace, or buildpack path is invalid.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// No completed `daypack build` manifest exists for the target workspace.
    #[error("project at {workspace} has not been built yet (missing {manifest})")]
    NotBuilt {
        /// Canonical workspace directory.
        workspace: PathBuf,
        /// Missing `manifest.toml` path.
        manifest: PathBuf,
    },

    /// A container lifecycle binary or runtime command exited with a non-zero status.
    #[error("container command `{command}` failed with exit code {exit_code:?}: {stderr}")]
    ContainerFailed {
        /// Short identifier of the invoked command (e.g. `detector`, `builder`, `podman build`).
        command: String,
        /// Process exit code, if available.
        exit_code: Option<i32>,
        /// Captured stderr output (empty when stdio was streamed or inherited).
        stderr: String,
    },
}

/// Convenience result alias for `daypack` operations.
pub type Result<T> = std::result::Result<T, DaypackError>;
