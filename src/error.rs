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
    #[error("{}", format_container_failed(.command, *.exit_code, .stderr))]
    ContainerFailed {
        /// Short identifier of the invoked command (e.g. `creator-lite`, `detector`, `builder`, `podman pull`).
        command: String,
        /// Process exit code, if available.
        exit_code: Option<i32>,
        /// Captured stderr output (empty when stdio was streamed or inherited).
        stderr: String,
    },
}

fn format_container_failed(command: &str, exit_code: Option<i32>, stderr: &str) -> String {
    let detail = stderr.trim();
    match (exit_code, detail.is_empty()) {
        (Some(code), true) => format!("container command `{command}` failed with exit code {code}"),
        (Some(code), false) => {
            format!("container command `{command}` failed with exit code {code}: {detail}")
        }
        (None, true) => format!("container command `{command}` failed"),
        (None, false) => format!("container command `{command}` failed: {detail}"),
    }
}

/// Convenience result alias for `daypack` operations.
pub type Result<T> = std::result::Result<T, DaypackError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_failed_display_omits_colon_when_stderr_empty() {
        let err = DaypackError::ContainerFailed {
            command: "creator-lite".to_string(),
            exit_code: Some(1),
            stderr: String::new(),
        };
        assert_eq!(
            err.to_string(),
            "container command `creator-lite` failed with exit code 1"
        );

        let err_none = DaypackError::ContainerFailed {
            command: "podman pull".to_string(),
            exit_code: None,
            stderr: "  \n".to_string(),
        };
        assert_eq!(
            err_none.to_string(),
            "container command `podman pull` failed"
        );

        let err_with_detail = DaypackError::ContainerFailed {
            command: "podman pull".to_string(),
            exit_code: Some(125),
            stderr: "  unauthorized  \n".to_string(),
        };
        assert_eq!(
            err_with_detail.to_string(),
            "container command `podman pull` failed with exit code 125: unauthorized"
        );
    }
}
