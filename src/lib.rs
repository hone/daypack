#![warn(missing_docs)]

//! `daypack` — standalone Rust CNB Platform for fast local dev inner loops and shared `/layers`.

/// Pure CNB specification data models and build configuration precedence.
pub mod cnb;
/// Typed error hierarchy for `daypack`.
pub mod error;
pub(crate) mod fsutil;
/// CNB lifecycle orchestrator (5 build phases + `launch`, `inspect`, and `clean`).
pub mod lifecycle;
/// Container runtime trait seam and rootless Podman driver.
pub mod runtime;
/// Host filesystem storage for project state and immutable content-addressed shared layers.
pub mod store;

pub use error::{DaypackError, Result};
pub use lifecycle::{
    BuildOptions, BuildReport, Daypack, InspectReport, LayerOutcome, LayerReport, PhaseTimings,
};
pub use runtime::{
    ContainerOutput, ContainerRuntime, ContainerSpec, ContainerStdio, MountKind, MountSpec,
    PodmanRuntime,
};
pub use store::{
    LaunchLayerMount, LayerBacking, ProjectLock, ProjectManifest, ProjectPaths, ShareMode,
    SharedCandidate, Store,
};
