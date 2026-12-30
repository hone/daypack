#![warn(missing_docs)]

//! `daypack` — standalone Rust CNB Platform for fast local dev inner loops and shared `/layers`.

/// Pure CNB specification data models and build configuration precedence.
pub mod cnb;
/// In-container `creator-lite` orchestrator (`detect` → `restore` → `build`).
pub mod creator;
/// Typed error hierarchy for `daypack`.
pub mod error;
pub(crate) mod fsutil;
/// CNB lifecycle orchestrator (5 build phases + `launch`, `inspect`, and `clean`).
pub mod lifecycle;
/// Container runtime trait seam and rootless Podman driver.
pub mod runtime;
/// Host filesystem storage for project state and immutable content-addressed shared layers.
pub mod store;

pub use cnb::{BuildpackId, BuildpackVersion, EnvVarName, EscapedBuildpackId, LayerName};
pub use creator::{
    CreatorLiteOptions, CreatorLiteOutcome, HYDRATION_EXIT_CODE, HydrationRequest,
    HydrationRequestEntry, RestoreHandle, SharedLayerEntry, SharedLayersToml,
};
pub use error::{DaypackError, Result};
pub use lifecycle::{
    BuildOptions, BuildPhaseTimings, BuildReport, CreatorMode, Daypack, InspectReport,
    LayerOutcome, LayerReport, PhaseTimings, ResolvedCreator, default_creator_image,
};
pub use runtime::{
    ContainerOutput, ContainerRuntime, ContainerSpec, ContainerStdio, MountKind, MountSpec,
    PodmanRuntime, normalize_image_ref,
};
pub use store::{
    CacheIndex, CacheIndexEntry, CloneOutcome, LaunchLayerMount, LayerBacking, LayerDigest,
    LstatTreeHash, MetadataHash, ProjectLock, ProjectManifest, ProjectPaths, ShareMode,
    SharedLayer, SharedLayerKey, Store,
};
