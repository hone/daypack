#![warn(missing_docs)]

//! `daypack` — standalone Rust CNB Platform for fast local dev inner loops and shared `/layers`.

/// Pure CNB specification data models and build configuration precedence.
pub mod cnb;
/// Typed error hierarchy for `daypack`.
pub mod error;
pub(crate) mod fsutil;
/// Host filesystem storage for project state and immutable content-addressed shared layers.
pub mod store;

pub use error::{DaypackError, Result};
pub use store::{
    LaunchLayerMount, LayerBacking, ProjectLock, ProjectManifest, ProjectPaths, ShareMode,
    SharedCandidate, Store,
};
