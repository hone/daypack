#![warn(missing_docs)]

//! `daypack` — standalone Rust CNB Platform for fast local dev inner loops and shared `/layers`.

/// Pure CNB specification data models and build configuration precedence.
pub mod cnb;
/// Typed error hierarchy for `daypack`.
pub mod error;
pub(crate) mod fsutil;

pub use error::{DaypackError, Result};
