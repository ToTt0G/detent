// SPDX-License-Identifier: GPL-3.0-or-later

//! # detent-sources
//!
//! What the app (`detent-app`) and the CLI (`detent`) share about **where
//! drivers come from**, so both find the same updates on the same PC:
//!
//! - [`settings`]: the person's settings file
//!   (`%LOCALAPPDATA%\Detent\settings.json`, versioned): restore point,
//!   app auto-update, which sources to ask (catalog, NVIDIA Game
//!   Ready/Studio, driver packs and their folders) and the ignored devices.
//! - [`scan`]: the sources those settings ask for, scanned together on
//!   threads of their own, and merged into offers (dedupe across sources,
//!   then `detent_core::policy`).
//! - [`target`]: this PC as the matchers see it (Windows build, x64,
//!   notebook or not, from `detent-wu`'s system facts).
//! - [`depot`]: the person's own driver server (`docs/DEPOT.md`): its
//!   source, pairing, `detent notify` and the Windows bits around them.
//!
//! Unelevated code only. The helper re-runs policy on every item and must
//! not read this crate's settings file as a statement of what is safe.

#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod depot;
pub mod scan;
pub mod settings;
pub mod target;

pub use scan::{Offers, ScanEvent, ScanStream, build, evaluate, scan_all, source_name};
pub use settings::{DepotSettings, NvidiaChannel, Settings, SourceSettings};
