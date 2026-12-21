//! # detent-sdio (stub)
//!
//! Reads SDIO driver-pack indexes for packs **already on the user's disk**,
//! matches them against the device list (port of SDIO's matcher; parity tests
//! on recorded snapshots), and produces `Pack` candidates. Pure Rust, testable
//! on Linux. Fetching packs is out of scope until the permission question in
//! PLAN §6 is settled. Owned by the **sdio** engineer; see docs/WORKPLAN.md.
//!
//! The index is untrusted: the helper re-reads version, date and hardware ids
//! from the real INF and catalog before installing (`Source::verify`).

use std::path::PathBuf;

use detent_core::{
    device::{Candidate, Device, SourceKind},
    source::{Failure, FailureKind, ProgressFn, Source, Staged},
};
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::BoxStream};

/// Driver packs found in a folder the user chose.
#[derive(Debug, Clone, Default)]
pub struct PackSource {
    /// Folders holding `DP_*.7z` packs and their `indexes/SDI/*.bin`.
    pub roots: Vec<PathBuf>,
}

impl Source for PackSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Pack
    }

    fn scan<'a>(&'a self, _devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        // No packs configured, or not implemented yet: no candidates.
        futures::stream::empty().boxed()
    }

    fn download<'a>(
        &'a self,
        _candidate: &'a Candidate,
        _progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        futures::future::ready(Err(Failure::new(
            FailureKind::Other,
            "detent-sdio is not implemented yet",
            false,
        )))
        .boxed()
    }

    fn verify<'a>(
        &'a self,
        _candidate: &'a Candidate,
        _staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        futures::future::ready(Err(Failure::new(
            FailureKind::Verification,
            "detent-sdio is not implemented yet",
            false,
        )))
        .boxed()
    }
}
