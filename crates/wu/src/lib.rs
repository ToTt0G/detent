//! # detent-wu (stub)
//!
//! Windows Update source (WUA COM: `IUpdateSearcher` with
//! `Type='Driver' and IsInstalled=0`), device inventory (SetupAPI/CfgMgr), and
//! the Windows-side pieces of install and rollback (`DiRollbackDriver`, reading
//! back the bound driver). Owned by the **wu** engineer; see docs/WORKPLAN.md.
//!
//! Implements `detent_core::source::{Inventory, Source}`. Everything here is a
//! placeholder that fails politely so the rest of the workspace links.

// WUA COM and SetupAPI need FFI. Every unsafe block needs a `// SAFETY:` comment.
#![allow(
    unsafe_code,
    reason = "WUA COM and SetupAPI/CfgMgr FFI; see SAFETY comments"
)]

use detent_core::{
    device::{Candidate, Device, SourceKind},
    source::{Failure, FailureKind, Inventory, ProgressFn, Source, Staged},
};
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::BoxStream};

fn not_yet() -> Failure {
    Failure::new(
        FailureKind::Other,
        "detent-wu is not implemented yet",
        false,
    )
}

/// Device inventory via SetupAPI/CfgMgr.
#[derive(Debug, Default)]
pub struct DeviceInventory;

impl Inventory for DeviceInventory {
    fn devices(&self) -> BoxFuture<'_, Result<Vec<Device>, Failure>> {
        futures::future::ready(Err(not_yet())).boxed()
    }
}

/// Windows Update driver source.
#[derive(Debug, Default)]
pub struct WindowsUpdateSource;

impl Source for WindowsUpdateSource {
    fn kind(&self) -> SourceKind {
        SourceKind::WindowsUpdate
    }

    fn scan<'a>(&'a self, _devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        futures::stream::once(async { Err(not_yet()) }).boxed()
    }

    fn download<'a>(
        &'a self,
        _candidate: &'a Candidate,
        _progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        futures::future::ready(Err(not_yet())).boxed()
    }

    fn verify<'a>(
        &'a self,
        _candidate: &'a Candidate,
        _staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        futures::future::ready(Err(not_yet())).boxed()
    }
}
