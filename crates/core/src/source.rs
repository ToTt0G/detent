//! The seams: [`Inventory`], [`Source`], [`Installer`] and [`BatchRunner`].
//!
//! Runtime-agnostic by design: traits return boxed `futures` futures/streams,
//! so the same code runs on GPUI's executor (app), tokio (helper/cli, if they
//! want it) or `futures::executor` (tests). Boxed (not `async fn` in traits)
//! so they can be used as `dyn` objects.
//!
//! Who implements what:
//!
//! | trait | real | fake (`fake` feature) |
//! |---|---|---|
//! | `Inventory` | `detent-wu` (SetupAPI/CfgMgr) | `FakeInventory` |
//! | `Source` | `detent-wu` (WUA), `detent-sdio` (local packs) | `FakeSource` |
//! | `Installer` | `detent-helper` (elevated, in-process) | `FakeInstaller` |
//! | `BatchRunner` | `LocalRunner` (in the helper), `detent-ipc` client (app/cli) | `LocalRunner` over fakes |

use std::sync::Arc;

use futures::{future::BoxFuture, stream::BoxStream};
use serde::{Deserialize, Serialize};

use crate::{
    batch::BatchPlan,
    device::{Candidate, Device, InstalledDriver, SourceKind},
    ids::{CandidateId, DeviceInstanceId},
    journal::RestorePointStatus,
    runner::{BatchEvent, Control},
};

/// What went wrong, and whether trying again can help.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[error("{message}")]
pub struct Failure {
    /// Machine-readable kind.
    pub kind: FailureKind,
    /// Human-readable detail (may include an HRESULT; may include third-party text).
    pub message: String,
    /// Whether a retry might succeed.
    pub retryable: bool,
}

/// Failure categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// Network / download problem.
    Network,
    /// Signature, hash or manifest check failed.
    Verification,
    /// Windows refused or failed the install.
    Install,
    /// Windows Update service disabled, busy or blocked by policy.
    ServiceUnavailable,
    /// Not allowed by policy (the helper re-checks).
    Policy,
    /// Cancelled.
    Cancelled,
    /// Anything else.
    Other,
}

impl Failure {
    /// A new failure.
    #[must_use]
    pub fn new(kind: FailureKind, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            kind,
            message: message.into(),
            retryable,
        }
    }
}

/// Lists the PC's devices. Fast (no network): the UI shows this at once.
pub trait Inventory: Send + Sync {
    /// Every present device.
    fn devices(&self) -> BoxFuture<'_, Result<Vec<Device>, Failure>>;
}

/// Download progress callback: `(bytes_done, bytes_total)`.
pub type ProgressFn = Arc<dyn Fn(u64, u64) + Send + Sync>;

/// Proof that a candidate's payload is downloaded and where the source keeps
/// it. The token is opaque and meaningful only to the source that issued it;
/// it is never a caller-supplied path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Staged {
    /// The candidate.
    pub candidate: CandidateId,
    /// Source-specific handle.
    pub token: String,
}

/// Where drivers come from.
pub trait Source: Send + Sync {
    /// Which source this is (candidates carry the same kind).
    fn kind(&self) -> SourceKind;

    /// Finds candidates for `devices`. Results stream in as found; a WUA search
    /// takes tens of seconds, so callers render as items arrive.
    fn scan<'a>(&'a self, devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>>;

    /// Downloads a candidate's payload. Must be cancel-safe: dropping the
    /// future abandons the download.
    fn download<'a>(
        &'a self,
        candidate: &'a Candidate,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>>;

    /// Verifies a staged payload (signature, catalog, re-read INF version/date
    /// and hardware ids: the index is untrusted).
    fn verify<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>>;
}

/// Result of an install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallOutcome {
    /// Windows asked for a restart.
    pub reboot_required: bool,
    /// The driver Windows actually bound afterwards (read back).
    pub bound_after: Option<InstalledDriver>,
}

/// Result of a rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackOutcome {
    /// How it was done.
    pub method: crate::journal::RollbackMethod,
    /// Bound driver afterwards (read back).
    pub bound_after: Option<InstalledDriver>,
    /// Windows asked for a restart.
    pub reboot_required: bool,
}

/// Performs privileged operations. The real one runs inside the elevated helper.
pub trait Installer: Send + Sync {
    /// Creates one restore point for the batch.
    fn create_restore_point<'a>(
        &'a self,
        description: &'a str,
    ) -> BoxFuture<'a, Result<RestorePointStatus, Failure>>;

    /// Installs a verified, staged candidate. One at a time (the scheduler guarantees it).
    fn install<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<InstallOutcome, Failure>>;

    /// Rolls back the driver of one device (DiRollbackDriver first, then snapshot).
    fn rollback<'a>(
        &'a self,
        device: &'a DeviceInstanceId,
    ) -> BoxFuture<'a, Result<RollbackOutcome, Failure>>;
}

/// A running batch: progress events out, user actions in.
#[derive(Debug)]
pub struct BatchHandle {
    /// Every state change, then [`BatchEvent::Finished`].
    pub events: futures::channel::mpsc::UnboundedReceiver<BatchEvent>,
    /// Cancel, retry, add or take out items.
    pub control: futures::channel::mpsc::UnboundedSender<Control>,
}

/// Runs a batch plan. The UI and CLI code only against this.
pub trait BatchRunner: Send + Sync {
    /// Starts `plan`. The returned future drives the batch and must be spawned
    /// (or awaited) by the caller on its executor; it resolves when the batch
    /// is finished and `events` has received `Finished`.
    fn run(&self, plan: BatchPlan) -> (BoxFuture<'static, ()>, BatchHandle);
}
