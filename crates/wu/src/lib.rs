//! # detent-wu
//!
//! Detent's Windows side: the device inventory, the Windows Update source,
//! and the few privileged Windows operations the elevated helper performs.
//!
//! | Item | What | Admin? |
//! |---|---|---|
//! | [`DeviceInventory`] | `Inventory`: present devices and their bound drivers (SetupAPI/CfgMgr32) | no |
//! | [`WindowsUpdateSource`] | `Source`: driver updates from Windows Update (WUA COM) | scan: no; download: **yes** |
//! | [`helper`] | install a WUA update by id, `DiRollbackDriver`, read back the bound driver, restore point, hide an update | **yes** (except reads) |
//! | [`diag`] | raw records for `wu-probe` and test fixtures | no |
//! | [`parse`] | all pure decoding and mapping, unit-tested on any OS | – |
//! | [`system`] | Windows build, chassis type (notebook?), system manufacturer | no |
//! | [`inf`] | a small INF reader: `[Version]`, source files, extension ids | – |
//!
//! ## Threads and COM
//!
//! Every Windows call runs on a private thread in the COM multithreaded
//! apartment; every function returns a `Send` future (or stream). Callers never
//! initialize COM and can use any executor.
//!
//! ## Honest limits
//!
//! - A Windows Update search takes tens of seconds and returns everything at
//!   once, so [`WindowsUpdateSource::scan`] yields all candidates when the
//!   search ends (or one failure). Dropping the stream aborts the search.
//! - WUA doesn't expose driver versions: they are parsed from the title and
//!   left `None` when the title isn't recognised (policy then never treats the
//!   candidate as newer on version).
//! - WUA can't tell WHQL from attestation signing; Windows Update candidates
//!   and installed Microsoft-signed drivers are both [`SignerClass::Whql`].
//! - The search respects WSUS/Intune server selection and updates the user
//!   hid (`IsHidden=0`).
//!
//! On other operating systems everything compiles and fails with a clear
//! "needs Windows" [`Failure`], so the workspace builds and tests on Linux.
//!
//! [`SignerClass::Whql`]: detent_core::device::SignerClass::Whql
//! [`Failure`]: detent_core::source::Failure

// WUA COM and SetupAPI/CfgMgr need FFI. Every unsafe block has a `// SAFETY:` comment.
#![allow(
    unsafe_code,
    reason = "WUA COM and SetupAPI/CfgMgr FFI; see SAFETY comments"
)]

pub mod diag;
pub mod helper;
pub mod inf;
pub mod parse;
mod source;
pub mod system;

#[cfg(windows)]
mod com;
#[cfg(windows)]
mod inventory;
#[cfg(windows)]
mod package;
#[cfg(windows)]
mod privileged;
#[cfg(windows)]
mod wua;

pub use source::{DeviceInventory, WindowsUpdateSource};

#[cfg(not(windows))]
use detent_core::source::Failure;

/// The failure every Windows-only operation returns elsewhere.
#[cfg(not(windows))]
fn needs_windows<T: Send + 'static>() -> futures::future::BoxFuture<'static, Result<T, Failure>> {
    use futures::FutureExt;
    futures::future::ready(Err(Failure::new(
        detent_core::source::FailureKind::Other,
        "this needs Windows",
        false,
    )))
    .boxed()
}

/// Runs `f` on a private MTA thread (Windows only).
#[cfg(windows)]
use com::on_mta_thread;
