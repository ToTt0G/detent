//! # detent-helper.exe (stub)
//!
//! The **only** elevated Detent code (PLAN §3, docs/THREAT_MODEL.md). Started
//! through UAC once per session; serves `detent-ipc` on a per-session named
//! pipe; enforces policy itself (re-evaluates every item with
//! `detent_core::policy`); shows its own confirmation window listing the exact
//! drivers before any install; stages files in an admin-only folder; runs
//! batches with `detent_core::runner::LocalRunner` over the `detent-wu` and
//! `detent-sdio` sources; writes the journal. Owned by the **helper**
//! engineer; see docs/WORKPLAN.md.

// Named pipes with explicit security descriptors, restore points, token checks.
#![allow(
    unsafe_code,
    reason = "Win32 pipe ACLs, SRSetRestorePoint, token checks; see SAFETY comments"
)]

use detent_core::source::Source as _;

fn main() {
    let sources = [
        detent_wu::WindowsUpdateSource.kind(),
        detent_sdio::PackSource::default().kind(),
    ];
    eprintln!(
        "detent-helper {} (protocol {}): not implemented yet; sources {sources:?}; pipe {}",
        env!("CARGO_PKG_VERSION"),
        detent_ipc::PROTOCOL_VERSION,
        detent_ipc::pipe_name(1),
    );
    std::process::exit(2);
}
