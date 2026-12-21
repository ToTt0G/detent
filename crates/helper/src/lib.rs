//! # detent-helper
//!
//! The **only** elevated Detent code (PLAN §3, docs/THREAT_MODEL.md). The
//! binary (`src/main.rs`) is started through UAC once per session and serves
//! `detent-ipc` on a per-session named pipe. This library holds everything
//! that does not need Windows, so it is unit-tested on any OS, plus the
//! Windows pieces behind `cfg(windows)`:
//!
//! | Module | What |
//! |---|---|
//! | [`server`] | connection handling (handshake, framing), request dispatch, batch state, event fan-out, idle exit |
//! | [`resolve`] | request ids → candidates: re-scans the sources and re-runs policy; the caller's word counts for nothing |
//! | [`checked`] | the `Installer` wrapper that re-checks policy right before **every** install and journals before/after |
//! | [`packages`] | installs driver packages (packs, catalog, NVIDIA): re-verify, signature from the certificate, policy with the INF's facts, install, read back |
//! | [`blocklists`] | Detent's signed list and Microsoft's vulnerable driver list: cached, refreshed, and checked against package files |
//! | [`sources`] | the helper's own sources: no cache, admin-only staging, by-id lookups, the person's pack folders |
//! | [`depot`] | the helper's own driver-server login (`depot.json`, admin-only) and its re-resolving source |
//! | [`confirm`] | what the helper's own confirmation window says |
//! | [`preflight`] | pending reboot, power, BitLocker, disk, metered, Remote Desktop, WU service, one batch at a time |
//! | [`journal_store`] | `%ProgramData%\Detent\journal.json`, written atomically |
//! | [`services`] | the real (`detent-wu`) and fake (`--fake`) wiring |
//! | [`housekeeping`] | empties staging after each batch and install, sweeps intake leftovers at start-up |
//! | [`log`] | a small file log (the helper has no console) |
//! | `sys` (Windows) | pipe server with the ACL, client checks, TaskDialog, preflight facts, ProgramData ACLs |

#![allow(
    unsafe_code,
    reason = "Win32 pipe ACLs, client process checks, TaskDialog, preflight queries; see SAFETY comments"
)]

pub mod args;
pub mod backup;
pub mod blocklists;
pub mod checked;
pub mod confirm;
pub mod depot;
pub mod housekeeping;
pub mod journal_store;
pub mod log;
pub mod pack_folders;
pub mod packages;
pub mod preflight;
pub mod resolve;
pub mod server;
pub mod services;
pub mod sources;
pub mod upstream_intake;

#[cfg(windows)]
pub mod sys;

/// How long a helper with nothing to do waits before exiting.
pub const DEFAULT_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5 * 60);
