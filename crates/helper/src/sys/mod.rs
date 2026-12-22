//! Windows-only parts of the helper and its start-up sequence.
//!
//! [`run`]:
//! 1. restrict DLL loading to System32, and keep the process's COM MTA
//!    alive (see [`facts::keep_mta_alive`]);
//! 2. require elevation (unless `--fake --test-unelevated`);
//! 3. prepare `%ProgramData%\Detent` and its staging folder with locked
//!    ACLs (fake modes use `%TEMP%\detent-helper-fake` and never touch it);
//! 4. open the log, put right an update of Detent that was cut short (not in
//!    fake modes), and open the journal (one from a newer Detent stops here);
//! 5. find the session's interactive user, build the pipe ACL, and serve
//!    `\\.\pipe\detent-helper-<session>` (the test pipe name in test mode);
//! 6. exit after the idle timeout.

pub mod dialog;
pub mod facts;
pub mod paths;
pub mod pipe_server;
pub mod security;

use std::{path::PathBuf, sync::Arc, time::Instant};

use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE},
        System::Threading::CreateMutexW,
    },
    core::HSTRING,
};

use crate::{
    args::Args,
    journal_store::JournalStore,
    server::Helper,
    services::{BatchGuard, BatchLock, Platform, Services},
    sources::SourceConfig,
};

/// One batch at a time on the PC: a named mutex object that exists while a
/// batch runs. `Global\` when elevated (standard users can't create global
/// objects, so they can't squat it); `Local\` in test mode.
#[derive(Debug)]
pub struct NamedBatchLock(String);

struct MutexGuard(HANDLE);

// SAFETY: a kernel handle may be closed from any thread.
unsafe impl Send for MutexGuard {}

impl Drop for MutexGuard {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

impl BatchLock for NamedBatchLock {
    fn try_acquire(&self) -> Option<BatchGuard> {
        // Bind `name` before calling CreateMutexW so HSTRING::drop cannot
        // clobber GetLastError() before we check ERROR_ALREADY_EXISTS.
        let name = HSTRING::from(self.0.as_str());
        // SAFETY: `name` is NUL-terminated and outlives the call; the handle
        // is owned by the guard.
        unsafe {
            let h = CreateMutexW(None, false, &name).ok()?;
            let err = GetLastError();
            if err == ERROR_ALREADY_EXISTS {
                let _ = CloseHandle(h);
                return None;
            }
            Some(Box::new(MutexGuard(h)))
        }
    }
}

/// The PC-wide lock's name. A self-update holds it too.
const BATCH_LOCK: &str = r"Global\Detent-Helper-Batch";

fn update_host(d: paths::DataDirs) -> detent_update::HelperHost {
    detent_update::HelperHost {
        data: d.root,
        staging: d.update,
        batch_lock: BATCH_LOCK,
        log: |line| crate::log::line(line),
    }
}

/// Folders and log for applying an app update (`detent_update::helper_entry`).
///
/// # Errors
/// The folders could not be prepared.
pub fn prepare_update() -> Result<detent_update::HelperHost, String> {
    let d = paths::prepare().map_err(|e| format!("could not prepare the data folder: {e}"))?;
    if let Err(e) = crate::log::open(&d.root.join("helper.log")) {
        crate::log::line(format!("could not open the log: {e}"));
    }
    Ok(update_host(d))
}

/// The data folder, the staging folder, and what an interrupted update needs
/// (not in fake modes).
fn dirs(
    args: &Args,
    elevated: bool,
) -> std::io::Result<(PathBuf, PathBuf, Option<detent_update::HelperHost>)> {
    if args.fake && !elevated {
        // Unelevated test mode (`--fake --test-unelevated`): keeps its files
        // under `%TEMP%\detent-helper-fake` and never touches `%ProgramData%`.
        let d = std::env::temp_dir().join("detent-helper-fake");
        std::fs::create_dir_all(&d)?;
        Ok((d.clone(), d.join("staging"), None))
    } else if args.fake {
        // Elevated fake mode must never write into caller-controlled `%TEMP%`.
        let d = paths::prepare()?;
        let fake_root = d.root.join("fake");
        std::fs::create_dir_all(&fake_root)?;
        Ok((fake_root, d.staging, None))
    } else {
        let d = paths::prepare()?;
        Ok((d.root.clone(), d.staging.clone(), Some(update_host(d))))
    }
}

/// The helper's `main`. Returns the exit code.
pub fn run(args: &Args) -> i32 {
    if let Err(e) = security::restrict_dll_search() {
        crate::log::line(format!("SetDefaultDllDirectories failed: {e}"));
        return 4;
    }
    if let Err(e) = facts::keep_mta_alive() {
        crate::log::line(format!("could not set up COM: {e}"));
        return 4;
    }
    let elevated = security::is_elevated().unwrap_or(false);
    if !elevated && !args.test_unelevated {
        crate::log::line("detent-helper must run elevated (it is started through UAC by Detent)");
        return 3;
    }
    let (dir, staging, update) = match dirs(args, elevated) {
        Ok(d) => d,
        Err(e) => {
            crate::log::line(format!("could not prepare the data folder: {e}"));
            return 4;
        }
    };
    if let Err(e) = crate::log::open(&dir.join("helper.log")) {
        crate::log::line(format!("could not open the log: {e}"));
    }
    if let Some(code) = update.and_then(|host| detent_update::apply::recover_at_start(&host)) {
        return code;
    }
    let journal = match JournalStore::open(dir.join("journal.json")) {
        Ok(j) => Arc::new(j),
        Err(e) => {
            crate::log::line(format!("{e}; refusing to start"));
            return 4;
        }
    };
    let session = match detent_ipc::pipe::current_session_id() {
        Ok(s) => s,
        Err(e) => {
            crate::log::line(format!("could not read the session id: {e}"));
            return 4;
        }
    };
    let user_sid = match security::session_user_sid(session) {
        Ok(s) => s,
        Err(e) => {
            crate::log::line(format!("could not find the user of session {session}: {e}"));
            return 4;
        }
    };
    let client_dir = match std::env::current_exe() {
        Ok(p) => {
            let parent = p.parent().map(PathBuf::from).unwrap_or_default();
            parent.canonicalize().unwrap_or(parent)
        }
        Err(e) => {
            crate::log::line(format!("could not find our own directory: {e}"));
            return 4;
        }
    };
    let lock_name = if elevated {
        BATCH_LOCK
    } else {
        r"Local\Detent-Helper-Batch-Test"
    };
    let batch_lock: Arc<dyn crate::services::BatchLock> =
        Arc::new(NamedBatchLock(lock_name.into()));
    // Leftovers of a helper or a Detent that stopped mid-batch.
    crate::log::line(crate::housekeeping::at_startup(
        &staging,
        &dir.join(detent_ipc::files::INTAKE_DIR),
        batch_lock.as_ref(),
    ));
    let platform = Platform {
        confirmer: Arc::new(dialog::TaskDialogConfirmer),
        facts: Arc::new(facts::WindowsFacts),
        batch_lock,
        journal,
    };
    let svc = if args.fake {
        Services::fake(platform, detent_core::fake::FakeConfig::demo())
    } else {
        let facts = detent_wu::system::system_facts_blocking();
        let target = detent_sdio::matcher::Target::for_system(
            facts.build,
            facts.laptop(),
            facts.manufacturer.as_deref(),
        );
        crate::log::line(format!(
            "sources: Windows {}, {} trusted driver-pack folder(s), driver server {}",
            target.build,
            detent_ipc::files::read_pack_folders(&dir).len(),
            crate::depot::read_login(&dir).map_or_else(|| "none".to_owned(), |l| l.url)
        ));
        Services::real(
            platform,
            &SourceConfig {
                target,
                staging,
                data_dir: dir.clone(),
            },
        )
    };
    let helper = Helper::new(svc, env!("CARGO_PKG_VERSION"));
    let pipe = if args.test_unelevated {
        detent_ipc::pipe::test_pipe_name(session)
    } else {
        detent_ipc::pipe_name(session)
    };
    crate::log::line(format!(
        "detent-helper {} started: pipe {pipe}, user {user_sid}, clients from {}, fake={}, elevated={elevated}",
        env!("CARGO_PKG_VERSION"),
        client_dir.display(),
        args.fake
    ));

    let rules = pipe_server::ClientRules {
        session,
        client_dir,
    };
    let h = helper.clone();
    let test = args.test_unelevated;
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("detent-pipe".into())
        .spawn(move || {
            let r = pipe_server::serve(&pipe, &user_sid, test, &rules, &h);
            let _ = tx.send(r);
        });
    if let Err(e) = spawned {
        crate::log::line(format!("could not start the pipe thread: {e}"));
        return 4;
    }
    loop {
        match rx.recv_timeout(std::time::Duration::from_secs(1)) {
            Ok(Err(e)) => {
                crate::log::line(format!("pipe server stopped: {e}"));
                return match e {
                    // Another helper (or a squatter) owns the name.
                    pipe_server::ServeError::Taken(_) => 5,
                    _ => 4,
                };
            }
            Ok(Ok(())) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                // Only a panic (logged by the hook) ends the pipe thread
                // without a result.
                crate::log::line("pipe server thread ended unexpectedly");
                return 4;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
        if helper.tick(Instant::now(), args.idle_timeout) {
            crate::log::line("idle; exiting");
            return 0;
        }
    }
}
