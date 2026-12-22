//! The elevated half of an update on Windows: verify and prepare while the
//! app is still open ([`run_elevated`]), replace the files once it has quit
//! ([`run_staged`]), and put right what an interrupted update left behind
//! ([`recover_at_start`], [`clean`]).
//!
//! The PC-wide batch lock is held from before anything is checked until the
//! new version is confirmed (the staged copy inherits it), so an update and
//! a driver install never overlap. That is also what makes it safe to stop
//! the programs that run from the install folder: none of them can be a
//! helper with an install going on.

use std::{
    fs, io,
    io::Write as _,
    os::windows::{fs::MetadataExt as _, process::CommandExt as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread::sleep,
    time::{Duration, Instant, SystemTime},
};

use semver::Version;
use windows::Win32::{
    Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT, System::Threading::CREATE_NO_WINDOW,
    UI::Shell::FOLDERID_ProgramFiles,
};

use super::{
    APP_FAILED_FLAG, ApplyRequest, CLEAN_FLAG, HelperHost, STAGED_FLAG, current_version,
    is_under_dir,
    os::{self, BatchLock, Security},
    require_newer, shell, stage_and_verify, strip_verbatim_drive,
    swap::{self, Disk, Plan, Recovered},
};
use crate::{ERROR_FILE, UpdateError, UpdateTrust};

const FEED_TIMESTAMP_FILE: &str = "feed-timestamp.txt";
/// How long the app (and the first helper) may take to exit.
const EXIT_WAIT_MS: u32 = 120_000;
/// How long to wait for someone else (an antivirus scan) to close a file.
const IN_USE_WAIT: Duration = Duration::from_secs(15);
const RETRY_EVERY: Duration = Duration::from_millis(300);
/// The new version's programs, which must all say its version.
const PROGRAMS: [&str; 3] = ["current/detent.exe", "current/detent-helper.exe", swap::APP];

// ---- the install folder ------------------------------------------------

fn is_link(m: &fs::Metadata) -> bool {
    m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

/// `root` in plain form, when it is a per-machine install: strictly inside
/// Program Files, with `current\` and a regular `Update.exe` in it.
fn check_layout(root: &Path) -> Result<PathBuf, UpdateError> {
    let canonical = |p: &Path| p.canonicalize().map(|p| strip_verbatim_drive(&p));
    let programs = os::known_folder(&FOLDERID_ProgramFiles)?;
    let programs = canonical(&programs).unwrap_or(programs);
    let root = canonical(root).map_err(|e| UpdateError::io(root, e))?;
    let updater = fs::symlink_metadata(root.join("Update.exe"));
    let current = fs::symlink_metadata(root.join("current"));
    if is_under_dir(&root, &programs)
        && updater.is_ok_and(|m| m.is_file() && !is_link(&m))
        && current.is_ok_and(|m| m.is_dir() && !is_link(&m))
    {
        Ok(root)
    } else {
        Err(UpdateError::NotInstalled(root.display().to_string()))
    }
}

/// The install this program runs from: the folder above its `current\`.
fn own_layout() -> Result<PathBuf, UpdateError> {
    let exe = std::env::current_exe().map_err(|e| UpdateError::io("current_exe", e))?;
    match exe.parent().map(|dir| (dir.file_name(), dir.parent())) {
        Some((Some(name), Some(root))) if name.eq_ignore_ascii_case("current") => {
            check_layout(root)
        }
        _ => Err(UpdateError::NotInstalled(exe.display().to_string())),
    }
}

pub(super) fn installed() -> bool {
    own_layout().is_ok()
}

/// [`check_layout`], and only administrator accounts own the folders.
fn check_root(root: &Path) -> Result<PathBuf, UpdateError> {
    let root = check_layout(root)?;
    for dir in [&root, &root.join("current")] {
        Security::of(dir)?.check_owner(dir)?;
    }
    Ok(root)
}

fn install_root() -> Result<PathBuf, UpdateError> {
    check_root(&own_layout()?)
}

/// The version installed in `root`, which need not be this helper's own: an
/// interrupted update may have replaced one and not the other.
fn installed_version(root: &Path) -> Version {
    os::product_version(&root.join(swap::APP))
        .and_then(|v| Version::parse(&v).ok())
        .unwrap_or_else(current_version)
}

// ---- small files the helper keeps --------------------------------------

fn write_atomic_text(dir: &Path, name: &str, text: &str) -> io::Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let write = || {
        let mut f = fs::File::create_new(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        // Replaces a link itself, never what it points to.
        os::move_over(&tmp, &dir.join(name))
    };
    let r = write();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

/// Keeps `e` for the app ([`crate::Updater::last_apply_error`]) and the log.
pub(super) fn record_failure(host: &HelperHost, e: &UpdateError) {
    let detail = match e {
        UpdateError::GitHubUnreachable(why) => format!("{e} ({why})"),
        _ => e.to_string(),
    };
    (host.log)(&format!("update failed: {detail}"));
    if let Err(e) = write_atomic_text(&host.data, ERROR_FILE, &format!("{e}\r\n")) {
        (host.log)(&format!("could not write {ERROR_FILE}: {e}"));
    }
}

fn read_min_timestamp(staging: &Path) -> u64 {
    super::read_capped(&staging.join(FEED_TIMESTAMP_FILE), 64)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Folders of old attempts in the staging folder.
fn attempts(host: &HelperHost) -> Vec<PathBuf> {
    fs::read_dir(&host.staging).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.path())
                .collect()
        },
    )
}

/// Removes old attempts. Only with the batch lock held: no staged helper is
/// at work then.
fn clear_attempts(host: &HelperHost) {
    for dir in attempts(host) {
        if let Err(e) = retry(|| fs::remove_dir_all(&dir)) {
            (host.log)(&format!("could not remove {}: {e}", dir.display()));
        }
    }
}

// ---- replacing files ---------------------------------------------------

/// Tries `f` again while a file is in use, for [`IN_USE_WAIT`].
fn retry<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let end = Instant::now() + IN_USE_WAIT;
    loop {
        match f() {
            Err(e) if os::is_in_use(&e) && Instant::now() < end => sleep(RETRY_EVERY),
            r => return r,
        }
    }
}

/// [`Disk`] as Windows needs it.
struct WinDisk;

impl Disk for WinDisk {
    fn replace(&self, from: &Path, to: &Path) -> io::Result<()> {
        retry(|| os::move_over(from, to))?;
        #[cfg(feature = "update-test")]
        crate::update_test::replaced(to);
        Ok(())
    }

    fn replace_running(&self, from: &Path, to: &Path, aside: &Path) -> io::Result<()> {
        // Windows doesn't let a running program's file be replaced, but does
        // let it be renamed.
        match os::move_over(from, to) {
            Err(e) if os::is_in_use(&e) => {}
            r => return r,
        }
        retry(|| os::move_new(to, aside))?;
        retry(|| os::move_over(from, to)).inspect_err(|_| {
            let _ = os::move_new(aside, to);
        })
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        retry(|| fs::remove_file(path))
    }

    fn remove_dir_all(&self, dir: &Path) -> io::Result<()> {
        // Not worth a wait: what stays is removed the next time.
        fs::remove_dir_all(dir)
    }
}

/// Waits until every file of `plan` can be replaced, so that the usual
/// obstacle is found before the first one is.
fn wait_until_replaceable(root: &Path, plan: &Plan) -> Result<(), UpdateError> {
    for item in plan.items.iter().filter(|i| i.old_sha256.is_some()) {
        let path = root.join(&item.path);
        retry(|| {
            os::check_replaceable(&path).inspect_err(|_| {
                // Someone may have started Detent again.
                let _ = os::stop_programs_below(root);
            })
        })
        .map_err(|e| UpdateError::io(&path, e))?;
    }
    Ok(())
}

/// Is version `v` completely in place, and does it start?
fn check_works(root: &Path, v: &Version) -> Result<(), UpdateError> {
    check_versions(|p| root.join(p), v)?;
    let exe = root.join("current/detent.exe");
    let said = run_version(&exe).map_err(|e| UpdateError::io(&exe, e))?;
    if said.split_whitespace().last() == Some(v.to_string().as_str()) {
        Ok(())
    } else {
        Err(UpdateError::Apply(format!(
            "the new version does not start as expected; it said {said:?}"
        )))
    }
}

/// Do the programs, found with `at`, all say that they are version `v`?
fn check_versions(at: impl Fn(&str) -> PathBuf, v: &Version) -> Result<(), UpdateError> {
    for p in PROGRAMS {
        let path = at(p);
        let is = os::product_version(&path).unwrap_or_default();
        if is != v.to_string() {
            return Err(UpdateError::BadPackage(format!(
                "{} is version {is:?}, not {v}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// What `detent.exe --version` prints.
fn run_version(exe: &Path) -> io::Result<String> {
    let mut child = Command::new(exe)
        .arg("--version")
        .env_clear()
        .current_dir(exe.parent().unwrap_or(exe))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn()?;
    let end = Instant::now() + Duration::from_secs(30);
    // One line: it fits in the pipe's buffer, so it can be read at the end.
    while child.try_wait()?.is_none() {
        if Instant::now() > end {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        sleep(Duration::from_millis(50));
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("it stopped with {}", out.status)));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

// ---- after an interrupted update ---------------------------------------

/// Finishes or takes back an update that was cut short. `true`: the old
/// files are back, this helper's own among them, so the installed one
/// should go on instead. Only with the batch lock held.
fn repair(host: &HelperHost, root: &Path) -> Result<bool, UpdateError> {
    let found = swap::recover(root, &WinDisk, &|v| check_works(root, v))?;
    let put_back = match found {
        Recovered::Nothing => return Ok(false),
        Recovered::PutBack => true,
        Recovered::Finished(_) => false,
    };
    let now = installed_version(root);
    (host.log)(&format!(
        "an update was cut short; {} {now}",
        if put_back { "went back to" } else { "finished" }
    ));
    show_version(host, &now);
    Ok(put_back)
}

/// "Installed apps" shows `v`. Only for show: the MSI goes by its own
/// product version.
fn show_version(host: &HelperHost, v: &Version) {
    if let Err(e) = os::set_display_version(&v.to_string()) {
        (host.log)(&format!("could not set the version Windows lists: {e}"));
    }
}

/// Runs the installed helper with `args` and passes on its exit code.
fn run_installed_helper(
    root: &Path,
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<i32, UpdateError> {
    let exe = root.join("current").join("detent-helper.exe");
    let status = Command::new(&exe)
        .args(args)
        .status()
        .map_err(|e| UpdateError::io(&exe, e))?;
    Ok(status.code().unwrap_or(1))
}

/// See [`super::recover_at_start`].
pub(super) fn recover_at_start(host: &HelperHost) -> Option<i32> {
    let root = own_layout().ok()?;
    if !swap::needs_recovery(&root) && attempts(host).is_empty() {
        return None;
    }
    // Busy: an update or a driver install is going on. Not now, then.
    let lock = BatchLock::take(host.batch_lock).ok()?;
    let put_back = os::prepare_process()
        .and_then(|()| check_root(&root))
        .and_then(|root| repair(host, &root));
    clear_attempts(host);
    drop(lock);
    let code = match put_back {
        Ok(false) => return None,
        Ok(true) => run_installed_helper(&root, std::env::args_os().skip(1)),
        Err(e) => Err(e),
    };
    match code {
        Ok(code) => Some(code),
        Err(e) => {
            // The files are those of one version or a mix that starts; the
            // next helper tries again.
            (host.log)(&format!("could not clear up an update: {e}"));
            None
        }
    }
}

/// Clears up after the staged helper `wait`, which can't delete itself.
pub(super) fn clean(host: &HelperHost, wait: &[u32]) -> Result<i32, UpdateError> {
    for pid in wait {
        os::wait_for_exit(*pid, EXIT_WAIT_MS);
    }
    let root = install_root()?;
    // Busy: whoever has the lock now, a later helper start clears up.
    if let Ok(_lock) = BatchLock::take(host.batch_lock) {
        repair(host, &root)?;
        clear_attempts(host);
    }
    Ok(0)
}

// ---- step 2: verify and prepare ----------------------------------------

/// Verifies the update and prepares its files, with the app still open, then
/// starts the staged copy that replaces them. Returns the exit code.
pub(super) fn run_elevated(host: &HelperHost, req: &ApplyRequest) -> Result<i32, UpdateError> {
    let result = verify_and_prepare(host, req);
    if let Err(e) = &result
        && req.restart
        && os::wait_for_exit(req.wait_pid, 0)
    {
        // The app gave up waiting for this verdict and has quit.
        record_failure(host, e);
        relaunch(host, &install_root()?, true);
        return Ok(1);
    }
    result
}

fn verify_and_prepare(host: &HelperHost, req: &ApplyRequest) -> Result<i32, UpdateError> {
    let root = install_root()?;
    let _ = fs::remove_file(host.data.join(ERROR_FILE));
    let lock = BatchLock::take(host.batch_lock)?;
    clear_attempts(host);
    if repair(host, &root)? {
        drop(lock);
        return run_installed_helper(&root, req.to_args());
    }
    let started = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let attempt = host
        .staging
        .join(format!("{}-{started}", std::process::id()));
    // Fails if it exists. Administrators only, like the staging folder: the
    // helper copies a file there that an unelevated caller names, before it
    // has verified it, and must not hand out what only administrators may
    // read.
    fs::create_dir(&attempt).map_err(|e| UpdateError::io(&attempt, e))?;
    let prepared = prepare(host, req, &root, &attempt, &lock);
    if prepared.is_err() {
        swap::discard(&root, &WinDisk);
        let _ = fs::remove_dir_all(&attempt);
    }
    prepared.map(|()| 0)
}

fn prepare(
    host: &HelperHost,
    req: &ApplyRequest,
    root: &Path,
    attempt: &Path,
    lock: &BatchLock,
) -> Result<(), UpdateError> {
    let from = installed_version(root);
    let trust = UpdateTrust::for_this_build();
    let min_timestamp = read_min_timestamp(&host.staging);
    // The helper's own HTTPS: no proxy, compiled-in roots, GitHub's hosts
    // only (crate::fetch). Small answers only, so the short timeout.
    let http = crate::fetch::Http::elevated(crate::fetch::SHORT_TIMEOUT);
    let staged = stage_and_verify(req, attempt, &trust, &http, &from, min_timestamp)?;
    if let Some(ts) = staged.feed_timestamp.filter(|ts| *ts > min_timestamp) {
        let _ = write_atomic_text(&host.staging, FEED_TIMESTAMP_FILE, &format!("{ts}\n"));
    }
    let to = &staged.release.version;
    let plan = swap::prepare(root, &staged.package, &from, to, &WinDisk)?;
    check_new_files(root, &plan, to)?;
    let _ = fs::remove_file(&staged.package);

    // The files in `current\` can't be replaced by a program that runs from
    // there, so a copy goes on.
    let me = std::env::current_exe().map_err(|e| UpdateError::io("current_exe", e))?;
    let copy = attempt.join("detent-helper.exe");
    fs::copy(&me, &copy).map_err(|e| UpdateError::io(&copy, e))?;
    let mut cmd = Command::new(&copy);
    cmd.arg(STAGED_FLAG)
        .arg("--root")
        .arg(root)
        .arg("--lock")
        .arg(lock.share()?.to_string());
    for pid in [req.wait_pid, std::process::id()] {
        cmd.arg("--wait-pid").arg(pid.to_string());
    }
    if req.restart {
        cmd.arg("--restart");
    }
    cmd.current_dir(attempt)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| UpdateError::io(&copy, e))?;
    (host.log)(&format!("verified the update from {from} to {to}"));
    Ok(())
}

/// The prepared files must be fit to install before anything is replaced:
/// every one with the permissions an installed file has (a move keeps
/// them), and the programs of the right version.
fn check_new_files(root: &Path, plan: &Plan, to: &Version) -> Result<(), UpdateError> {
    let app = Security::of(&root.join(swap::APP))?;
    for item in &plan.items {
        let new = swap::new_file(root, &item.path);
        let new_security = Security::of(&new)?;
        if item.old_sha256.is_some() {
            new_security.check_like(&Security::of(&root.join(&item.path))?, &new)?;
        } else {
            new_security.check_like(&app, &new)?;
        }
    }
    check_versions(|p| swap::new_file(root, p), to)
}

// ---- step 3: replace ---------------------------------------------------

/// The staged copy: waits for the app to quit, replaces the files, and
/// starts the app again, whatever happened. Returns the exit code.
pub(super) fn run_staged(
    host: &HelperHost,
    root: &Path,
    lock: usize,
    wait: &[u32],
    restart: bool,
) -> Result<i32, UpdateError> {
    // Only a copy that `prepare` made in the admin-only staging folder.
    let me = std::env::current_exe().map_err(|e| UpdateError::io("current_exe", e))?;
    let my_base = me.parent().and_then(Path::parent).unwrap_or(&me);
    let same = |a: &Path, b: &Path| matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b);
    if !same(my_base, &host.staging) {
        return Err(UpdateError::Apply(
            "the staged helper is not in the staging folder".into(),
        ));
    }
    let root = check_root(root)?;
    let result = BatchLock::inherited(host.batch_lock, lock).and_then(|_lock| {
        for pid in wait {
            if !os::wait_for_exit(*pid, EXIT_WAIT_MS) {
                (host.log)(&format!("process {pid} did not exit; going on"));
            }
        }
        replace_version(host, &root).inspect_err(|_| {
            // Nothing to do if the swap had begun and was undone.
            swap::discard(&root, &WinDisk);
        })
    });
    // The lock is free again from here on.
    if let Err(e) = &result {
        record_failure(host, e);
    }
    if restart {
        relaunch(host, &root, result.is_err());
    }
    let helper = root.join("current").join("detent-helper.exe");
    let cleaner = Command::new(&helper)
        .arg(CLEAN_FLAG)
        .arg("--wait-pid")
        .arg(std::process::id().to_string())
        .current_dir(&root)
        .spawn();
    if let Err(e) = cleaner {
        // The next helper start clears up instead.
        (host.log)(&format!("could not start {}: {e}", helper.display()));
    }
    Ok(i32::from(result.is_err()))
}

fn replace_version(host: &HelperHost, root: &Path) -> Result<(), UpdateError> {
    let plan = swap::plan(root)?;
    let (from, to) = (plan.from()?, plan.to()?);
    let now = installed_version(root);
    if now != from {
        return Err(UpdateError::Apply(format!(
            "version {now} is installed now, not {from}"
        )));
    }
    require_newer(&to, &now)?;
    swap::check_prepared(root, &plan)?;
    for exe in os::stop_programs_below(root)? {
        (host.log)(&format!("stopped {}", exe.display()));
    }
    wait_until_replaceable(root, &plan)?;
    swap::swap(root, &plan, &WinDisk)?;
    if let Err(e) = check_works(root, &to) {
        return Err(match swap::undo(root, &plan, &WinDisk) {
            Ok(()) => e,
            Err(u) => UpdateError::Apply(format!("{e}; putting the old files back: {u}")),
        });
    }
    show_version(host, &to);
    if let Err(e) = swap::finish(root, &plan, &WinDisk) {
        // The new version is in place; the next helper start clears up.
        (host.log)(&format!("could not clear up: {e}"));
    }
    (host.log)(&format!("updated from {from} to {to}"));
    Ok(())
}

/// Starts the app again, never elevated.
fn relaunch(host: &HelperHost, root: &Path, failed: bool) {
    let app = root.join("current").join("detent-app.exe");
    let args = if failed { APP_FAILED_FLAG } else { "" };
    if let Err(e) = shell::start_unelevated(&app, args) {
        (host.log)(&format!("could not start Detent again: {e}"));
    }
}
