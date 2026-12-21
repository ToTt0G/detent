//! Applying a downloaded update without ever elevating code from a
//! user-writable folder (REVIEW C3/C5, THREAT_MODEL T4/T5).
//!
//! Velopack alone would keep packages and a copy of `Update.exe` under
//! `%LOCALAPPDATA%` for a per-machine install and elevate *that* copy. We
//! never call Velopack's apply from the app. Instead:
//!
//! 1. **App (unelevated)** downloads into `%LOCALAPPDATA%\Detent\updates`,
//!    checks everything once for a quick answer, then starts
//!    `<root>\current\detent-helper.exe --apply-update …` through UAC
//!    ([`launch_elevated`]) and exits.
//! 2. **Helper (elevated, from Program Files)** copies feed, signature and
//!    package into `<root>\update-staging\<id>\` (inherits the Program Files
//!    ACL: only administrators can write), and **verifies the copies again**:
//!    minisign over the feed, newer version, size + SHA-256, Authenticode
//!    publisher of every executable in the package, and of `<root>\Update.exe`.
//!    It copies itself into the staging folder and re-runs from there, so the
//!    process doesn't sit in `current\` while Velopack replaces it.
//! 3. **Staged helper** waits for the app to exit, runs
//!    `<root>\Update.exe apply` on the verified package (already elevated, so
//!    no second prompt) and starts the new `detent-app.exe` **unelevated**
//!    through the shell.
//!
//! Only the app is touched; drivers never are.

use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

use crate::{
    CHANNEL, PACKAGE_ID, UpdateError,
    authenticode::PublisherPolicy,
    feed::{self, MAX_FEED_BYTES, MAX_PACKAGE_BYTES, MAX_SIGNATURE_BYTES, Release},
    package,
};

/// Flag the app passes to the helper (step 1 → 2).
pub const APPLY_FLAG: &str = "--apply-update";
/// Flag the helper passes to its staged copy (step 2 → 3).
pub const STAGED_FLAG: &str = "--apply-update-staged";
/// Folder under the install root for verified copies.
pub const STAGING_DIR: &str = "update-staging";

/// What the app hands to the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyRequest {
    pub package: PathBuf,
    pub feed: PathBuf,
    pub signature: PathBuf,
    /// The app's process id: the update waits for it to exit.
    pub wait_pid: u32,
    /// Start the app again afterwards (unelevated).
    pub restart: bool,
}

impl ApplyRequest {
    /// Command-line arguments for the helper.
    pub fn to_args(&self) -> Vec<OsString> {
        let mut a: Vec<OsString> = vec![
            APPLY_FLAG.into(),
            "--package".into(),
            self.package.clone().into(),
            "--feed".into(),
            self.feed.clone().into(),
            "--signature".into(),
            self.signature.clone().into(),
            "--wait-pid".into(),
            self.wait_pid.to_string().into(),
        ];
        if self.restart {
            a.push("--restart".into());
        }
        a
    }
}

/// Parsed helper invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperMode {
    Apply(ApplyRequest),
    Staged {
        dir: PathBuf,
        wait_pid: u32,
        restart: bool,
    },
}

/// Parses the helper's arguments (without argv\[0\]). `Ok(None)` when they are
/// not an update invocation; strict otherwise (unknown flags are errors).
pub fn parse_helper_args<I, S>(args: I) -> Result<Option<HelperMode>, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let args: Vec<OsString> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let Some(first) = args.first() else {
        return Ok(None);
    };
    let staged = first == STAGED_FLAG;
    if first != APPLY_FLAG && !staged {
        return Ok(None);
    }
    let (mut package, mut feed, mut sig, mut dir, mut pid, mut restart) =
        (None, None, None, None, None, false);
    let mut it = args.into_iter().skip(1);
    if staged {
        dir = it.next().map(PathBuf::from);
    }
    while let Some(flag) = it.next() {
        let flag = flag.to_string_lossy().into_owned();
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--package" if !staged => package = Some(PathBuf::from(value()?)),
            "--feed" if !staged => feed = Some(PathBuf::from(value()?)),
            "--signature" if !staged => sig = Some(PathBuf::from(value()?)),
            "--wait-pid" => {
                pid = Some(
                    value()?
                        .to_string_lossy()
                        .parse::<u32>()
                        .map_err(|e| format!("--wait-pid: {e}"))?,
                );
            }
            "--restart" => restart = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let wait_pid = pid.ok_or("--wait-pid is required")?;
    if staged {
        let dir = dir.ok_or("staging folder missing")?;
        return Ok(Some(HelperMode::Staged {
            dir,
            wait_pid,
            restart,
        }));
    }
    Ok(Some(HelperMode::Apply(ApplyRequest {
        package: package.ok_or("--package is required")?,
        feed: feed.ok_or("--feed is required")?,
        signature: sig.ok_or("--signature is required")?,
        wait_pid,
        restart,
    })))
}

fn read_capped(path: &Path, limit: u64) -> Result<Vec<u8>, UpdateError> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| UpdateError::io(path, e))?;
    let mut out = Vec::new();
    f.take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|e| UpdateError::io(path, e))?;
    if out.len() as u64 > limit {
        return Err(UpdateError::TooLarge {
            what: "file",
            limit,
        });
    }
    Ok(out)
}

/// The checks shared by the app's quick pre-check and the elevated helper:
/// feed signature (any trusted key), channel, newer than `current`, package
/// hash, and the publisher of every executable in the package. `scratch`
/// receives the extracted executables (caller removes it).
pub fn verify_bundle(
    package: &Path,
    feed_path: &Path,
    signature_path: &Path,
    current: &semver::Version,
    policy: &PublisherPolicy,
    scratch: &Path,
) -> Result<Release, UpdateError> {
    let keys = crate::trust::feed_keys().map_err(UpdateError::BadSignature)?;
    verify_bundle_with_keys(
        package,
        feed_path,
        signature_path,
        current,
        policy,
        scratch,
        &keys,
    )
}

pub(crate) fn verify_bundle_with_keys(
    package: &Path,
    feed_path: &Path,
    signature_path: &Path,
    current: &semver::Version,
    policy: &PublisherPolicy,
    scratch: &Path,
    keys: &[minisign_verify::PublicKey],
) -> Result<Release, UpdateError> {
    let feed_bytes = read_capped(feed_path, MAX_FEED_BYTES)?;
    let sig = read_capped(signature_path, MAX_SIGNATURE_BYTES)?;
    let sig = String::from_utf8(sig).map_err(|e| UpdateError::BadSignature(e.to_string()))?;
    feed::verify_feed(&feed_bytes, &sig, keys, CHANNEL, 0)?;
    let releases = feed::releases(&feed_bytes, PACKAGE_ID)?;
    let release = feed::newest_after(&releases, current)
        .ok_or_else(|| UpdateError::BadFeed("no newer release in the signed feed".into()))?;
    package::check_hash(package, &release)?;
    package::verify_executables(package, scratch, &mut |p, name| policy.check(p, name))?;
    Ok(release)
}

/// The version of the running binary (all Detent binaries share it).
pub fn current_version() -> semver::Version {
    semver::Version::parse(env!("CARGO_PKG_VERSION"))
        .unwrap_or_else(|_| semver::Version::new(0, 0, 0))
}

/// Copies `src` into `dir` under `name`, refusing files above `limit`.
fn copy_capped(src: &Path, dir: &Path, name: &str, limit: u64) -> Result<PathBuf, UpdateError> {
    use std::io::Read;
    let dst = dir.join(name);
    let f = std::fs::File::open(src).map_err(|e| UpdateError::io(src, e))?;
    let mut out = std::fs::File::create(&dst).map_err(|e| UpdateError::io(&dst, e))?;
    let n =
        std::io::copy(&mut f.take(limit + 1), &mut out).map_err(|e| UpdateError::io(&dst, e))?;
    if n > limit {
        return Err(UpdateError::TooLarge {
            what: "file",
            limit,
        });
    }
    out.sync_all().map_err(|e| UpdateError::io(&dst, e))?;
    Ok(dst)
}

/// Step 2 without the Windows parts: copy into `staging`, verify the copies.
/// Returns the staged package path and its release.
pub fn stage_and_verify(
    req: &ApplyRequest,
    staging: &Path,
    policy: &PublisherPolicy,
) -> Result<(PathBuf, Release), UpdateError> {
    std::fs::create_dir_all(staging).map_err(|e| UpdateError::io(staging, e))?;
    let feed = copy_capped(&req.feed, staging, "releases.json", MAX_FEED_BYTES)?;
    let sig = copy_capped(
        &req.signature,
        staging,
        "releases.json.minisig",
        MAX_SIGNATURE_BYTES,
    )?;
    let pkg = copy_capped(&req.package, staging, "package.nupkg", MAX_PACKAGE_BYTES)?;
    let scratch = staging.join("pe");
    let result = verify_bundle(&pkg, &feed, &sig, &current_version(), policy, &scratch);
    let _ = std::fs::remove_dir_all(&scratch);
    Ok((pkg, result?))
}

/// The helper's entry point. Call it first thing in `detent-helper`'s
/// `main` with `std::env::args_os().skip(1)`; if it returns `Some(code)`,
/// exit with that code and do nothing else:
///
/// ```no_run
/// if let Some(code) = detent_update::helper_entry(std::env::args_os().skip(1)) {
///     std::process::exit(code);
/// }
/// ```
pub fn helper_entry<I, S>(args: I) -> Option<i32>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mode = match parse_helper_args(args) {
        Ok(None) => return None,
        Ok(Some(m)) => m,
        Err(e) => {
            eprintln!("detent-helper: {e}");
            return Some(2);
        }
    };
    let result = match mode {
        HelperMode::Apply(req) => imp::run_elevated(&req),
        HelperMode::Staged {
            dir,
            wait_pid,
            restart,
        } => imp::run_staged(&dir, wait_pid, restart),
    };
    Some(match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("detent-helper: update failed: {e}");
            imp::record_failure(&e);
            1
        }
    })
}

/// Step 1: start the installed helper elevated (UAC prompt) to apply
/// `req`. On `Ok`, the caller should save state and exit promptly: the
/// update waits for `req.wait_pid` to exit.
pub fn launch_elevated(req: &ApplyRequest) -> Result<(), UpdateError> {
    imp::launch_elevated(req)
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub(super) fn run_elevated(_req: &ApplyRequest) -> Result<(), UpdateError> {
        Err(UpdateError::Unsupported)
    }
    pub(super) fn run_staged(_dir: &Path, _pid: u32, _restart: bool) -> Result<(), UpdateError> {
        Err(UpdateError::Unsupported)
    }
    pub(super) fn launch_elevated(_req: &ApplyRequest) -> Result<(), UpdateError> {
        Err(UpdateError::Unsupported)
    }
    pub(super) fn record_failure(_e: &UpdateError) {}
}

#[cfg(windows)]
mod imp {
    use std::{os::windows::ffi::OsStrExt, process::Command};

    use windows::{
        Win32::{
            Foundation::{CloseHandle, ERROR_CANCELLED, HWND, WAIT_OBJECT_0},
            System::{
                Com::{
                    CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance,
                    CoInitializeEx, CoTaskMemFree, IDispatch, IServiceProvider,
                },
                Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
                Variant::VARIANT,
            },
            UI::{
                Shell::{
                    FOLDERID_ProgramFiles, IShellBrowser, IShellDispatch2, IShellFolderViewDual,
                    IShellWindows, KNOWN_FOLDER_FLAG, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
                    SHELLEXECUTEINFOW, SHGetKnownFolderPath, SID_STopLevelBrowser,
                    SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH, ShellExecuteExW,
                    ShellWindows,
                },
                WindowsAndMessaging::SW_SHOWNORMAL,
            },
        },
        core::{BSTR, Interface, PCWSTR},
    };

    use super::*;

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }

    #[allow(clippy::needless_pass_by_value, reason = "used as map_err(win)")]
    fn win(e: windows::core::Error) -> UpdateError {
        UpdateError::Apply(e.to_string())
    }

    /// `%ProgramFiles%` from the shell (not the environment, which the
    /// unelevated caller controls).
    fn program_files() -> Result<PathBuf, UpdateError> {
        // SAFETY: FOLDERID_ProgramFiles is a static GUID; on success the
        // returned string is NUL-terminated and must be freed with
        // CoTaskMemFree, which we do after copying it.
        unsafe {
            let p = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KNOWN_FOLDER_FLAG(0), None)
                .map_err(win)?;
            let s = p.to_string().map_err(|e| UpdateError::Apply(e.to_string()));
            CoTaskMemFree(Some(p.0 as *const _));
            Ok(PathBuf::from(s?))
        }
    }

    /// The Velopack install root (`<root>\current\<this exe>`), required to
    /// be inside Program Files, with `Update.exe` next to `current`.
    fn install_root() -> Result<PathBuf, UpdateError> {
        let exe = std::env::current_exe().map_err(|e| UpdateError::io("current_exe", e))?;
        let current = exe
            .parent()
            .ok_or_else(|| UpdateError::NotInstalled(exe.display().to_string()))?;
        let root = current
            .parent()
            .ok_or_else(|| UpdateError::NotInstalled(exe.display().to_string()))?;
        let is_current = current
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("current"));
        let pf = program_files()?;
        let pf = pf.canonicalize().unwrap_or(pf);
        let root_c = root.canonicalize().map_err(|e| UpdateError::io(root, e))?;
        if !is_current || !root_c.starts_with(&pf) || !root_c.join("Update.exe").is_file() {
            return Err(UpdateError::NotInstalled(root.display().to_string()));
        }
        Ok(root.to_path_buf())
    }

    pub(super) fn record_failure(e: &UpdateError) {
        if let Ok(root) = install_root().or_else(|_| {
            // From the staged copy: <root>\update-staging\<id>\detent-helper.exe
            std::env::current_exe()
                .ok()
                .and_then(|p| p.ancestors().nth(3).map(Path::to_path_buf))
                .ok_or(UpdateError::Unsupported)
        }) {
            let _ = std::fs::write(
                root.join(STAGING_DIR).join("last-error.txt"),
                format!("{e}\r\n"),
            );
        }
    }

    pub(super) fn launch_elevated(req: &ApplyRequest) -> Result<(), UpdateError> {
        let exe = std::env::current_exe().map_err(|e| UpdateError::io("current_exe", e))?;
        let helper = exe.with_file_name("detent-helper.exe");
        let params: Vec<String> = req
            .to_args()
            .iter()
            .map(|a| quote_arg(&a.to_string_lossy()))
            .collect();
        let params = wide(OsStr::new(&params.join(" ")));
        let file = wide(helper.as_os_str());
        let verb = wide(OsStr::new("runas"));
        let mut info = SHELLEXECUTEINFOW {
            cbSize: crate::authenticode::cb::<SHELLEXECUTEINFOW>(),
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            hwnd: HWND::default(),
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params.as_ptr()),
            nShow: 0,
            ..Default::default()
        };
        // SAFETY: `info` is initialised with cbSize and points to NUL-terminated
        // buffers that outlive the call.
        let r = unsafe { ShellExecuteExW(&mut info) };
        if let Err(e) = r {
            return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
                UpdateError::ElevationCancelled
            } else {
                win(e)
            });
        }
        if !info.hProcess.is_invalid() {
            // SAFETY: we own the process handle returned by ShellExecuteExW.
            unsafe {
                let _ = CloseHandle(info.hProcess);
            }
        }
        Ok(())
    }

    /// Quotes one argument for CommandLineToArgvW.
    fn quote_arg(a: &str) -> String {
        if !a.is_empty() && !a.contains([' ', '\t', '"']) {
            return a.to_owned();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0;
        for c in a.chars() {
            match c {
                '\\' => backslashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n('\\', backslashes));
                    out.push(c);
                    backslashes = 0;
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', backslashes * 2));
        out.push('"');
        out
    }

    pub(super) fn run_elevated(req: &ApplyRequest) -> Result<(), UpdateError> {
        let root = install_root()?;
        let policy = PublisherPolicy::for_this_build();
        let base = root.join(STAGING_DIR);
        // Old attempts: remove what we can (a running staged copy stays).
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                if e.path().is_dir() {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        let _ = std::fs::remove_file(base.join("last-error.txt"));
        let id = format!(
            "{}-{}",
            std::process::id(),
            crate::schedule::unix(std::time::SystemTime::now())
        );
        let staging = base.join(id);
        let (_pkg, release) = stage_and_verify(req, &staging, &policy)?;
        policy.check(&root.join("Update.exe"), "Update.exe")?;
        // Re-run from the staging folder (admin-only), not from current\.
        let me = std::env::current_exe().map_err(|e| UpdateError::io("current_exe", e))?;
        let staged_exe = staging.join("detent-helper.exe");
        std::fs::copy(&me, &staged_exe).map_err(|e| UpdateError::io(&staged_exe, e))?;
        let mut cmd = Command::new(&staged_exe);
        cmd.arg(STAGED_FLAG)
            .arg(&staging)
            .arg("--wait-pid")
            .arg(req.wait_pid.to_string());
        if req.restart {
            cmd.arg("--restart");
        }
        cmd.spawn().map_err(|e| UpdateError::io(&staged_exe, e))?;
        eprintln!(
            "detent-helper: verified {} ({}); applying",
            release.file_name, release.version
        );
        Ok(())
    }

    fn wait_for_exit(pid: u32) {
        // SAFETY: OpenProcess with SYNCHRONIZE only; the handle is closed
        // below. If the process is already gone, OpenProcess fails and we
        // simply continue.
        unsafe {
            if let Ok(h) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
                let r = WaitForSingleObject(h, 120_000);
                let _ = CloseHandle(h);
                if r != WAIT_OBJECT_0 {
                    eprintln!(
                        "detent-helper: process {pid} did not exit in 2 minutes; applying anyway"
                    );
                }
            }
        }
    }

    pub(super) fn run_staged(dir: &Path, wait_pid: u32, restart: bool) -> Result<(), UpdateError> {
        // Must be <root>\update-staging\<id>\detent-helper.exe, and that
        // root must be a real install.
        let me = std::env::current_exe().map_err(|e| UpdateError::io("current_exe", e))?;
        let me_dir = me.parent().map(Path::to_path_buf).unwrap_or_default();
        let dir_c = dir.canonicalize().map_err(|e| UpdateError::io(dir, e))?;
        if me_dir.canonicalize().ok().as_deref() != Some(dir_c.as_path()) {
            return Err(UpdateError::Apply(
                "staged helper is not in its staging folder".into(),
            ));
        }
        let base = dir_c.parent().ok_or(UpdateError::Unsupported)?;
        let root = base.parent().ok_or(UpdateError::Unsupported)?.to_path_buf();
        let pf = program_files()?;
        let pf = pf.canonicalize().unwrap_or(pf);
        if !base.file_name().is_some_and(|n| n == STAGING_DIR) || !root.starts_with(&pf) {
            return Err(UpdateError::NotInstalled(root.display().to_string()));
        }
        wait_for_exit(wait_pid);
        let pkg = dir_c.join("package.nupkg");
        let status = Command::new(root.join("Update.exe"))
            .arg("apply")
            .arg("--package")
            .arg(&pkg)
            .arg("--root")
            .arg(&root)
            .arg("--packageDir")
            .arg(&dir_c)
            .arg("--norestart")
            .status()
            .map_err(|e| UpdateError::io(root.join("Update.exe"), e))?;
        let _ = std::fs::remove_file(&pkg);
        if !status.success() {
            return Err(UpdateError::Apply(format!(
                "Update.exe apply failed: {status}"
            )));
        }
        if restart {
            let app = root.join("current").join("detent-app.exe");
            if let Err(e) = start_unelevated(&app) {
                eprintln!("detent-helper: could not restart Detent: {e}");
            }
        }
        Ok(())
    }

    /// Starts `exe` as the signed-in user, not elevated, by asking the
    /// desktop's Explorer to launch it (IShellDispatch2::ShellExecute).
    /// Raymond Chen, "How can I launch an unelevated process from my
    /// elevated process and vice versa?" (The Old New Thing, 2013).
    pub(crate) fn start_unelevated(exe: &Path) -> Result<(), UpdateError> {
        // SAFETY: plain COM calls on this thread; every interface is a
        // ref-counted windows-rs smart pointer released on drop; all
        // VARIANT/BSTR arguments live across the calls that use them.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let windows: IShellWindows =
                CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER).map_err(win)?;
            let loc = VARIANT::from(0i32); // CSIDL_DESKTOP
            let empty = VARIANT::default();
            let mut hwnd = 0i32;
            let disp: IDispatch = windows
                .FindWindowSW(&loc, &empty, SWC_DESKTOP, &mut hwnd, SWFO_NEEDDISPATCH)
                .map_err(win)?;
            let sp: IServiceProvider = disp.cast().map_err(win)?;
            let browser: IShellBrowser = sp.QueryService(&SID_STopLevelBrowser).map_err(win)?;
            let view = browser.QueryActiveShellView().map_err(win)?;
            let bg: IDispatch = view.GetItemObject(SVGIO_BACKGROUND).map_err(win)?;
            let folder: IShellFolderViewDual = bg.cast().map_err(win)?;
            let shell: IShellDispatch2 = folder.Application().map_err(win)?.cast().map_err(win)?;
            let file = BSTR::from(exe.as_os_str().to_string_lossy().as_ref());
            let dir = exe
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            shell
                .ShellExecute(
                    &file,
                    &VARIANT::from(""),
                    &VARIANT::from(dir.as_str()),
                    &VARIANT::from(""),
                    &VARIANT::from(SW_SHOWNORMAL.0),
                )
                .map_err(win)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::quote_arg;

        #[test]
        fn quoting() {
            assert_eq!(quote_arg("abc"), "abc");
            assert_eq!(quote_arg("a b"), "\"a b\"");
            assert_eq!(
                quote_arg("C:\\Program Files\\"),
                "\"C:\\Program Files\\\\\""
            );
            assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    #[test]
    fn args_round_trip() {
        let req = ApplyRequest {
            package: "C:\\Users\\a b\\p.nupkg".into(),
            feed: "f.json".into(),
            signature: "f.json.minisig".into(),
            wait_pid: 42,
            restart: true,
        };
        let parsed = parse_helper_args(req.to_args()).unwrap();
        assert_eq!(parsed, Some(HelperMode::Apply(req)));
    }

    #[test]
    fn not_an_update_invocation() {
        assert_eq!(parse_helper_args(Vec::<String>::new()), Ok(None));
        assert_eq!(parse_helper_args(["--fake"]), Ok(None));
        assert_eq!(helper_entry(["--serve"]), None);
    }

    #[test]
    fn strict_parsing() {
        assert!(parse_helper_args([APPLY_FLAG, "--package", "p"]).is_err());
        assert!(parse_helper_args([APPLY_FLAG, "--wait-pid", "x"]).is_err());
        assert!(parse_helper_args([APPLY_FLAG, "--bogus"]).is_err());
        assert!(
            parse_helper_args([STAGED_FLAG, "d", "--package", "p", "--wait-pid", "1"]).is_err()
        );
        assert_eq!(
            parse_helper_args([STAGED_FLAG, "d", "--wait-pid", "7"]).unwrap(),
            Some(HelperMode::Staged {
                dir: "d".into(),
                wait_pid: 7,
                restart: false
            })
        );
    }
}
