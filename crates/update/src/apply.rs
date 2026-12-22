//! Applying a downloaded update without ever elevating code from a
//! user-writable folder (REVIEW C3/C5, THREAT_MODEL T4/T5).
//!
//! Velopack makes our package and MSI, but never applies an update: its
//! `Update.exe` can lose the installed app when a file is in use, writes in
//! folders the user controls while elevated, and stops the helper that
//! started it. Our elevated helper replaces the files itself:
//!
//! 1. **App (unelevated)** downloads into `%LOCALAPPDATA%\Detent\updates`,
//!    checks everything once for a quick answer, then starts
//!    `<root>\current\detent-helper.exe --apply-update …` through UAC
//!    ([`launch_elevated`]) and waits for its verdict.
//! 2. **Helper (elevated, from Program Files)** takes the PC-wide batch lock,
//!    so no driver install runs until the update is over, or refuses. It
//!    copies the package into `%ProgramData%\Detent\update\<attempt>\`
//!    (administrators only) and **verifies that copy itself** by the rule in
//!    [`crate::policy`]. With a feed key it takes the feed and its signature
//!    from the app too (they vouch for themselves); with GitHub trust it
//!    takes **only a version and the package path**, asks GitHub for that
//!    release's facts itself ([`crate::github`]), over its own hardened HTTPS
//!    ([`crate::fetch::Http::elevated`]). The version must be newer than the
//!    installed one. Then it unpacks the new files next to the installed
//!    ones, on the same volume and under the same permissions, checks them,
//!    and starts a copy of itself from the attempt's folder. Anything wrong
//!    is a refusal with nothing changed, and the app stays open.
//! 3. **Staged copy** waits for the app to exit, stops what else of Detent
//!    runs, and replaces the files one by one, the app last ([`swap`] says
//!    why that survives a crash at any point). It confirms that the new
//!    version starts, or puts the old one back; then it starts the app
//!    **unelevated** through the shell, with [`APP_FAILED_FLAG`] if the
//!    update failed.
//! 4. The installed helper clears up after the staged copy
//!    (`--clean-update`), and every later start of it ([`recover_at_start`])
//!    puts right an update that was cut short.
//!
//! Only the app is touched; drivers never are.

use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

use semver::Version;

use crate::{
    CHANNEL, PACKAGE_ID, UpdateError,
    authenticode::PublisherPolicy,
    feed::{self, MAX_FEED_BYTES, MAX_PACKAGE_BYTES, MAX_SIGNATURE_BYTES, Release},
    fetch::Fetch,
    github, package,
    policy::{Anchor, UpdateTrust},
};

/// Flag the app passes to the helper (step 1 → 2).
pub const APPLY_FLAG: &str = "--apply-update";
/// Flag the helper passes to its staged copy (step 2 → 3).
pub const STAGED_FLAG: &str = "--apply-update-staged";
/// Flag the staged copy passes to the installed helper (step 3 → 4).
pub const CLEAN_FLAG: &str = "--clean-update";
/// Flag the app is started with after an update that failed once it had
/// quit; the reason is in [`crate::Updater::last_apply_error`].
pub const APP_FAILED_FLAG: &str = "--update-failed";

/// A release feed and its minisign signature, as downloaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedFiles {
    pub feed: PathBuf,
    pub signature: PathBuf,
}

/// What the app hands to the helper: never a hash or a size. Everything
/// the helper trusts it verifies itself ([`crate::policy`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyRequest {
    /// The version the app downloaded.
    pub version: Version,
    pub package: PathBuf,
    /// Feed-key builds only: the release's feed and signature (they vouch
    /// for themselves). With GitHub trust the helper refuses them.
    pub feed: Option<FeedFiles>,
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
            "--version".into(),
            self.version.to_string().into(),
            "--package".into(),
            self.package.clone().into(),
        ];
        if let Some(f) = &self.feed {
            a.extend([
                "--feed".into(),
                f.feed.clone().into(),
                "--signature".into(),
                f.signature.clone().into(),
            ]);
        }
        a.extend(["--wait-pid".into(), self.wait_pid.to_string().into()]);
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
        /// The install root.
        root: PathBuf,
        /// The inherited handle that holds the batch lock.
        lock: usize,
        /// The app and the first helper: gone before anything is replaced.
        wait_pids: Vec<u32>,
        restart: bool,
    },
    Clean {
        wait_pids: Vec<u32>,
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
    let (apply, staged) = (first == APPLY_FLAG, first == STAGED_FLAG);
    if !apply && !staged && first != CLEAN_FLAG {
        return Ok(None);
    }
    let (mut version, mut package, mut feed, mut sig) = (None, None, None, None);
    let (mut root, mut lock, mut restart) = (None, None, false);
    let mut wait_pids = Vec::new();
    let mut it = args.into_iter().skip(1);
    while let Some(flag) = it.next() {
        let flag = flag.to_string_lossy().into_owned();
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--version" if apply => {
                let v = value()?;
                version = Some(
                    Version::parse(&v.to_string_lossy()).map_err(|e| format!("--version: {e}"))?,
                );
            }
            "--package" if apply => package = Some(PathBuf::from(value()?)),
            "--feed" if apply => feed = Some(PathBuf::from(value()?)),
            "--signature" if apply => sig = Some(PathBuf::from(value()?)),
            "--root" if staged => root = Some(PathBuf::from(value()?)),
            "--lock" if staged => lock = Some(number(&flag, &value()?)?),
            "--wait-pid" => wait_pids.push(number(&flag, &value()?)?),
            "--restart" if apply || staged => restart = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let Some(&wait_pid) = wait_pids.first() else {
        return Err("--wait-pid is required".into());
    };
    if staged {
        return Ok(Some(HelperMode::Staged {
            root: root.ok_or("--root is required")?,
            lock: lock.ok_or("--lock is required")?,
            wait_pids,
            restart,
        }));
    }
    if !apply {
        return Ok(Some(HelperMode::Clean { wait_pids }));
    }
    let feed = match (feed, sig) {
        (Some(feed), Some(signature)) => Some(FeedFiles { feed, signature }),
        (None, None) => None,
        _ => return Err("--feed and --signature go together".into()),
    };
    Ok(Some(HelperMode::Apply(ApplyRequest {
        version: version.ok_or("--version is required")?,
        package: package.ok_or("--package is required")?,
        feed,
        wait_pid,
        restart,
    })))
}

fn number<T: std::str::FromStr<Err = std::num::ParseIntError>>(
    flag: &str,
    value: &OsStr,
) -> Result<T, String> {
    value
        .to_string_lossy()
        .parse()
        .map_err(|e| format!("{flag}: {e}"))
}

/// Whether `s` is a plain local absolute Windows path (`X:\...`), with no
/// `..` / `.` components, UNC (`\\server\share`), device (`\\.\`), verbatim
/// (`\\?\`), extra colons (alternate data streams), or control characters.
#[must_use]
pub fn is_safe_windows_input_path(s: &str) -> bool {
    let b = s.as_bytes();
    let drive = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/');
    if !drive || s.len() > 260 {
        return false;
    }
    if s.chars().any(char::is_control) {
        return false;
    }
    if s[2..].contains([':', '*', '?', '"', '<', '>', '|']) {
        return false;
    }
    !s.split(['\\', '/']).any(|part| part == ".." || part == ".")
}

/// Turns a Windows verbatim drive path `\\?\C:\foo` into `C:\foo`, leaving
/// `\\?\UNC\...` and all other paths untouched. Explorer's
/// `IShellDispatch2::ShellExecute` rejects `\\?\` paths.
#[cfg(any(windows, test))]
#[must_use]
pub(crate) fn strip_verbatim_drive(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            return PathBuf::from(rest);
        }
    }
    p.to_path_buf()
}

/// Whether `path` is strictly inside `base` (case-insensitive per component).
#[cfg(any(windows, test))]
#[must_use]
pub(crate) fn is_under_dir(path: &Path, base: &Path) -> bool {
    let mut pc = path.components();
    for bc in base.components() {
        let Some(c) = pc.next() else {
            return false;
        };
        if !c.as_os_str().eq_ignore_ascii_case(bc.as_os_str()) {
            return false;
        }
    }
    pc.next().is_some()
}

fn validate_input_path(path: &Path) -> Result<(), UpdateError> {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let s = path.to_string_lossy();
        let ok = is_safe_windows_input_path(&s)
            && path.components().all(|c| match c {
                Component::Prefix(px) => matches!(px.kind(), Prefix::Disk(_)),
                Component::RootDir | Component::Normal(_) => true,
                Component::CurDir | Component::ParentDir => false,
            });
        if !ok {
            return Err(UpdateError::Apply(format!(
                "refusing non-local or unsafe input path: {}",
                path.display()
            )));
        }
    }
    #[cfg(not(windows))]
    {
        use std::path::Component;
        if path.to_string_lossy().contains('\0')
            || path.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(UpdateError::Apply(format!(
                "refusing unsafe input path: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Opens a caller-supplied input file safely: rejects non-local paths,
/// symlinks/reparse points, and (on Windows) non-disk handles such as named
/// pipes (opening with `SECURITY_IDENTIFICATION` QoS so impersonation is
/// impossible even in a race).
fn open_input_file(src: &Path) -> Result<std::fs::File, UpdateError> {
    validate_input_path(src)?;
    let meta = std::fs::symlink_metadata(src).map_err(|e| UpdateError::io(src, e))?;
    if !meta.is_file() {
        return Err(UpdateError::Apply(format!(
            "input path is not a regular file: {}",
            src.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawHandle,
        };
        use windows::Win32::{
            Foundation::HANDLE,
            Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_TYPE_DISK, GetFileType},
        };
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(UpdateError::Apply(format!(
                "refusing reparse point as input: {}",
                src.display()
            )));
        }
        // SECURITY_IDENTIFICATION (0x0001_0000): Rust ORs SECURITY_SQOS_PRESENT,
        // blocking ImpersonateNamedPipeClient even if a file raced to a pipe.
        const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(src)
            .map_err(|e| UpdateError::io(src, e))?;
        // SAFETY: `f` is a live file handle owned by `f`.
        let kind = unsafe { GetFileType(HANDLE(f.as_raw_handle())) };
        if kind != FILE_TYPE_DISK {
            return Err(UpdateError::Apply(format!(
                "input path is not a disk file: {}",
                src.display()
            )));
        }
        Ok(f)
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(src).map_err(|e| UpdateError::io(src, e))
    }
}

/// Test hook for `update-selftest input` (Windows dry runs): opens `path`
/// exactly as the elevated helper opens a caller-supplied input (path
/// shape, no links, `SECURITY_IDENTIFICATION`, disk files only) and returns
/// its length. Reads nothing else and writes nothing.
#[doc(hidden)]
pub fn selftest_open_input(path: &Path) -> Result<u64, UpdateError> {
    let f = open_input_file(path)?;
    f.metadata()
        .map(|m| m.len())
        .map_err(|e| UpdateError::io(path, e))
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
    current: &Version,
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
        0,
    )
    .map(|(r, _)| r)
}

#[allow(clippy::too_many_arguments, reason = "explicit verification inputs")]
pub(crate) fn verify_bundle_with_keys(
    package: &Path,
    feed_path: &Path,
    signature_path: &Path,
    current: &semver::Version,
    policy: &PublisherPolicy,
    scratch: &Path,
    keys: &[minisign_verify::PublicKey],
    min_timestamp: u64,
) -> Result<(Release, u64), UpdateError> {
    let feed_bytes = read_capped(feed_path, MAX_FEED_BYTES)?;
    let sig = read_capped(signature_path, MAX_SIGNATURE_BYTES)?;
    let sig = String::from_utf8(sig).map_err(|e| UpdateError::BadSignature(e.to_string()))?;
    let facts = feed::verify_feed(&feed_bytes, &sig, keys, CHANNEL, min_timestamp)?;
    let releases = feed::releases(&feed_bytes, PACKAGE_ID)?;
    let release = feed::newest_after(&releases, current)
        .ok_or_else(|| UpdateError::BadFeed("no newer release in the signed feed".into()))?;
    package::check_hash(package, &release)?;
    package::verify_executables(package, scratch, &mut |p, name| policy.check(p, name))?;
    Ok((release, facts.timestamp))
}

/// The version of the running binary (all Detent binaries share it).
pub fn current_version() -> semver::Version {
    semver::Version::parse(env!("CARGO_PKG_VERSION"))
        .unwrap_or_else(|_| semver::Version::new(0, 0, 0))
}

/// Copies `src` into `dir` under `name` using `create_new`, refusing unsafe
/// sources and files above `limit`.
fn copy_capped(src: &Path, dir: &Path, name: &str, limit: u64) -> Result<PathBuf, UpdateError> {
    use std::io::Read;
    let dst = dir.join(name);
    let f = open_input_file(src)?;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dst)
        .map_err(|e| UpdateError::io(&dst, e))?;
    let n = std::io::copy(&mut f.take(limit + 1), &mut out).map_err(|e| {
        let _ = std::fs::remove_file(&dst);
        UpdateError::io(&dst, e)
    })?;
    if n > limit {
        drop(out);
        let _ = std::fs::remove_file(&dst);
        return Err(UpdateError::TooLarge {
            what: "file",
            limit,
        });
    }
    out.sync_all().map_err(|e| UpdateError::io(&dst, e))?;
    Ok(dst)
}

/// What step 2 verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    /// The admin-only copy of the package that was verified.
    pub package: PathBuf,
    pub release: Release,
    /// The signed feed's timestamp (feed-key builds).
    pub feed_timestamp: Option<u64>,
}

/// Step 2 without the Windows parts: verify `req` by `trust`'s rule into
/// the (admin-only) folder `staging`, against `current`, the installed
/// version. With a feed key: copy feed, signature and package, verify the
/// copies, and require the signed feed to be at least `min_timestamp`. With
/// GitHub trust: ask GitHub through `fetch` for release `req.version`'s
/// facts, then copy the package (never more bytes than the release says)
/// and check the copy against them.
pub fn stage_and_verify(
    req: &ApplyRequest,
    staging: &Path,
    trust: &UpdateTrust,
    fetch: &dyn Fetch,
    current: &Version,
    min_timestamp: u64,
) -> Result<Staged, UpdateError> {
    std::fs::create_dir_all(staging).map_err(|e| UpdateError::io(staging, e))?;
    let scratch = staging.join("pe");
    match &trust.anchor {
        Anchor::FeedKey(_) => {
            let keys = trust.require_keys()?;
            let files = req.feed.as_ref().ok_or_else(|| {
                UpdateError::Apply("this build needs the release's signed feed".into())
            })?;
            let feed = copy_capped(&files.feed, staging, "releases.json", MAX_FEED_BYTES)?;
            let sig = copy_capped(
                &files.signature,
                staging,
                "releases.json.minisig",
                MAX_SIGNATURE_BYTES,
            )?;
            let pkg = copy_capped(&req.package, staging, "package.nupkg", MAX_PACKAGE_BYTES)?;
            let result = verify_bundle_with_keys(
                &pkg,
                &feed,
                &sig,
                current,
                &trust.publisher,
                &scratch,
                keys,
                min_timestamp,
            );
            let _ = std::fs::remove_dir_all(&scratch);
            let (release, ts) = result?;
            if release.version != req.version {
                return Err(UpdateError::BadFeed(format!(
                    "the signed feed offers {}, not {}",
                    release.version, req.version
                )));
            }
            Ok(Staged {
                package: pkg,
                release,
                feed_timestamp: Some(ts),
            })
        }
        Anchor::GitHubRelease => {
            if req.feed.is_some() {
                return Err(UpdateError::Apply(
                    "this build takes the release's facts from GitHub, not from the app".into(),
                ));
            }
            require_newer(&req.version, current)?;
            let release = github::fetch_release(fetch, &req.version, CHANNEL, PACKAGE_ID)?;
            let pkg = copy_capped(&req.package, staging, "package.nupkg", release.size)?;
            let result = package::check_hash(&pkg, &release).and_then(|()| {
                package::verify_executables(&pkg, &scratch, &mut |p, name| {
                    trust.publisher.check(p, name)
                })
            });
            let _ = std::fs::remove_dir_all(&scratch);
            result?;
            Ok(Staged {
                package: pkg,
                release,
                feed_timestamp: None,
            })
        }
    }
}

fn require_newer(offered: &Version, current: &Version) -> Result<(), UpdateError> {
    if feed::is_newer(offered, current) {
        Ok(())
    } else {
        Err(UpdateError::NotNewer {
            offered: offered.to_string(),
            installed: current.to_string(),
        })
    }
}

/// What the helper program gives its update half: its own folders, lock and
/// log.
#[derive(Debug, Clone)]
pub struct HelperHost {
    /// `%ProgramData%\Detent`: everyone reads, only administrators write.
    pub data: PathBuf,
    /// Its `update` folder: administrators only, whatever was there before.
    pub staging: PathBuf,
    /// The name of the PC-wide batch lock.
    pub batch_lock: &'static str,
    pub log: fn(&str),
}

/// The update half of `detent-helper`. Call it first thing in `main` with
/// `std::env::args_os().skip(1)`; if it returns `Some(code)`, exit with that
/// code and do nothing else. `host` is called only for an update, once the
/// process is known to be elevated; it prepares the folders.
pub fn helper_entry<I, S>(args: I, host: impl FnOnce() -> Result<HelperHost, String>) -> Option<i32>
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
    let host = match imp::prepare_process()
        .map_err(|e| e.to_string())
        .and_then(|()| host())
    {
        Ok(h) => h,
        Err(e) => {
            eprintln!("detent-helper: {e}");
            return Some(1);
        }
    };
    let result = match mode {
        HelperMode::Apply(req) => imp::run_elevated(&host, &req),
        HelperMode::Staged {
            root,
            lock,
            wait_pids,
            restart,
        } => imp::run_staged(&host, &root, lock, &wait_pids, restart),
        HelperMode::Clean { wait_pids } => imp::clean(&host, &wait_pids),
    };
    Some(result.unwrap_or_else(|e| {
        imp::record_failure(&host, &e);
        1
    }))
}

/// Puts right what an update that was cut short left behind. Call it when
/// the elevated helper starts for anything else, before it serves. If it
/// returns `Some(code)`, the old version's files are back, among them the
/// helper's own, and the installed helper has already done this one's job
/// with the same arguments: exit with that code.
pub fn recover_at_start(host: &HelperHost) -> Option<i32> {
    imp::recover_at_start(host)
}

/// Can this copy of Detent update itself in place: is it a per-machine
/// install in Program Files (not a portable or development run)? Checked
/// before offering "Update to X"; the helper checks again, strictly.
pub fn is_installed() -> bool {
    imp::installed()
}

/// Step 1: start the installed helper elevated (UAC prompt) to apply
/// `req`, and wait for its verdict on the update (step 2). On `Ok` it was
/// verified: the caller should save state and exit promptly, as the update
/// waits for `req.wait_pid` to exit. On `Err` nothing was changed and the
/// app stays open.
pub fn launch_elevated(req: &ApplyRequest) -> Result<(), UpdateError> {
    imp::launch_elevated(req)
}

#[cfg(windows)]
mod os;
#[cfg(windows)]
mod shell;
// Portable, so its tests run everywhere; only Windows uses it.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) mod swap;
#[cfg(windows)]
mod win;

#[cfg(windows)]
mod imp {
    pub(super) use super::{
        os::prepare_process,
        shell::launch_elevated,
        win::{clean, installed, record_failure, recover_at_start, run_elevated, run_staged},
    };
}

/// `%ProgramData%\Detent`.
#[cfg(windows)]
pub(crate) fn data_dir() -> Option<PathBuf> {
    os::known_folder(&windows::Win32::UI::Shell::FOLDERID_ProgramData)
        .ok()
        .map(|p| p.join(PACKAGE_ID))
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub(super) fn prepare_process() -> Result<(), UpdateError> {
        Err(UpdateError::Unsupported)
    }
    pub(super) fn run_elevated(_: &HelperHost, _: &ApplyRequest) -> Result<i32, UpdateError> {
        Err(UpdateError::Unsupported)
    }
    pub(super) fn run_staged(
        _: &HelperHost,
        _: &Path,
        _: usize,
        _: &[u32],
        _: bool,
    ) -> Result<i32, UpdateError> {
        Err(UpdateError::Unsupported)
    }
    pub(super) fn clean(_: &HelperHost, _: &[u32]) -> Result<i32, UpdateError> {
        Err(UpdateError::Unsupported)
    }
    pub(super) fn recover_at_start(_: &HelperHost) -> Option<i32> {
        None
    }
    pub(super) fn launch_elevated(_: &ApplyRequest) -> Result<(), UpdateError> {
        Err(UpdateError::Unsupported)
    }
    pub(super) fn record_failure(_: &HelperHost, _: &UpdateError) {}
    pub(super) fn installed() -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    #[test]
    fn args_round_trip() {
        let mut req = ApplyRequest {
            version: Version::new(0, 2, 3),
            package: "C:\\Users\\a b\\p.nupkg".into(),
            feed: Some(FeedFiles {
                feed: "f.json".into(),
                signature: "f.json.minisig".into(),
            }),
            wait_pid: 42,
            restart: true,
        };
        let parsed = parse_helper_args(req.to_args()).unwrap();
        assert_eq!(parsed, Some(HelperMode::Apply(req.clone())));
        // GitHub trust: a version and a path, nothing else.
        req.feed = None;
        let parsed = parse_helper_args(req.to_args()).unwrap();
        assert_eq!(parsed, Some(HelperMode::Apply(req)));
    }

    #[test]
    fn not_an_update_invocation() {
        assert_eq!(parse_helper_args(Vec::<String>::new()), Ok(None));
        assert_eq!(parse_helper_args(["--fake"]), Ok(None));
        assert_eq!(
            helper_entry(["--serve"], || Err("not asked for".into())),
            None
        );
    }

    #[test]
    fn strict_parsing() {
        assert!(parse_helper_args([APPLY_FLAG, "--package", "p"]).is_err());
        assert!(parse_helper_args([APPLY_FLAG, "--wait-pid", "x"]).is_err());
        assert!(parse_helper_args([APPLY_FLAG, "--bogus"]).is_err());
        // No hash, size or half a feed from the app.
        for bad in [
            &[
                APPLY_FLAG,
                "--version",
                "1.0.0",
                "--package",
                "p",
                "--wait-pid",
                "1",
                "--sha256",
                "x",
            ][..],
            &[
                APPLY_FLAG,
                "--version",
                "1.0.0",
                "--package",
                "p",
                "--wait-pid",
                "1",
                "--size",
                "1",
            ],
            &[
                APPLY_FLAG,
                "--version",
                "1.0.0",
                "--package",
                "p",
                "--feed",
                "f",
                "--wait-pid",
                "1",
            ],
            &[APPLY_FLAG, "--package", "p", "--wait-pid", "1"],
            &[
                APPLY_FLAG,
                "--version",
                "v1",
                "--package",
                "p",
                "--wait-pid",
                "1",
            ],
        ] {
            assert!(parse_helper_args(bad).is_err(), "{bad:?}");
        }
        // Each step takes its own arguments only.
        let staged = [STAGED_FLAG, "--root", "r", "--lock", "188"];
        let with = |more: &[&'static str]| [&staged[..], more].concat();
        assert!(parse_helper_args(with(&[])).is_err());
        assert!(parse_helper_args(with(&["--wait-pid", "1", "--package", "p"])).is_err());
        assert!(parse_helper_args([STAGED_FLAG, "--root", "r", "--wait-pid", "1"]).is_err());
        assert_eq!(
            parse_helper_args(with(&["--wait-pid", "7", "--wait-pid", "8"])).unwrap(),
            Some(HelperMode::Staged {
                root: "r".into(),
                lock: 188,
                wait_pids: vec![7, 8],
                restart: false
            })
        );
        assert!(parse_helper_args([CLEAN_FLAG, "--wait-pid", "7", "--restart"]).is_err());
        assert_eq!(
            parse_helper_args([CLEAN_FLAG, "--wait-pid", "7"]).unwrap(),
            Some(HelperMode::Clean { wait_pids: vec![7] })
        );
    }

    #[test]
    fn input_paths_reject_unc_pipes_and_traversal() {
        for ok in [
            r"C:\Users\me\AppData\Local\Detent\updates\1.0.0\p.nupkg",
            "D:/updates/releases.win.json",
        ] {
            assert!(is_safe_windows_input_path(ok), "{ok}");
        }
        for bad in [
            r"\\attacker\share\p.nupkg",
            r"\\.\pipe\evil",
            r"\\?\C:\Users\me\p.nupkg",
            r"C:\Users\me\..\evil.nupkg",
            r"C:\Users\me\.\p.nupkg",
            r"C:\Users\me\p.nupkg:ads",
            "C:\\Users\\me\\p\0.nupkg",
            "relative\\p.nupkg",
            "C:relative.nupkg",
            "",
        ] {
            assert!(!is_safe_windows_input_path(bad), "{bad}");
        }
    }

    #[test]
    fn verbatim_stripping_and_containment() {
        assert_eq!(
            strip_verbatim_drive(Path::new(r"\\?\C:\Program Files\Detent")),
            PathBuf::from(r"C:\Program Files\Detent")
        );
        assert_eq!(
            strip_verbatim_drive(Path::new(r"\\?\UNC\server\share\x")),
            PathBuf::from(r"\\?\UNC\server\share\x")
        );
        assert!(is_under_dir(
            Path::new("/Program Files/Detent"),
            Path::new("/program files")
        ));
        assert!(!is_under_dir(
            Path::new("/Program Files"),
            Path::new("/Program Files")
        ));
        assert!(!is_under_dir(
            Path::new("/Program Files Evil/Detent"),
            Path::new("/Program Files")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn copy_capped_rejects_symlinks_and_existing_dest() {
        let dir = std::env::temp_dir().join(format!("detent-apply-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.txt");
        let link = dir.join("link.txt");
        std::fs::write(&real, b"hello").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let dst_dir = dir.join("dst");
        std::fs::create_dir_all(&dst_dir).unwrap();
        assert!(copy_capped(&link, &dst_dir, "out.txt", 1024).is_err());
        assert!(copy_capped(&real, &dst_dir, "out.txt", 1024).is_ok());
        // create_new refuses to overwrite an existing file in staging.
        assert!(copy_capped(&real, &dst_dir, "out.txt", 1024).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
