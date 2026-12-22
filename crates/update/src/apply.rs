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
//! 2. **Helper (elevated, from Program Files)** copies the package into
//!    `<root>\update-staging\<id>\` (admins only), and **verifies the copy
//!    itself** by the rule in [`crate::policy`]. With a feed key it takes the
//!    feed and its signature from the app too (they vouch for themselves);
//!    with GitHub trust it takes **only a version and the package path**,
//!    asks GitHub for that release's facts itself ([`crate::github`]), over
//!    its own hardened HTTPS ([`crate::fetch::Http::elevated`]), and
//!    requires a version strictly newer than the one installed. Then the
//!    publisher of every executable in the package and of `<root>\Update.exe`
//!    when one is pinned. Anything wrong, or GitHub out of reach, refuses
//!    with nothing changed; the app waits for this step's answer and stays
//!    open on a refusal. It copies itself into the staging folder and
//!    re-runs from there, so the process doesn't sit in `current\` while
//!    Velopack replaces it.
//! 3. **Staged helper** re-checks the staged package against what step 2
//!    verified (kept in the admin-only folder), waits for the app to exit, runs
//!    `<root>\Update.exe apply` on the verified package (already elevated, so
//!    no second prompt) and starts the new `detent-app.exe` **unelevated**
//!    through the shell.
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
/// Folder under the install root for verified copies.
pub const STAGING_DIR: &str = "update-staging";

/// The verified facts the elevated helper keeps in the admin-only staging
/// folder (GitHub trust), for the staged step's re-check.
const FACTS_FILE: &str = "release.json";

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
    let (mut version, mut package, mut feed, mut sig, mut dir, mut pid, mut restart) =
        (None, None, None, None, None, None, false);
    let mut it = args.into_iter().skip(1);
    if staged {
        dir = it.next().map(PathBuf::from);
    }
    while let Some(flag) = it.next() {
        let flag = flag.to_string_lossy().into_owned();
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--version" if !staged => {
                let v = value()?;
                version = Some(
                    Version::parse(&v.to_string_lossy()).map_err(|e| format!("--version: {e}"))?,
                );
            }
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
/// `\\?\UNC\...` and all other paths untouched. Velopack's `Update.exe` and
/// Explorer's `IShellDispatch2::ShellExecute` reject `\\?\` paths.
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

/// The release facts kept for the staged step (GitHub trust).
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Facts {
    version: String,
    file_name: String,
    sha256: String,
    size: u64,
}

/// Step 2 without the Windows parts: verify `req` by `trust`'s rule into
/// the (admin-only) folder `staging`, against `current`, the installed
/// version. With a feed key: copy feed, signature and package, verify the
/// copies, and require the signed feed to be at least `min_timestamp`. With
/// GitHub trust: ask GitHub through `fetch` for release `req.version`'s
/// facts, then copy the package (never more bytes than the release says)
/// and check the copy against them; the facts are kept for
/// [`recheck_staged`].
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
            let facts = Facts {
                version: release.version.to_string(),
                file_name: release.file_name.clone(),
                sha256: release.sha256.clone(),
                size: release.size,
            };
            let facts =
                serde_json::to_vec(&facts).map_err(|e| UpdateError::Apply(e.to_string()))?;
            let path = staging.join(FACTS_FILE);
            std::fs::write(&path, facts).map_err(|e| UpdateError::io(&path, e))?;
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

/// Step 3's re-check of the staging folder `dir` (admin-only, filled by
/// [`stage_and_verify`]): the package must still be what step 2 verified,
/// newer than `current`, and pass the publisher pin. Returns the package
/// and, with a feed key, the signed feed's timestamp.
pub fn recheck_staged(
    dir: &Path,
    trust: &UpdateTrust,
    current: &Version,
    min_timestamp: u64,
) -> Result<(PathBuf, Option<u64>), UpdateError> {
    let pkg = dir.join("package.nupkg");
    let scratch = dir.join("pe-recheck");
    let _ = std::fs::remove_dir_all(&scratch);
    let result = match &trust.anchor {
        Anchor::FeedKey(_) => trust.require_keys().and_then(|keys| {
            verify_bundle_with_keys(
                &pkg,
                &dir.join("releases.json"),
                &dir.join("releases.json.minisig"),
                current,
                &trust.publisher,
                &scratch,
                keys,
                min_timestamp,
            )
            .map(|(_, ts)| Some(ts))
        }),
        Anchor::GitHubRelease => (|| {
            let raw = read_capped(&dir.join(FACTS_FILE), 4096)?;
            let f: Facts = serde_json::from_slice(&raw)
                .map_err(|e| UpdateError::Apply(format!("staged facts: {e}")))?;
            let release = Release {
                version: Version::parse(&f.version)
                    .map_err(|e| UpdateError::Apply(format!("staged facts: {e}")))?,
                file_name: f.file_name,
                sha256: f.sha256,
                size: f.size,
                notes_markdown: String::new(),
            };
            require_newer(&release.version, current)?;
            package::check_hash(&pkg, &release)?;
            package::verify_executables(&pkg, &scratch, &mut |p, name| {
                trust.publisher.check(p, name)
            })?;
            Ok(None)
        })(),
    };
    let _ = std::fs::remove_dir_all(&scratch);
    result.map(|ts| (pkg, ts))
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
    pub(super) fn installed() -> bool {
        false
    }
}

#[cfg(windows)]
mod imp {
    use std::{
        io::Write as _,
        os::windows::{
            ffi::OsStrExt,
            fs::MetadataExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        process::Command,
        sync::atomic::{AtomicU64, Ordering},
    };

    use windows::{
        Win32::{
            Foundation::{
                CloseHandle, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, HANDLE, HLOCAL, HWND,
                LocalFree, WAIT_OBJECT_0,
            },
            Security::{
                ACL,
                Authorization::{
                    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                    GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
                },
                DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
                GetTokenInformation, OWNER_SECURITY_INFORMATION,
                PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
                SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
            },
            Storage::FileSystem::{
                BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW,
                FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
                GetFileInformationByHandle, OPEN_EXISTING,
            },
            System::{
                Com::{
                    CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance,
                    CoInitializeEx, CoTaskMemFree, CoUninitialize, IDispatch, IServiceProvider,
                },
                LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
                Threading::{
                    GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
                    PROCESS_SYNCHRONIZE, WaitForSingleObject,
                },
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
        core::{BOOL, BSTR, HSTRING, Interface, PCWSTR, PWSTR},
    };

    use super::*;

    const FEED_TIMESTAMP_FILE: &str = "feed-timestamp.txt";
    /// Admins & SYSTEM full; Users read-only (so the app can read `last-error.txt`).
    const STAGING_BASE_SDDL: &str =
        "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
    /// One attempt's folder: admins & SYSTEM only. The helper copies files
    /// the (unelevated) caller names, as administrator, before it has
    /// verified them: Users must not be able to read those copies, or the
    /// helper would hand them files only administrators may read.
    const ATTEMPT_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const TRUSTED_OWNERS: [&str; 3] = [
        "S-1-5-18",                                                       // SYSTEM
        "S-1-5-32-544",                                                   // Administrators
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
    ];
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }

    #[allow(clippy::needless_pass_by_value, reason = "used as map_err(win)")]
    fn win(e: windows::core::Error) -> UpdateError {
        UpdateError::Apply(e.to_string())
    }

    fn restrict_dll_search() -> Result<(), UpdateError> {
        // SAFETY: plain Win32 call with a constant flag.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }.map_err(win)
    }

    fn require_elevated() -> Result<(), UpdateError> {
        let mut token = HANDLE::default();
        // SAFETY: GetCurrentProcess pseudo-handle is always valid; `token` is
        // closed before returning; `elev` is correctly sized.
        let elevated = unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token).map_err(win)?;
            let mut elev = TOKEN_ELEVATION::default();
            let mut len = 0u32;
            let r = GetTokenInformation(
                token,
                TokenElevation,
                Some((&raw mut elev).cast()),
                crate::authenticode::cb::<TOKEN_ELEVATION>(),
                &raw mut len,
            );
            let _ = CloseHandle(token);
            r.map_err(win)?;
            elev.TokenIsElevated != 0
        };
        if !elevated {
            return Err(UpdateError::Apply(
                "update apply must run elevated as administrator".into(),
            ));
        }
        Ok(())
    }

    struct OwnedSd(PSECURITY_DESCRIPTOR);

    impl OwnedSd {
        fn from_sddl(sddl: &str) -> Result<Self, UpdateError> {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            // SAFETY: HSTRING is NUL-terminated and outlives the call; `sd` is
            // LocalAlloc'd and freed in Drop.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    &HSTRING::from(sddl),
                    SDDL_REVISION_1,
                    &raw mut sd,
                    None,
                )
                .map_err(win)?;
            }
            Ok(Self(sd))
        }
    }

    impl Drop for OwnedSd {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe {
                LocalFree(Some(HLOCAL(self.0.0)));
            }
        }
    }

    fn open_dir_no_reparse(dir: &Path, access: u32) -> Result<OwnedHandle, UpdateError> {
        let name = HSTRING::from(dir.as_os_str());
        // SAFETY: `name` is NUL-terminated; FILE_FLAG_OPEN_REPARSE_POINT stops
        // CreateFileW from traversing a junction/symlink on the leaf.
        let h = unsafe {
            CreateFileW(
                &name,
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(win)?;
        // SAFETY: CreateFileW returned a fresh valid handle we now own.
        let owned = unsafe { OwnedHandle::from_raw_handle(h.0) };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `owned` is a live handle; `info` is writable.
        unsafe { GetFileInformationByHandle(HANDLE(owned.as_raw_handle()), &raw mut info) }
            .map_err(win)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(UpdateError::Apply(format!(
                "refusing reparse point directory: {}",
                dir.display()
            )));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
            return Err(UpdateError::Apply(format!(
                "expected directory: {}",
                dir.display()
            )));
        }
        Ok(owned)
    }

    fn owner_sid_of_handle(handle: HANDLE) -> Result<String, UpdateError> {
        let mut owner = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `handle` has READ_CONTROL; `owner` points into `sd`, freed below.
        let r = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&raw mut owner),
                None,
                None,
                None,
                Some(&raw mut sd),
            )
        };
        if r.0 != 0 {
            return Err(UpdateError::Apply(format!(
                "GetSecurityInfo failed: error {}",
                r.0
            )));
        }
        let res = if owner.is_invalid() {
            Err(UpdateError::Apply("directory has no owner SID".into()))
        } else {
            let mut text = PWSTR::null();
            // SAFETY: `owner` is a valid SID in `sd`; `text` is LocalAlloc'd.
            let conv = unsafe { ConvertSidToStringSidW(owner, &raw mut text) };
            conv.map_err(win).and_then(|()| {
                // SAFETY: `text` is NUL-terminated from ConvertSidToStringSidW.
                let s = unsafe { text.to_string() }.map_err(|e| UpdateError::Apply(e.to_string()));
                // SAFETY: allocated by ConvertSidToStringSidW.
                let _ = unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
                s
            })
        };
        // SAFETY: allocated by GetSecurityInfo.
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        res
    }

    fn check_trusted_dir(dir: &Path) -> Result<(), UpdateError> {
        let h = open_dir_no_reparse(dir, READ_CONTROL)?;
        let owner = owner_sid_of_handle(HANDLE(h.as_raw_handle()))?;
        if !TRUSTED_OWNERS.contains(&owner.as_str()) {
            return Err(UpdateError::Apply(format!(
                "refusing directory {} owned by untrusted SID {owner}",
                dir.display()
            )));
        }
        Ok(())
    }

    /// Creates `base` atomically with a protected admin-only DACL, or verifies
    /// an existing directory via its handle and re-applies the DACL.
    fn ensure_staging_base(base: &Path) -> Result<(), UpdateError> {
        let sd = OwnedSd::from_sddl(STAGING_BASE_SDDL)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: crate::authenticode::cb::<SECURITY_ATTRIBUTES>(),
            lpSecurityDescriptor: sd.0.0,
            bInheritHandle: false.into(),
        };
        let name = HSTRING::from(base.as_os_str());
        // SAFETY: `name` is NUL-terminated and `sa` + `sd` outlive the call.
        match unsafe { CreateDirectoryW(&name, Some(&raw const sa)) } {
            Ok(()) => return Ok(()),
            Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => {}
            Err(e) => return Err(win(e)),
        }
        let h = open_dir_no_reparse(base, READ_CONTROL | WRITE_DAC | WRITE_OWNER)?;
        let raw = HANDLE(h.as_raw_handle());
        let owner_now = owner_sid_of_handle(raw)?;
        if !TRUSTED_OWNERS.contains(&owner_now.as_str()) {
            return Err(UpdateError::Apply(format!(
                "staging folder {} has untrusted owner {owner_now}",
                base.display()
            )));
        }
        let mut owner = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let (mut defaulted, mut present) = (BOOL(0), BOOL(0));
        // SAFETY: `owner` and `dacl` point into `sd`, which outlives SetSecurityInfo.
        unsafe {
            GetSecurityDescriptorOwner(sd.0, &raw mut owner, &raw mut defaulted).map_err(win)?;
            GetSecurityDescriptorDacl(sd.0, &raw mut present, &raw mut dacl, &raw mut defaulted)
                .map_err(win)?;
            let r = SetSecurityInfo(
                raw,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                Some(owner),
                None,
                Some(dacl.cast_const()),
                None,
            );
            if r.0 != 0 {
                return Err(UpdateError::Apply(format!(
                    "SetSecurityInfo failed on {}: error {}",
                    base.display(),
                    r.0
                )));
            }
        }
        Ok(())
    }

    /// Creates `dir` with `sddl`; fails if anything already has that name.
    fn create_dir_with_sddl(dir: &Path, sddl: &str) -> Result<(), UpdateError> {
        let sd = OwnedSd::from_sddl(sddl)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: crate::authenticode::cb::<SECURITY_ATTRIBUTES>(),
            lpSecurityDescriptor: sd.0.0,
            bInheritHandle: false.into(),
        };
        let name = HSTRING::from(dir.as_os_str());
        // SAFETY: `name` is NUL-terminated and `sa` + `sd` outlive the call.
        unsafe { CreateDirectoryW(&name, Some(&raw const sa)) }
            .map_err(|e| UpdateError::Apply(format!("creating {}: {e}", dir.display())))
    }

    fn is_regular_non_reparse_file(p: &Path) -> bool {
        std::fs::symlink_metadata(p).is_ok_and(|m| {
            m.is_file() && (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0)
        })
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
    /// be strictly inside Program Files, owned by a trusted principal, with
    /// a regular `Update.exe` next to `current`. Returns a non-verbatim path.
    fn install_root() -> Result<PathBuf, UpdateError> {
        let (root_c, current_c) = locate_install()?;
        check_trusted_dir(&root_c)?;
        check_trusted_dir(&current_c)?;
        Ok(root_c)
    }

    /// Is the running exe a per-machine install that [`install_root`]
    /// would accept (minus the owner checks, which need no answer here)?
    pub(super) fn installed() -> bool {
        locate_install().is_ok()
    }

    /// `(<root>, <root>\current)` of the running exe, when it sits in a
    /// per-machine install: `current\` strictly inside Program Files, with a
    /// regular `Update.exe` next to it.
    fn locate_install() -> Result<(PathBuf, PathBuf), UpdateError> {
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
        let pf = strip_verbatim_drive(&pf.canonicalize().unwrap_or(pf));
        let root_c =
            strip_verbatim_drive(&root.canonicalize().map_err(|e| UpdateError::io(root, e))?);
        let current_c = strip_verbatim_drive(
            &current
                .canonicalize()
                .map_err(|e| UpdateError::io(current, e))?,
        );
        if !is_current
            || !is_under_dir(&root_c, &pf)
            || !is_regular_non_reparse_file(&root_c.join("Update.exe"))
        {
            return Err(UpdateError::NotInstalled(root.display().to_string()));
        }
        Ok((root_c, current_c))
    }

    /// Validates that the running exe is `<root>\update-staging\<id>\detent-helper.exe`
    /// under Program Files with trusted owners. Returns `(root, dir)` as clean
    /// non-verbatim paths.
    fn staged_root(dir: &Path) -> Result<(PathBuf, PathBuf), UpdateError> {
        let me = std::env::current_exe().map_err(|e| UpdateError::io("current_exe", e))?;
        let me_dir = me.parent().map(Path::to_path_buf).unwrap_or_default();
        let dir_canon = dir.canonicalize().map_err(|e| UpdateError::io(dir, e))?;
        let me_canon = me_dir
            .canonicalize()
            .map_err(|e| UpdateError::io(&me_dir, e))?;
        if !me_canon
            .as_os_str()
            .eq_ignore_ascii_case(dir_canon.as_os_str())
        {
            return Err(UpdateError::Apply(
                "staged helper is not in its staging folder".into(),
            ));
        }
        let dir_clean = strip_verbatim_drive(&dir_canon);
        let base = dir_clean.parent().ok_or(UpdateError::Unsupported)?;
        let root = base.parent().ok_or(UpdateError::Unsupported)?.to_path_buf();
        let pf = program_files()?;
        let pf = strip_verbatim_drive(&pf.canonicalize().unwrap_or(pf));
        if !base
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(STAGING_DIR))
            || !is_under_dir(&root, &pf)
            || !is_regular_non_reparse_file(&root.join("Update.exe"))
        {
            return Err(UpdateError::NotInstalled(root.display().to_string()));
        }
        check_trusted_dir(&root)?;
        check_trusted_dir(base)?;
        check_trusted_dir(&dir_clean)?;
        Ok((root, dir_clean))
    }

    fn write_atomic_text(dir: &Path, name: &str, text: &str) -> std::io::Result<()> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
        let dst = dir.join(name);
        // Never overwrite a reparse point at `dst`.
        if let Ok(m) = std::fs::symlink_metadata(&dst)
            && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to overwrite reparse point",
            ));
        }
        let write = || -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, &dst)
        };
        let r = write();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }

    fn read_min_timestamp(base: &Path) -> u64 {
        let p = base.join(FEED_TIMESTAMP_FILE);
        if !is_regular_non_reparse_file(&p) {
            return 0;
        }
        read_capped(&p, 64)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }

    fn write_min_timestamp(base: &Path, ts: u64) {
        let _ = write_atomic_text(base, FEED_TIMESTAMP_FILE, &format!("{ts}\n"));
    }

    pub(super) fn record_failure(e: &UpdateError) {
        let root = install_root().or_else(|_| {
            let me = std::env::current_exe().map_err(|err| UpdateError::io("current_exe", err))?;
            let dir = me.parent().ok_or(UpdateError::Unsupported)?;
            staged_root(dir).map(|(r, _)| r)
        });
        if let Ok(root) = root {
            let base = root.join(STAGING_DIR);
            if check_trusted_dir(&base).is_ok() {
                let _ = write_atomic_text(&base, "last-error.txt", &format!("{e}\r\n"));
            }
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
            // The update step has no window of its own (GUI subsystem, no
            // console); a normal show state still, so nothing it ever opens
            // starts hidden (0.1.0/0.2.0's driver-install window did).
            nShow: SW_SHOWNORMAL.0,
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
        if info.hProcess.is_invalid() {
            return Ok(());
        }
        // Wait for step 2's verdict: on a refusal the app must stay open
        // (nothing was changed) instead of quitting into nothing. Once it
        // is verified, the staged copy waits for this app to exit.
        let mut code = 0u32;
        // SAFETY: we own the process handle returned by ShellExecuteExW and
        // close it once; `code` is writable.
        let (waited, got) = unsafe {
            let waited = WaitForSingleObject(info.hProcess, VERIFY_WAIT_MS);
            let got = GetExitCodeProcess(info.hProcess, &raw mut code);
            let _ = CloseHandle(info.hProcess);
            (waited, got)
        };
        if waited != WAIT_OBJECT_0 || got.is_err() || code == 0 {
            // Verified, or still working after minutes: it goes ahead and
            // expects this app to exit.
            return Ok(());
        }
        let root = exe
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_default();
        Err(UpdateError::Apply(
            crate::Updater::last_apply_error(&root)
                .unwrap_or_else(|| format!("the update helper stopped with code {code}")),
        ))
    }

    /// How long the app waits for the helper to verify an update (small
    /// GitHub answers with their timeouts, then hashing ~30 MB).
    const VERIFY_WAIT_MS: u32 = 5 * 60 * 1000;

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
        static SEQ: AtomicU64 = AtomicU64::new(0);
        restrict_dll_search()?;
        require_elevated()?;
        let root = install_root()?;
        let trust = UpdateTrust::for_this_build();
        let base = root.join(STAGING_DIR);
        ensure_staging_base(&base)?;
        // Old attempts: remove regular subdirs we can (a running staged copy stays).
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                if let Ok(m) = std::fs::symlink_metadata(e.path())
                    && m.is_dir()
                    && (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0)
                {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        let _ = std::fs::remove_file(base.join("last-error.txt"));
        let min_ts = read_min_timestamp(&base);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let id = format!(
            "{}-{}-{nanos}-{seq}",
            std::process::id(),
            crate::schedule::unix(std::time::SystemTime::now())
        );
        let staging = base.join(id);
        // Exclusive creation so a pre-existing directory can never be reused;
        // admin-only, unlike its parent (see ATTEMPT_SDDL).
        create_dir_with_sddl(&staging, ATTEMPT_SDDL)?;
        // The helper's own HTTPS: no proxy, compiled-in roots, GitHub's
        // hosts only (crate::fetch). Small answers only, so the short timeout.
        let http = crate::fetch::Http::elevated(crate::fetch::SHORT_TIMEOUT);
        let verified = stage_and_verify(req, &staging, &trust, &http, &current_version(), min_ts)
            .and_then(|staged| {
                trust
                    .publisher
                    .check(&root.join("Update.exe"), "Update.exe")
                    .map(|()| staged)
            });
        let staged = match verified {
            Ok(v) => v,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(e);
            }
        };
        if let Some(ts) = staged.feed_timestamp
            && ts > min_ts
        {
            write_min_timestamp(&base, ts);
        }
        // Re-run from the staging folder (admin-only), not from current\.
        let me = std::env::current_exe().map_err(|e| UpdateError::io("current_exe", e))?;
        let staged_exe = staging.join("detent-helper.exe");
        {
            let mut src = std::fs::File::open(&me).map_err(|e| UpdateError::io(&me, e))?;
            let mut dst = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staged_exe)
                .map_err(|e| UpdateError::io(&staged_exe, e))?;
            std::io::copy(&mut src, &mut dst).map_err(|e| UpdateError::io(&staged_exe, e))?;
            dst.sync_all()
                .map_err(|e| UpdateError::io(&staged_exe, e))?;
        }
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
            staged.release.file_name, staged.release.version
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
        restrict_dll_search()?;
        require_elevated()?;
        // Must be <root>\update-staging\<id>\detent-helper.exe inside Program
        // Files with trusted owners.
        let (root, dir_clean) = staged_root(dir)?;
        let base = root.join(STAGING_DIR);
        ensure_staging_base(&base)?;

        // Re-verify Update.exe and the staged bundle here so `--apply-update-staged`
        // can never be abused directly as a confused deputy to run an unverified
        // Update.exe or package.
        let trust = UpdateTrust::for_this_build();
        let update_exe = root.join("Update.exe");
        trust.publisher.check(&update_exe, "Update.exe")?;
        let min_ts = read_min_timestamp(&base);
        let (pkg, feed_ts) = recheck_staged(&dir_clean, &trust, &current_version(), min_ts)?;
        if let Some(ts) = feed_ts
            && ts > min_ts
        {
            write_min_timestamp(&base, ts);
        }

        wait_for_exit(wait_pid);
        let status = Command::new(&update_exe)
            .arg("apply")
            .arg("--package")
            .arg(&pkg)
            .arg("--root")
            .arg(&root)
            .arg("--packageDir")
            .arg(&dir_clean)
            .arg("--norestart")
            .status()
            .map_err(|e| UpdateError::io(&update_exe, e))?;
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
        // SAFETY: CoInitializeEx is balanced with CoUninitialize below only
        // when it succeeds.
        let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        // A separate function, so an early `?` in it still reaches
        // CoUninitialize below, after every interface it made is dropped.
        let res = shell_execute_through_explorer(exe);
        if com.is_ok() {
            // SAFETY: matches the successful CoInitializeEx above, after every
            // COM interface created in the block has been dropped.
            unsafe { CoUninitialize() };
        }
        res
    }

    fn shell_execute_through_explorer(exe: &Path) -> Result<(), UpdateError> {
        // SAFETY: plain COM calls on this (COM-initialised) thread; every
        // interface is a ref-counted windows-rs smart pointer released when
        // this function returns; all VARIANT/BSTR arguments live across the
        // calls that use them.
        unsafe {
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
        assert_eq!(helper_entry(["--serve"]), None);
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
