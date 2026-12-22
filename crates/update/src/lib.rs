//! # detent-update: Detent's own self-update
//!
//! Updates **the Detent app only, never drivers**. Velopack does the
//! packaging and the file swap; everything that decides *whether* to trust an
//! update is ours (REVIEW C5, THREAT_MODEL T5):
//!
//! 0. GitHub's public release list names the newest version
//!    ([`latest`]); that is only a hint of which release's feed to read;
//! 1. that release's feed (`releases.win.json`) must carry a valid **minisign
//!    signature** from a key compiled into this binary (`keys/release.pub`;
//!    debug builds also trust `keys/dev.pub`), with a signed trusted comment
//!    naming the channel and a timestamp that never goes backwards. With no
//!    key compiled in, nothing installs: [`Check::Manual`] names the release
//!    for the person to download by hand;
//! 2. the package must match the **size and SHA-256** in that signed feed;
//! 3. once a publisher is pinned (`trust.rs`), every executable in the
//!    package must carry an **Authenticode signature from it**; until then
//!    the signed feed alone decides. The rule lives in one place,
//!    [`authenticode`]'s module docs and [`PublisherPolicy::check`];
//! 4. checks 1–3 run **again in the elevated helper** on copies in an
//!    admin-only folder, which then hands the package to Velopack's
//!    `Update.exe` from Program Files (see [`apply`]).
//!
//! The only network traffic is a GET of the release list and, when there is
//! a newer release, of its feed, signature and package, all from pinned
//! GitHub hosts ([`fetch::ALLOWED_HOSTS`]). No ids, no token, no telemetry.
//!
//! ## API for the app (engineer 3)
//!
//! ```no_run
//! # fn main() -> Result<(), detent_update::UpdateError> {
//! // 1. First line of main(), before any window: exits when Velopack started
//! //    us for an install/update/uninstall hook.
//! detent_update::startup();
//!
//! // 2. On a background thread (GPUI: cx.background_executor().spawn),
//! //    once at start-up and then hourly; `due` limits it to once a day.
//! let settings_check_enabled = true; // the user's "Check for updates" setting
//! //    A "Check for updates" click skips `due`.
//! let updater = detent_update::Updater::new(detent_update::Config::installed());
//! if updater.due(settings_check_enabled) {
//!     match updater.check()? {
//!         detent_update::Check::UpToDate => {}
//!         detent_update::Check::Manual(latest) => {
//!             // This build can't verify it: offer `latest.page_url()`.
//!             let _ = latest.page_url();
//!         }
//!         detent_update::Check::Available(offer) => {
//!             // Download quietly; show the update bead when it's ready.
//!             let ready = updater.download(&offer, &mut |done, total| {
//!                 let _ = (done, total); // progress, if you want it
//!             })?;
//!             // 3. When the user clicks "Restart to update" (never automatic
//!             //    while a driver batch is running):
//!             updater.apply(&ready, true)?; // UAC prompt; Ok => exit now
//!             std::process::exit(0);
//!         }
//!     }
//! }
//! # Ok(()) }
//! ```
//!
//! All calls block; run them off the UI thread. Errors are never fatal: log
//! them and try again on the next schedule. [`UpdateError::ElevationCancelled`]
//! means the user said no at the UAC prompt.
//!
//! ## API for the helper (engineer 2)
//!
//! First thing in `detent-helper`'s `main`:
//!
//! ```no_run
//! if let Some(code) = detent_update::helper_entry(std::env::args_os().skip(1)) {
//!     std::process::exit(code);
//! }
//! ```

// WinVerifyTrust, ShellExecuteEx, COM (unelevated relaunch): Windows only.
#![allow(
    unsafe_code,
    reason = "Win32 Authenticode, UAC launch and shell COM; see SAFETY comments"
)]

pub mod apply;
pub mod authenticode;
mod error;
pub mod feed;
pub mod fetch;
pub mod latest;
pub mod package;
pub mod schedule;
#[cfg(test)]
mod tests;
pub mod trust;

use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};

pub use apply::{ApplyRequest, helper_entry};
pub use authenticode::PublisherPolicy;
pub use error::UpdateError;
pub use feed::Release;
pub use schedule::State;

/// Velopack package id (`vpk pack --packId`). Also the folder name under
/// Program Files and `%LOCALAPPDATA%`.
pub const PACKAGE_ID: &str = "Detent";
/// Velopack channel (`vpk` default on Windows).
pub const CHANNEL: &str = "win";
/// Feeds and packages are fetched from the release the release list named
/// (`<base>/v<version>/<file>`), so a release published in between can't
/// mix them up.
pub const RELEASE_DOWNLOAD_BASE: &str = "https://github.com/ToTt0G/detent/releases/download";

/// The AppUserModelID Velopack gives the Start-menu shortcut
/// (`velopack.<packId>`); the app must use the same one so the taskbar and
/// notifications group with the shortcut.
pub const APP_USER_MODEL_ID: &str = "velopack.Detent";

/// Arguments Velopack's Setup/Update.exe start the main exe with during
/// install, update and uninstall; the app must exit at once (within 30 s).
pub const VELOPACK_HOOKS: &[&str] = &[
    "--veloapp-install",
    "--veloapp-updated",
    "--veloapp-obsolete",
    "--veloapp-uninstall",
];

/// Call first in `main()` of `detent-app.exe`, before any window.
///
/// Implements Velopack's app contract ourselves (the `velopack` crate is not
/// a dependency: we use none of its update logic, see [`apply`]): exits
/// immediately when started for an install/update/uninstall hook, sets the
/// AppUserModelID, and clears Velopack's one-shot environment flags.
/// Velopack's own auto-apply of pending packages, which would elevate the
/// user-writable `%LOCALAPPDATA%` copy of Update.exe, never runs.
pub fn startup() {
    if is_velopack_hook(std::env::args_os().nth(1).as_deref()) {
        std::process::exit(0);
    }
    // SAFETY: called first in main(), before any other thread exists, so
    // nothing reads the environment concurrently.
    unsafe {
        std::env::remove_var("VELOPACK_FIRSTRUN");
        std::env::remove_var("VELOPACK_RESTART");
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = std::ffi::OsStr::new(APP_USER_MODEL_ID)
            .encode_wide()
            .chain([0])
            .collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call.
        unsafe {
            let _ = windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(
                windows::core::PCWSTR(wide.as_ptr()),
            );
        }
    }
}

/// Is `arg` (the first argument) one of Velopack's hooks?
pub fn is_velopack_hook(arg: Option<&std::ffi::OsStr>) -> bool {
    arg.and_then(|a| a.to_str())
        .is_some_and(|a| VELOPACK_HOOKS.iter().any(|h| a.eq_ignore_ascii_case(h)))
}

/// Where things are and what we are.
#[derive(Debug, Clone)]
pub struct Config {
    /// GitHub's release list ([`latest::RELEASES_API_URL`]).
    pub releases_api_url: String,
    pub release_download_base: String,
    pub channel: String,
    pub package_id: String,
    pub current_version: semver::Version,
    /// Downloads and the state file (`%LOCALAPPDATA%\Detent\updates`).
    pub dir: PathBuf,
}

impl Config {
    /// The installed app's configuration.
    pub fn installed() -> Self {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        Config {
            releases_api_url: latest::RELEASES_API_URL.into(),
            release_download_base: RELEASE_DOWNLOAD_BASE.into(),
            channel: CHANNEL.into(),
            package_id: PACKAGE_ID.into(),
            current_version: apply::current_version(),
            dir: base.join(PACKAGE_ID).join("updates"),
        }
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("update-state.json")
    }

    /// The signed feed of release `version`.
    fn feed_url(&self, version: &semver::Version) -> String {
        format!(
            "{}/v{version}/releases.{}.json",
            self.release_download_base, self.channel
        )
    }
}

/// The result of a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    UpToDate,
    /// A verified, newer release this build can download and install.
    Available(Offer),
    /// A newer release exists, but this build has no feed key, so it can't
    /// verify (and never installs) it: offer its page instead.
    Manual(Latest),
}

/// A newer release named by the release list, not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Latest {
    pub version: semver::Version,
}

impl Latest {
    /// Its GitHub release page.
    pub fn page_url(&self) -> String {
        latest::release_page(&self.version)
    }
}

/// A verified offer: the feed and its signature, kept as received, plus the
/// release chosen from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub release: Release,
    feed: Vec<u8>,
    signature: String,
    /// The signed timestamp of `feed`, verified by [`Updater::check`].
    timestamp: u64,
}

impl Offer {
    pub fn version(&self) -> &semver::Version {
        &self.release.version
    }
}

/// A downloaded, verified update, ready for [`Updater::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    pub release: Release,
    pub package: PathBuf,
    pub feed: PathBuf,
    pub signature: PathBuf,
}

/// Checks, downloads and hands updates to the elevated helper.
pub struct Updater {
    cfg: Config,
    fetch: Box<dyn fetch::Fetch>,
    keys: Vec<minisign_verify::PublicKey>,
    policy: PublisherPolicy,
}

impl std::fmt::Debug for Updater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Updater")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl Updater {
    /// Real HTTP, compiled-in keys and publisher pins.
    pub fn new(cfg: Config) -> Self {
        Updater {
            cfg,
            fetch: Box::new(fetch::Http::default()),
            keys: trust::feed_keys().unwrap_or_default(),
            policy: PublisherPolicy::for_this_build(),
        }
    }

    /// For tests: any transport, any keys, any policy.
    pub fn with_parts(
        cfg: Config,
        fetch: Box<dyn fetch::Fetch>,
        keys: Vec<minisign_verify::PublicKey>,
        policy: PublisherPolicy,
    ) -> Self {
        Updater {
            cfg,
            fetch,
            keys,
            policy,
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Is a background check due (at most daily, never if `enabled` is false)?
    pub fn due(&self, enabled: bool) -> bool {
        State::load(&self.cfg.state_path()).due(enabled, SystemTime::now())
    }

    /// Can this build install updates at all (is a feed key compiled in)?
    pub fn can_install(&self) -> bool {
        !self.keys.is_empty()
    }

    /// Records the check, asks the release list for the newest version, and,
    /// when it is newer, GETs **that release's** feed and signature and
    /// verifies them: the signed feed, not the list, decides what is offered.
    /// Works whether or not a check is [`Self::due`] (a person's click).
    pub fn check(&self) -> Result<Check, UpdateError> {
        let state_path = self.cfg.state_path();
        let mut state = State::load(&state_path);
        state.last_check = schedule::unix(SystemTime::now());
        let _ = state.save(&state_path);

        let list = self
            .fetch
            .get_bytes(&self.cfg.releases_api_url, latest::MAX_LIST_BYTES)?;
        let Some(version) = latest::newest_release(&list, &self.cfg.current_version)? else {
            return Ok(Check::UpToDate);
        };
        if !self.can_install() {
            return Ok(Check::Manual(Latest { version }));
        }
        let feed_url = self.cfg.feed_url(&version);
        let feed_bytes = self.fetch.get_bytes(&feed_url, feed::MAX_FEED_BYTES)?;
        let sig_url = format!("{feed_url}.minisig");
        let sig = self.fetch.get_bytes(&sig_url, feed::MAX_SIGNATURE_BYTES)?;
        let sig = String::from_utf8(sig).map_err(|e| UpdateError::BadSignature(e.to_string()))?;
        let facts = feed::verify_feed(
            &feed_bytes,
            &sig,
            &self.keys,
            &self.cfg.channel,
            state.newest_feed,
        )?;
        if facts.timestamp > state.newest_feed {
            state.newest_feed = facts.timestamp;
            let _ = state.save(&state_path);
        }
        let releases = feed::releases(&feed_bytes, &self.cfg.package_id)?;
        Ok(
            match feed::newest_after(&releases, &self.cfg.current_version) {
                None => Check::UpToDate,
                Some(release) => Check::Available(Offer {
                    release,
                    feed: feed_bytes,
                    signature: sig,
                    timestamp: facts.timestamp,
                }),
            },
        )
    }

    /// Downloads the offered package, checks its size and SHA-256 against
    /// the signed feed and the publisher of every executable in it, and
    /// keeps feed + signature next to it for the helper.
    pub fn download(
        &self,
        offer: &Offer,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<Ready, UpdateError> {
        use std::io::Write;
        let r = &offer.release;
        let dir = self.cfg.dir.join(r.version.to_string());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| UpdateError::io(&dir, e))?;
        let package = dir.join(&r.file_name);
        let feed_path = dir.join(format!("releases.{}.json", self.cfg.channel));
        let sig_path = dir.join(format!("releases.{}.json.minisig", self.cfg.channel));
        std::fs::write(&feed_path, &offer.feed).map_err(|e| UpdateError::io(&feed_path, e))?;
        std::fs::write(&sig_path, &offer.signature).map_err(|e| UpdateError::io(&sig_path, e))?;

        let url = format!(
            "{}/v{}/{}",
            self.cfg.release_download_base, r.version, r.file_name
        );
        let mut out = std::fs::File::create(&package).map_err(|e| UpdateError::io(&package, e))?;
        let mut done = 0u64;
        self.fetch.get_to(&url, r.size, &mut |chunk| {
            out.write_all(chunk)
                .map_err(|e| UpdateError::io(&package, e))?;
            done += chunk.len() as u64;
            progress(done, r.size);
            Ok(())
        })?;
        out.sync_all().map_err(|e| UpdateError::io(&package, e))?;
        drop(out);

        // Same checks the helper repeats elevated, so a bad package is
        // caught before the UAC prompt. The feed is the one `check` verified
        // against the newest feed seen then; a newer feed recorded since (a
        // background check) must not make this one look like a replay.
        let min_ts = offer.timestamp;
        let scratch = dir.join("pe");
        let verified = apply::verify_bundle_with_keys(
            &package,
            &feed_path,
            &sig_path,
            &self.cfg.current_version,
            &self.policy,
            &scratch,
            &self.keys,
            min_ts,
        );
        let _ = std::fs::remove_dir_all(&scratch);
        if let Err(e) = verified {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        Ok(Ready {
            release: r.clone(),
            package,
            feed: feed_path,
            signature: sig_path,
        })
    }

    /// Starts the elevated helper to apply `ready` (one UAC prompt). On `Ok`,
    /// save state and exit the app promptly. With `restart`, the new version
    /// starts (unelevated) once applied.
    pub fn apply(&self, ready: &Ready, restart: bool) -> Result<(), UpdateError> {
        apply::launch_elevated(&ApplyRequest {
            package: ready.package.clone(),
            feed: ready.feed.clone(),
            signature: ready.signature.clone(),
            wait_pid: std::process::id(),
            restart,
        })
    }

    /// The error the helper left behind on its last failed apply, if any
    /// (`<install root>\update-staging\last-error.txt`).
    pub fn last_apply_error(install_root: &Path) -> Option<String> {
        std::fs::read_to_string(install_root.join(apply::STAGING_DIR).join("last-error.txt"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
}
