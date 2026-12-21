//! The helper's copy of both lists: loaded from its cache at start,
//! refreshed over HTTPS when stale, and handed out as a [`Snapshot`].
//!
//! | | Detent's list | Microsoft's list |
//! |---|---|---|
//! | Source | [`DETENT_URL`] and its `.minisig` (the project's GitHub) | [`MICROSOFT_URL`] (Microsoft's download) |
//! | Trust | minisign signature, compiled-in key, serial, expiry | HTTPS from Microsoft; must parse as a policy |
//! | Refreshed | every 6 hours | every 7 days (Microsoft updates it quarterly) |
//!
//! Failures never stop Detent: an unreachable server, a bad download or a
//! bad signature is logged, and the cached copy (or none) stays in use. A
//! failed refresh is retried after 15 minutes, so an offline PC doesn't
//! wait on the network for every install. Nothing unverified is ever used
//! or cached.

use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use detent_core::{policy::Blocklist, version::DriverDate};
use minisign_verify::PublicKey;

use crate::{
    feed::{self, FeedError, SignedList},
    ms::{self, MsPolicy},
};

/// Detent's signed list.
pub const DETENT_URL: &str =
    "https://raw.githubusercontent.com/ToTt0G/detent/main/blocklist/detent-blocklist.json";
/// Microsoft's download: a zip holding the policy XML.
pub const MICROSOFT_URL: &str = "https://aka.ms/VulnerableDriverBlockList";
/// The zip entry used (the enforced policy, current format).
const MICROSOFT_ENTRY: &str = "DriverPolicy_Enforced.xml";
/// Largest zip accepted (today's is 0.3 MiB).
const MAX_ZIP: u64 = 16 << 20;

const DETENT_TTL: Duration = Duration::from_secs(6 * 3600);
const MICROSOFT_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const RETRY: Duration = Duration::from_secs(15 * 60);

const DETENT_FILE: &str = "detent-blocklist.json";
const DETENT_SIG: &str = "detent-blocklist.json.minisig";
const MICROSOFT_FILE: &str = "microsoft-driver-policy.xml";

/// GETs a URL over HTTPS.
pub trait Fetch: Send + Sync {
    /// The body, refused if larger than `limit` bytes.
    ///
    /// # Errors
    /// Any network or HTTP failure, as text for the log.
    fn get(&self, url: &str, limit: u64) -> Result<Vec<u8>, String>;
}

/// The lists one check uses.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// Detent's entries (empty when the list is off or not yet fetched).
    pub detent: Blocklist,
    /// The serial of Detent's list in use.
    pub detent_serial: Option<u64>,
    /// Detent's list in use is past its expiry date.
    pub detent_expired: bool,
    /// Microsoft's rules, once fetched.
    pub microsoft: Option<Arc<MsPolicy>>,
}

struct Detent {
    list: SignedList,
    bytes: Vec<u8>,
}

struct State {
    detent: Option<Detent>,
    microsoft: Option<Arc<MsPolicy>>,
    detent_next: SystemTime,
    microsoft_next: SystemTime,
    snapshot: Arc<Snapshot>,
}

/// Both lists, cached in `dir`.
pub struct Store {
    dir: Option<PathBuf>,
    keys: Vec<PublicKey>,
    fetch: Option<Arc<dyn Fetch>>,
    log: Box<dyn Fn(String) + Send + Sync>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

fn today(now: SystemTime) -> DriverDate {
    feed::date_of_unix(now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()))
}

fn modified(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Writes `bytes` to `path` through a temporary file and a rename.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// Reads `path` if it is at most `max` bytes.
fn read_capped(path: &Path, max: usize) -> std::io::Result<Vec<u8>> {
    let f = std::fs::File::open(path)?;
    let mut out = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut out)?;
    if out.len() > max {
        return Err(std::io::Error::other("too large"));
    }
    Ok(out)
}

/// Detent's list and its bytes as cached in `dir`, verified with `keys`;
/// `None` when nothing is cached.
///
/// # Errors
/// The cached copy doesn't verify (see [`feed::verify`]).
pub fn read_cached_detent(
    dir: &Path,
    keys: &[PublicKey],
) -> Result<Option<(SignedList, Vec<u8>)>, FeedError> {
    let (Ok(bytes), Ok(sig)) = (
        read_capped(&dir.join(DETENT_FILE), feed::MAX_LIST),
        read_capped(&dir.join(DETENT_SIG), feed::MAX_SIGNATURE),
    ) else {
        return Ok(None);
    };
    feed::verify(&bytes, &sig, keys).map(|l| Some((l, bytes)))
}

/// The policy XML inside Microsoft's zip.
///
/// # Errors
/// Not a zip, no policy in it, or too large.
pub fn microsoft_xml_from_zip(zip: &[u8]) -> Result<Vec<u8>, String> {
    let mut a = zip::ZipArchive::new(std::io::Cursor::new(zip)).map_err(|e| e.to_string())?;
    let name = a
        .file_names()
        .filter_map(Result::ok)
        .find(|n| n.rsplit('/').next() == Some(MICROSOFT_ENTRY))
        .map(std::borrow::Cow::into_owned)
        .ok_or_else(|| format!("no {MICROSOFT_ENTRY} in the download"))?;
    let f = a.by_name(&name).map_err(|e| e.to_string())?;
    let limit = ms::MAX_XML as u64;
    if f.size() > limit {
        return Err(format!("{MICROSOFT_ENTRY} is too large"));
    }
    let mut out = Vec::new();
    f.take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() as u64 > limit {
        return Err(format!("{MICROSOFT_ENTRY} is too large"));
    }
    Ok(out)
}

impl Store {
    /// Loads the cache in `dir` (created if missing), re-verifying it.
    /// With no `keys`, Detent's list is off; with no `fetch`, nothing is
    /// downloaded.
    pub fn open(
        dir: PathBuf,
        keys: Vec<PublicKey>,
        fetch: Option<Arc<dyn Fetch>>,
        log: Box<dyn Fn(String) + Send + Sync>,
        now: SystemTime,
    ) -> Self {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            log(format!("blocklist: can't create {}: {e}", dir.display()));
        }
        let detent = if keys.is_empty() {
            None
        } else {
            match read_cached_detent(&dir, &keys) {
                Ok(d) => d.map(|(list, bytes)| Detent { list, bytes }),
                Err(e) => {
                    log(format!("blocklist: cached Detent list ignored: {e}"));
                    None
                }
            }
        };
        let microsoft = read_capped(&dir.join(MICROSOFT_FILE), ms::MAX_XML)
            .ok()
            .and_then(|x| match MsPolicy::parse(&x) {
                Ok(p) => Some(Arc::new(p)),
                Err(e) => {
                    log(format!("blocklist: cached Microsoft list ignored: {e}"));
                    None
                }
            });
        let next = |file: &str, present: bool, ttl| {
            modified(&dir.join(file))
                .filter(|_| present)
                .map_or(now, |m| m + ttl)
        };
        let state = State {
            detent_next: next(DETENT_FILE, detent.is_some(), DETENT_TTL),
            microsoft_next: next(MICROSOFT_FILE, microsoft.is_some(), MICROSOFT_TTL),
            detent,
            microsoft,
            snapshot: Arc::default(),
        };
        let store = Self {
            dir: Some(dir),
            keys,
            fetch,
            log,
            state: Mutex::new(state),
        };
        store.update_snapshot(&mut store.lock(), now);
        store
    }

    /// Fixed lists that never change (tests, `--fake`).
    #[must_use]
    pub fn fixed(detent: Blocklist, microsoft: Option<MsPolicy>) -> Self {
        let snapshot = Arc::new(Snapshot {
            detent,
            microsoft: microsoft.map(Arc::new),
            ..Snapshot::default()
        });
        Self {
            dir: None,
            keys: Vec::new(),
            fetch: None,
            log: Box::new(|_| {}),
            state: Mutex::new(State {
                detent: None,
                microsoft: None,
                detent_next: SystemTime::UNIX_EPOCH,
                microsoft_next: SystemTime::UNIX_EPOCH,
                snapshot,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The lists to check with now, refreshing whichever is stale first
    /// (this blocks on the network; call it off the UI path).
    pub fn current(&self, now: SystemTime) -> Arc<Snapshot> {
        let mut s = self.lock();
        if let (Some(dir), Some(fetch)) = (&self.dir, &self.fetch) {
            if !self.keys.is_empty() && now >= s.detent_next {
                s.detent_next = now
                    + match self.refresh_detent(&mut s, dir, fetch.as_ref(), now) {
                        Ok(()) => DETENT_TTL,
                        Err(e) => {
                            (self.log)(format!("blocklist: Detent list not updated: {e}"));
                            RETRY
                        }
                    };
            }
            if now >= s.microsoft_next {
                s.microsoft_next = now
                    + match self.refresh_microsoft(&mut s, dir, fetch.as_ref()) {
                        Ok(()) => MICROSOFT_TTL,
                        Err(e) => {
                            (self.log)(format!("blocklist: Microsoft list not updated: {e}"));
                            RETRY
                        }
                    };
            }
            self.update_snapshot(&mut s, now);
        }
        s.snapshot.clone()
    }

    fn update_snapshot(&self, s: &mut State, now: SystemTime) {
        if self.dir.is_none() {
            return;
        }
        let expired = s
            .detent
            .as_ref()
            .is_some_and(|d| d.list.expired(today(now)));
        if expired && !s.snapshot.detent_expired {
            (self.log)("blocklist: Detent's list has expired; its entries still apply".into());
        }
        s.snapshot = Arc::new(Snapshot {
            detent: s
                .detent
                .as_ref()
                .map(|d| d.list.blocklist.clone())
                .unwrap_or_default(),
            detent_serial: s.detent.as_ref().map(|d| d.list.serial),
            detent_expired: expired,
            microsoft: s.microsoft.clone(),
        });
    }

    fn refresh_detent(
        &self,
        s: &mut State,
        dir: &Path,
        fetch: &dyn Fetch,
        now: SystemTime,
    ) -> Result<(), String> {
        let bytes = fetch.get(DETENT_URL, feed::MAX_LIST as u64)?;
        let sig = fetch.get(&format!("{DETENT_URL}.minisig"), feed::MAX_SIGNATURE as u64)?;
        let list = feed::verify(&bytes, &sig, &self.keys).map_err(|e| e.to_string())?;
        let have = s.detent.as_ref().map(|d| (&d.list, d.bytes.as_slice()));
        if have.is_some_and(|(_, b)| b == bytes.as_slice()) {
            return Ok(()); // unchanged
        }
        feed::accept(&list, &bytes, have, today(now)).map_err(|e| e.to_string())?;
        write_atomic(&dir.join(DETENT_SIG), &sig)
            .and_then(|()| write_atomic(&dir.join(DETENT_FILE), &bytes))
            .map_err(|e| format!("can't save it: {e}"))?;
        (self.log)(format!(
            "blocklist: Detent list serial {} in use",
            list.serial
        ));
        s.detent = Some(Detent { list, bytes });
        Ok(())
    }

    fn refresh_microsoft(
        &self,
        s: &mut State,
        dir: &Path,
        fetch: &dyn Fetch,
    ) -> Result<(), String> {
        let zip = fetch.get(MICROSOFT_URL, MAX_ZIP)?;
        let xml = microsoft_xml_from_zip(&zip)?;
        let policy = MsPolicy::parse(&xml).map_err(|e| e.to_string())?;
        write_atomic(&dir.join(MICROSOFT_FILE), &xml).map_err(|e| format!("can't save it: {e}"))?;
        let (h, f, g) = policy.counts();
        (self.log)(format!(
            "blocklist: Microsoft list {} in use ({h} hash, {f} file, {g} signer rules)",
            policy.version
        ));
        s.microsoft = Some(Arc::new(policy));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
