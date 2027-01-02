//! The helper's **own** driver-server (depot) login.
//!
//! Which depot the elevated helper downloads from is not taken from the
//! person's settings file (anything running as the person can write that):
//! it is `%ProgramData%\Detent\depot.json`, readable and writable by
//! administrators and SYSTEM only, because it holds the PC's bearer token.
//! A depot gets there through [`Request::SetDepot`], and only after the
//! person approves the server in the helper's own window; clearing it, or a
//! new token for the same server, needs no approval.
//!
//! [`TrustedDepot`] is the depot source over that login:
//!
//! - **Re-resolve** ([`ItemLookup`]): for each requested
//!   [`InstallItem::InstallDepotDriver`] the helper asks
//!   `GET /v1/offers/{offer_id}` itself. The offer must still be for this
//!   PC's device and the requested hardware id, and, when the request named
//!   a bundle hash, carry that same hash (`crate::resolve::matches`).
//! - **Download and verify** (`Source`, and [`TrustedDepot::verify_package`]
//!   for `crate::packages`): `detent_sources`' `DepotSource`, into the
//!   admin-only staging folder: SHA-256 checked, unzipped with path and size
//!   limits, the manifest's INF checked like a driver-pack INF. The
//!   signature from the certificate and policy follow in `crate::packages`.
//!
//! Requests go to the configured host and port only, without redirects
//! (`detent_sources::depot::client`).
//!
//! [`Request::SetDepot`]: detent_ipc::Request::SetDepot

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use detent_core::{
    device::{Candidate, Device, SourceKind},
    ids::Sha256Digest,
    source::{Failure, FailureKind, ProgressFn, Source, Staged},
};
use detent_depot_proto::Payload;
use detent_ipc::{DepotLogin, InstallItem};
use detent_sdio::{matcher::Target, verify::VerifiedPackage};
use detent_sources::depot::{
    DepotError, Endpoint,
    client::Client,
    source::{DepotSource, SharedDepot, candidate_for, on_thread},
    valid_token,
};
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::BoxStream};
use serde::{Deserialize, Serialize};

use crate::resolve::ItemLookup;

/// The file name in `%ProgramData%\Detent`.
pub const DEPOT_FILE: &str = "depot.json";

/// The largest `depot.json` read.
const MAX_FILE_BYTES: u64 = 16 * 1024;

/// Where the login is kept.
pub trait DepotStore: Send + Sync {
    /// The depot's address now (`scheme://host:port`), if one is set.
    fn url(&self) -> Option<String>;

    /// Replaces the login ([`checked`] first), or clears it.
    ///
    /// # Errors
    /// It could not be saved; the old one stays.
    fn replace(&self, login: Option<DepotLogin>) -> Result<(), String>;
}

/// `login` with its address in canonical form, or why it is refused.
///
/// # Errors
/// The address is not `http(s)://host[:port]`, or the token is malformed.
pub fn checked(login: &DepotLogin) -> Result<(Endpoint, DepotLogin), String> {
    let endpoint = Endpoint::parse(&login.url)?;
    if !valid_token(&login.token) {
        return Err("The driver server's token is malformed.".into());
    }
    let login = DepotLogin {
        url: endpoint.base(),
        token: login.token.clone(),
    };
    Ok((endpoint, login))
}

/// A login in memory (fake mode, tests).
#[derive(Default)]
pub struct MemoryDepot(Mutex<Option<DepotLogin>>);

impl std::fmt::Debug for MemoryDepot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryDepot")
            .field("url", &self.url())
            .finish_non_exhaustive()
    }
}

impl MemoryDepot {
    /// The stored login (tests).
    #[must_use]
    pub fn login(&self) -> Option<DepotLogin> {
        self.0.lock().ok().and_then(|l| l.clone())
    }
}

impl DepotStore for MemoryDepot {
    fn url(&self) -> Option<String> {
        self.login().map(|l| l.url)
    }

    fn replace(&self, login: Option<DepotLogin>) -> Result<(), String> {
        *self
            .0
            .lock()
            .map_err(|_| "the driver server is unavailable")? = login;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    url: String,
    token: String,
}

/// Reads `data_dir\depot.json`: `None` if there is none or it is unusable
/// (logged).
#[must_use]
pub fn read_login(data_dir: &Path) -> Option<DepotLogin> {
    use std::io::Read as _;
    let path = data_dir.join(DEPOT_FILE);
    let f = std::fs::File::open(&path).ok()?;
    let mut text = String::new();
    if f.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .is_err()
        || text.len() as u64 > MAX_FILE_BYTES
    {
        crate::log::line(format!("{}: unreadable; ignored", path.display()));
        return None;
    }
    let parsed = serde_json::from_str::<File>(&text)
        .map_err(|e| e.to_string())
        .and_then(|f| {
            checked(&DepotLogin {
                url: f.url,
                token: f.token,
            })
        });
    match parsed {
        Ok((_, login)) => Some(login),
        Err(e) => {
            crate::log::line(format!("{}: {e}; ignored", path.display()));
            None
        }
    }
}

fn login_json(login: &DepotLogin) -> String {
    let mut s = serde_json::to_string_pretty(&File {
        url: login.url.clone(),
        token: login.token.clone(),
    })
    .unwrap_or_default();
    s.push('\n');
    s
}

/// Writes `text` to `path` so that only administrators and SYSTEM can
/// read it: a new file created with that security descriptor, renamed
/// into place (a rename keeps it).
#[cfg(windows)]
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    crate::sys::paths::write_private(path, text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes `text` to `path`, readable by its owner only.
#[cfg(not(windows))]
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = path.with_file_name(format!("depot.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let write = || -> std::io::Result<()> {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        o.mode(0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

/// The depot source over the helper's own login (see the module docs),
/// and the login's store.
pub struct TrustedDepot {
    file: PathBuf,
    target: Target,
    staging: PathBuf,
    state: RwLock<Option<(String, Arc<DepotSource>)>>,
}

impl std::fmt::Debug for TrustedDepot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedDepot")
            .field("file", &self.file)
            .field("url", &self.url())
            .finish_non_exhaustive()
    }
}

impl TrustedDepot {
    /// Reads the login in `data_dir` (none if there is no file).
    #[must_use]
    pub fn open(data_dir: &Path, target: Target, staging: PathBuf) -> Self {
        let me = Self {
            file: data_dir.join(DEPOT_FILE),
            target,
            staging,
            state: RwLock::new(None),
        };
        if let Some(login) = read_login(data_dir) {
            let source = me.build(&login);
            if let Ok(mut s) = me.state.write() {
                *s = source;
            }
        }
        me
    }

    fn build(&self, login: &DepotLogin) -> Option<(String, Arc<DepotSource>)> {
        let endpoint = Endpoint::parse(&login.url).ok()?;
        let client = Client::new(endpoint, Some(login.token.clone()));
        Some((
            login.url.clone(),
            Arc::new(DepotSource::new(
                client,
                self.target.clone(),
                self.staging.clone(),
            )),
        ))
    }

    fn current(&self) -> Option<Arc<DepotSource>> {
        self.state
            .read()
            .ok()
            .and_then(|s| s.as_ref().map(|(_, src)| src.clone()))
    }

    fn none() -> Failure {
        Failure::new(
            FailureKind::Other,
            "No driver server is set up for Detent's helper.",
            false,
        )
    }

    /// Re-checks a staged depot driver (blocking).
    ///
    /// # Errors
    /// No depot, or the package does not verify.
    pub fn verify_package(
        &self,
        candidate: &Candidate,
        staged: &Staged,
    ) -> Result<VerifiedPackage, Failure> {
        self.current()
            .ok_or_else(Self::none)?
            .verify_package(candidate, staged)
    }
}

impl DepotStore for TrustedDepot {
    fn url(&self) -> Option<String> {
        self.state
            .read()
            .ok()
            .and_then(|s| s.as_ref().map(|(u, _)| u.clone()))
    }

    fn replace(&self, login: Option<DepotLogin>) -> Result<(), String> {
        let source = match &login {
            Some(l) => {
                let (_, l) = checked(l)?;
                write_private(&self.file, &login_json(&l))?;
                Some(
                    self.build(&l)
                        .ok_or("The driver server's address is not valid.")?,
                )
            }
            None => {
                match std::fs::remove_file(&self.file) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("{}: {e}", self.file.display())),
                }
                None
            }
        };
        *self
            .state
            .write()
            .map_err(|_| "the driver server is unavailable")? = source;
        Ok(())
    }
}

/// Whether `offer` matches the requested depot item (`offer_id`,
/// `hardware_id` and, when pinned, bundle SHA-256).
fn matches_requested(item: &InstallItem, offer: &detent_depot_proto::Offer) -> bool {
    let InstallItem::InstallDepotDriver {
        offer_id,
        bundle_sha256,
        hardware_id,
    } = item
    else {
        return false;
    };
    if offer.offer_id != offer_id.as_str() || offer.hardware_id != *hardware_id {
        return false;
    }
    if let Some(want) = bundle_sha256 {
        matches!(&offer.payload, Payload::Ready { sha256, .. }
            if Sha256Digest::new(sha256).is_ok_and(|s| s == *want))
    } else {
        true
    }
}

/// The offers for `items` that are depot items, as candidates for
/// `devices`, asked of the depot now (blocking).
///
/// Uses `POST /v1/match` with the helper's own device list first so one
/// offer that applies to several devices (or several hardware ids, such as
/// AMD PCI `DEV_1455` and `DEV_145A`) resolves every matching device in one
/// request, even against older driver servers. Any requested item not
/// returned by `/v1/match` falls back to `GET /v1/offers/{id}?hardware_id=…`.
/// An offer that is gone, unavailable, for another hardware id or with
/// another bundle than the request named yields nothing, so the request
/// fails as "no longer offered".
///
/// # Errors
/// The depot could not be asked.
pub fn lookup_blocking(
    client: &Client,
    target: &Target,
    items: &[InstallItem],
    devices: &[Device],
) -> Result<Vec<Candidate>, Failure> {
    let depot_items: Vec<&InstallItem> = items
        .iter()
        .filter(|i| matches!(i, InstallItem::InstallDepotDriver { .. }))
        .collect();
    if depot_items.is_empty() {
        return Ok(Vec::new());
    }
    let facts = detent_wu::system::system_facts_blocking();
    let inv = detent_sources::depot::inventory::build(devices, target, &facts);
    let matched = client
        .match_inventory(&inv)
        .map_err(DepotError::into_failure)?;

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push_offer = |offer: &detent_depot_proto::Offer| {
        if let Some(c) = candidate_for(offer, devices)
            && seen.insert((c.device.clone(), c.id.clone()))
        {
            out.push(c);
        }
    };
    let mut covered = vec![false; depot_items.len()];
    for offer in &matched.offers {
        for (idx, item) in depot_items.iter().enumerate() {
            if matches_requested(item, offer) {
                covered[idx] = true;
                push_offer(offer);
            }
        }
    }
    for (idx, item) in depot_items.iter().enumerate() {
        if covered[idx] {
            continue;
        }
        let InstallItem::InstallDepotDriver {
            offer_id,
            hardware_id,
            ..
        } = item
        else {
            continue;
        };
        let Some(offer) = client
            .offer_for(offer_id, None, Some(hardware_id))
            .map_err(DepotError::into_failure)?
        else {
            continue;
        };
        if matches_requested(item, &offer) {
            push_offer(&offer);
        }
    }
    Ok(out)
}

impl ItemLookup for TrustedDepot {
    fn kind(&self) -> SourceKind {
        SourceKind::Depot
    }

    fn lookup<'a>(
        &'a self,
        items: &'a [InstallItem],
        devices: &'a [Device],
    ) -> BoxFuture<'a, Result<Vec<Candidate>, Failure>> {
        let Some(src) = self.current() else {
            return futures::future::ready(Err(Self::none())).boxed();
        };
        let (target, items, devices) = (self.target.clone(), items.to_vec(), devices.to_vec());
        on_thread("detent-depot-lookup", move |_| {
            lookup_blocking(src.client(), &target, &items, &devices)
        })
    }
}

impl Source for TrustedDepot {
    fn kind(&self) -> SourceKind {
        SourceKind::Depot
    }

    fn scan<'a>(&'a self, _devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        // Requests are resolved through `ItemLookup`, never by scanning.
        futures::stream::empty().boxed()
    }

    fn download<'a>(
        &'a self,
        candidate: &'a Candidate,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        match self.current() {
            Some(src) => {
                async move { SharedDepot(src).download(candidate, progress).await }.boxed()
            }
            None => futures::future::ready(Err(Self::none())).boxed(),
        }
    }

    fn verify<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        match self.current() {
            Some(src) => async move { SharedDepot(src).verify(candidate, staged).await }.boxed(),
            None => futures::future::ready(Err(Self::none())).boxed(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "detent-helper-depot-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn login(url: &str, token: &str) -> DepotLogin {
        DepotLogin {
            url: url.into(),
            token: token.into(),
        }
    }

    #[test]
    fn logins_are_checked_and_canonical() {
        let (_, l) = checked(&login("HTTPS://Depot/", "tok")).unwrap();
        assert_eq!(l.url, "https://depot:443");
        // Plain http only for this PC or a private address.
        assert!(checked(&login("http://depot", "tok")).is_err());
        assert_eq!(
            checked(&login("http://192.168.1.2", "tok")).unwrap().1.url,
            "http://192.168.1.2:8740"
        );
        assert!(checked(&login("https://depot/path", "tok")).is_err());
        assert!(checked(&login("file://depot", "tok")).is_err());
        assert!(checked(&login("https://depot", "a\nb")).is_err());
        assert!(checked(&login("https://depot", "")).is_err());
    }

    #[test]
    fn the_file_round_trips_and_clears() {
        let dir = temp_dir("file");
        let target = Target::for_system(Some(26100), Some(false), None);
        let d = TrustedDepot::open(&dir, target.clone(), dir.join("staging"));
        assert_eq!(d.url(), None);
        d.replace(Some(login("https://depot", "tok"))).unwrap();
        assert_eq!(d.url().as_deref(), Some("https://depot:443"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.join(DEPOT_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{mode:o}");
        }
        // A new helper reads it back.
        let again = TrustedDepot::open(&dir, target.clone(), dir.join("staging"));
        assert_eq!(again.url().as_deref(), Some("https://depot:443"));
        assert_eq!(read_login(&dir).unwrap().token, "tok");
        d.replace(None).unwrap();
        assert!(!dir.join(DEPOT_FILE).exists());
        assert_eq!(d.url(), None);
        // A bad file is ignored.
        std::fs::write(dir.join(DEPOT_FILE), r#"{"url":"http://x/y","token":"t"}"#).unwrap();
        assert!(read_login(&dir).is_none());
        std::fs::write(
            dir.join(DEPOT_FILE),
            r#"{"url":"http://x","token":"t","extra":1}"#,
        )
        .unwrap();
        assert!(read_login(&dir).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // ------------------------------------------- re-resolving against a depot

    use detent_core::{
        device::CandidateSource,
        fake::FakeScenario,
        ids::{DepotOfferId, HardwareId},
        version::DriverDate,
    };
    use detent_depot_proto::{Offer, UpstreamKind};
    use detent_sources::depot::mock::{MockDepot, MockState};

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn device() -> Device {
        let mut d = FakeScenario::prototype().devices[0].clone();
        d.hardware_ids = vec![
            HardwareId::new(r"PCI\VEN_1&DEV_2&SUBSYS_3").unwrap(),
            HardwareId::new(r"PCI\VEN_1&DEV_2").unwrap(),
        ];
        d
    }

    fn offer(d: &Device, id: &str, hwid: &str, payload: Payload) -> Offer {
        Offer {
            offer_id: id.into(),
            upstream: UpstreamKind::Sdio,
            device: d.instance_id.clone(),
            hardware_id: HardwareId::new(hwid).unwrap(),
            version: "1.2.3.4".parse().ok(),
            date: DriverDate::new(2024, 1, 2).ok(),
            provider: Some("Acme".into()),
            class_guid: None,
            title: "Acme Net".into(),
            firmware: false,
            effect: Default::default(),
            payload,
        }
    }

    fn ready(sha: &str) -> Payload {
        Payload::Ready {
            sha256: sha.into(),
            size_bytes: 10,
        }
    }

    fn item(id: &str, sha: Option<&str>, hwid: &str) -> InstallItem {
        InstallItem::InstallDepotDriver {
            offer_id: DepotOfferId::new(id).unwrap(),
            bundle_sha256: sha.map(|s| Sha256Digest::new(s).unwrap()),
            hardware_id: HardwareId::new(hwid).unwrap(),
        }
    }

    #[test]
    fn requests_are_re_resolved_with_the_same_hardware_id_and_bundle() {
        let d = device();
        let narrow = r"PCI\VEN_1&DEV_2&SUBSYS_3";
        let broad = r"PCI\VEN_1&DEV_2";
        let m = MockDepot::start(MockState {
            token: "tok".into(),
            offers: vec![
                offer(&d, "sdio:a", narrow, ready(SHA)),
                offer(
                    &d,
                    "sdio:pending",
                    narrow,
                    Payload::Pending { upstream_bytes: 0 },
                ),
                offer(
                    &d,
                    "sdio:gone",
                    narrow,
                    Payload::Unavailable {
                        reason: "withdrawn".into(),
                    },
                ),
            ],
            ..MockState::default()
        })
        .unwrap();
        let client = Client::new(Endpoint::parse(&m.url()).unwrap(), Some("tok".into()));
        let target = Target::windows_x64(26100);
        let devices = [d.clone()];
        let found = |i: &InstallItem| -> Vec<Candidate> {
            lookup_blocking(&client, &target, std::slice::from_ref(i), &devices)
                .unwrap()
                .into_iter()
                .filter(|c| crate::resolve::matches(i, c))
                .collect()
        };

        // Same offer, hardware id and bundle: found.
        let ok = item("sdio:a", Some(SHA), narrow);
        let c = found(&ok);
        assert_eq!(c.len(), 1);
        assert!(matches!(
            &c[0].source,
            CandidateSource::Depot { bundle_sha256: Some(s), .. } if s.as_str() == SHA
        ));
        // The hash is compared whatever its case.
        assert_eq!(
            found(&item("sdio:a", Some(&SHA.to_uppercase()), narrow)).len(),
            1
        );
        // Another bundle than requested: nothing.
        assert!(found(&item("sdio:a", Some(OTHER_SHA), narrow)).is_empty());
        // Another hardware id than the offer's (even one the device has).
        assert!(found(&item("sdio:a", Some(SHA), broad)).is_empty());
        // Requested while pending: the offer as it is now, ready or not.
        assert_eq!(found(&item("sdio:a", None, narrow)).len(), 1);
        let p = found(&item("sdio:pending", None, narrow));
        assert!(matches!(
            &p[0].source,
            CandidateSource::Depot {
                bundle_sha256: None,
                ..
            }
        ));
        // A hash for an offer that is still pending: nothing.
        assert!(found(&item("sdio:pending", Some(SHA), narrow)).is_empty());
        // Withdrawn or unknown offers: nothing.
        assert!(found(&item("sdio:gone", None, narrow)).is_empty());
        assert!(found(&item("sdio:nope", None, narrow)).is_empty());
        // An offer for a device this PC doesn't have: nothing.
        assert!(
            lookup_blocking(&client, &target, std::slice::from_ref(&ok), &[])
                .unwrap()
                .is_empty()
        );
        // Requests resolve through POST /v1/match (and fallback to GET /v1/offers/{id}
        // for any item not returned by /v1/match).
        assert!(
            m.state().requests.iter().any(|r| r == "POST /v1/match"),
            "{:?}",
            m.state().requests
        );
        // A wrong token is a failure, not "not offered".
        let bad = Client::new(Endpoint::parse(&m.url()).unwrap(), Some("nope".into()));
        assert!(lookup_blocking(&bad, &target, &[ok], &devices).is_err());
    }

    #[test]
    fn multi_device_offers_resolve_every_matching_device_and_hwid() {
        let mut d1 = device();
        d1.instance_id = detent_core::ids::DeviceInstanceId::new(r"PCI\DEV_1455\1").unwrap();
        d1.hardware_ids = vec![HardwareId::new(r"PCI\VEN_1022&DEV_1455").unwrap()];
        let mut d2 = device();
        d2.instance_id = detent_core::ids::DeviceInstanceId::new(r"PCI\DEV_145A\2").unwrap();
        d2.hardware_ids = vec![HardwareId::new(r"PCI\VEN_1022&DEV_145A").unwrap()];
        let mut d3 = device();
        d3.instance_id = detent_core::ids::DeviceInstanceId::new(r"PCI\DEV_1452\3").unwrap();
        d3.hardware_ids = vec![HardwareId::new(r"PCI\VEN_1022&DEV_1452").unwrap()];
        let mut d4 = device();
        d4.instance_id = detent_core::ids::DeviceInstanceId::new(r"PCI\DEV_1452\4").unwrap();
        d4.hardware_ids = vec![HardwareId::new(r"PCI\VEN_1022&DEV_1452").unwrap()];

        let m = MockDepot::start(MockState {
            token: "tok".into(),
            offers: vec![
                offer(&d1, "catalog:amd-pci", r"PCI\VEN_1022&DEV_1455", ready(SHA)),
                offer(&d2, "catalog:amd-pci", r"PCI\VEN_1022&DEV_145A", ready(SHA)),
                offer(&d3, "sdio:bridge", r"PCI\VEN_1022&DEV_1452", ready(SHA)),
                offer(&d4, "sdio:bridge", r"PCI\VEN_1022&DEV_1452", ready(SHA)),
            ],
            ..MockState::default()
        })
        .unwrap();
        let client = Client::new(Endpoint::parse(&m.url()).unwrap(), Some("tok".into()));
        let target = Target::windows_x64(26100);
        let devices = [d1.clone(), d2.clone(), d3.clone(), d4.clone()];
        let items = [
            item("catalog:amd-pci", Some(SHA), r"PCI\VEN_1022&DEV_1455"),
            item("catalog:amd-pci", Some(SHA), r"PCI\VEN_1022&DEV_145A"),
            item("sdio:bridge", Some(SHA), r"PCI\VEN_1022&DEV_1452"),
        ];
        let found = lookup_blocking(&client, &target, &items, &devices).unwrap();
        assert_eq!(found.len(), 4, "{found:#?}");
        for d in [&d1, &d2, &d3, &d4] {
            assert!(
                found.iter().any(|c| c.device == d.instance_id),
                "missing {}",
                d.instance_id
            );
        }
        // Single-offer lookup narrowed by hardware_id picks the second device.
        let second = client
            .offer_for(
                &DepotOfferId::new("catalog:amd-pci").unwrap(),
                None,
                Some(&HardwareId::new(r"PCI\VEN_1022&DEV_145A").unwrap()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(second.device, d2.instance_id);
        assert_eq!(second.hardware_id.as_str(), r"PCI\VEN_1022&DEV_145A");
    }
}
