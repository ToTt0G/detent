//! [`DepotSource`]: drivers from the person's depot, as a core `Source`.
//!
//! - **Scan:** builds the inventory ([`super::inventory`]), leaves it with
//!   the depot (`POST /v1/inventory`: a new or changed one starts the
//!   depot's lookups for this PC, whose finds join a later scan) and asks
//!   `POST /v1/match`. Each offer becomes a candidate
//!   ([`candidate_for`]): titles and providers as `UntrustedText`, offers
//!   for devices or ids this PC doesn't have are dropped, `Pending` offers
//!   are candidates whose download waits for the depot, `Unavailable` ones
//!   and firmware are never offered.
//! - **Download:** waits for a pending offer to become ready (asking
//!   `GET /v1/offers/{id}` again, which must still name the same device,
//!   id, version and date), then `GET /v1/bundles/{sha}` into the staging
//!   folder with its SHA-256 checked, and unpacks it safely
//!   ([`super::bundle`]).
//! - **Verify** ([`DepotSource::verify_package`]): the manifest must be for
//!   this offer, and the INF it names must pass the same checks as a
//!   driver-pack INF (`detent_sdio::verify`: `DriverVer`, `Provider`,
//!   `ClassGuid` as offered, the hardware id on a model line for this OS,
//!   a catalog whose `OSAttr` covers this build). The elevated helper then
//!   checks the Microsoft signature from the certificate and runs policy
//!   again (`detent-helper`'s `packages`).
//!
//! The signer a candidate carries before that is
//! [`SignerClass::Attestation`]: the weakest signature Detent installs, so
//! a depot offer never outranks an equal WHQL driver from another source
//! on a claim nobody has checked yet.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use detent_core::{
    device::{Candidate, CandidateSource, Device, SignerClass, SourceKind, UntrustedText},
    ids::{DepotOfferId, Sha256Digest},
    source::{Failure, FailureKind, ProgressFn, Source, Staged},
};
use detent_depot_proto::{Offer, Payload, UpstreamKind};
use detent_sdio::{
    matcher::Target,
    verify::{Claim, VerifiedPackage, verify_package},
};
use futures::{
    FutureExt, StreamExt,
    channel::oneshot,
    future::BoxFuture,
    stream::{self, BoxStream},
};

use super::{DepotError, bundle, client::Client, inventory};

/// How long a download waits for a pending offer to become ready.
pub const PENDING_PATIENCE: Duration = Duration::from_secs(60 * 60);
/// How often it asks meanwhile.
const PENDING_POLL: Duration = Duration::from_secs(10);

/// The depot as a driver source.
pub struct DepotSource {
    client: Client,
    target: Target,
    staging: PathBuf,
    patience: Duration,
}

impl std::fmt::Debug for DepotSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DepotSource")
            .field("depot", self.client.endpoint())
            .field("staging", &self.staging)
            .finish_non_exhaustive()
    }
}

/// The name an upstream goes by in candidates (`sdio`, `catalog`, …).
#[must_use]
pub fn upstream_name(u: UpstreamKind) -> String {
    serde_json::to_value(u)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The candidate for `offer` on this PC, or `None` when it must not be
/// offered: unavailable, firmware, a device or id this PC doesn't have, or
/// malformed ids.
#[must_use]
pub fn candidate_for(offer: &Offer, devices: &[Device]) -> Option<Candidate> {
    let (bundle_sha256, size_bytes) = match &offer.payload {
        Payload::Ready { sha256, size_bytes } => {
            (Some(Sha256Digest::new(sha256).ok()?), *size_bytes)
        }
        // The bundle's size is unknown until the depot has sliced it.
        Payload::Pending { .. } => (None, 0),
        Payload::Unavailable { .. } => return None,
    };
    if offer.firmware {
        return None;
    }
    let device = devices.iter().find(|d| d.instance_id == offer.device)?;
    let match_rank = device.match_rank_of(&offer.hardware_id)?;
    let source = CandidateSource::Depot {
        offer_id: DepotOfferId::new(&offer.offer_id).ok()?,
        bundle_sha256,
        hardware_id: offer.hardware_id.clone(),
        upstream: upstream_name(offer.upstream),
    };
    let provider = offer
        .provider
        .as_deref()
        .map(|p| UntrustedText::new(p).as_str().to_owned())
        .filter(|p| !p.is_empty());
    let effect = if !offer.effect.is_unknown() {
        offer.effect
    } else {
        detent_core::effect::known_effect(&offer.offer_id, provider.as_deref())
    };
    Some(Candidate {
        id: source.candidate_id(),
        device: offer.device.clone(),
        source,
        version: offer.version,
        date: offer.date,
        provider,
        size_bytes,
        signer: SignerClass::Attestation,
        match_rank: Some(match_rank),
        class_guid: offer.class_guid.clone(),
        title: UntrustedText::new(&offer.title),
        reboot_likely: false,
        effect,
    })
}

/// Whether `offer` (asked again) is still what `c` was offered as.
#[must_use]
pub fn still_matches(c: &Candidate, offer: &Offer) -> bool {
    let CandidateSource::Depot {
        offer_id,
        hardware_id,
        ..
    } = &c.source
    else {
        return false;
    };
    offer.offer_id == offer_id.as_str()
        && offer.device == c.device
        && offer.hardware_id == *hardware_id
        && offer.version == c.version
        && offer.date == c.date
        && offer.class_guid == c.class_guid
        && !offer.firmware
}

fn parts(c: &Candidate) -> Result<(&DepotOfferId, Option<&Sha256Digest>), Failure> {
    match &c.source {
        CandidateSource::Depot {
            offer_id,
            bundle_sha256,
            ..
        } => Ok((offer_id, bundle_sha256.as_ref())),
        _ => Err(Failure::new(
            FailureKind::Other,
            "Not a driver from the driver server.",
            false,
        )),
    }
}

/// Runs `f` on its own thread; dropping the future sets the flag `f` gets.
pub fn on_thread<T: Send + 'static>(
    name: &str,
    f: impl FnOnce(&AtomicBool) -> Result<T, Failure> + Send + 'static,
) -> BoxFuture<'static, Result<T, Failure>> {
    struct CancelOnDrop(Arc<AtomicBool>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    let (tx, rx) = oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let _ = tx.send(f(&flag));
        });
    let guard = CancelOnDrop(cancel);
    async move {
        let _guard = guard;
        spawned.map_err(|e| Failure::new(FailureKind::Other, e.to_string(), true))?;
        rx.await.unwrap_or_else(|_| {
            Err(Failure::new(
                FailureKind::Cancelled,
                "The work stopped unexpectedly.",
                false,
            ))
        })
    }
    .boxed()
}

impl DepotSource {
    /// A source asking `client`'s depot, for a PC like `target`, that
    /// downloads into `staging` (created when needed).
    #[must_use]
    pub fn new(client: Client, target: Target, staging: PathBuf) -> Self {
        Self {
            client,
            target,
            staging,
            patience: PENDING_PATIENCE,
        }
    }

    /// Sets how long a download waits for a pending offer (tests).
    #[must_use]
    pub fn with_patience(mut self, patience: Duration) -> Self {
        self.patience = patience;
        self
    }

    /// The depot client.
    #[must_use]
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// The staging folder name for `c`'s bundle: `depot-` and the hash in
    /// its id (from the offer id, so it is the same before and after a
    /// pending offer becomes ready), plus the device suffix of a
    /// device-qualified id (two identical devices each get their own copy).
    /// Only hex digits get into it: it is part of a path.
    fn token(c: &Candidate) -> Result<String, Failure> {
        let hash = c.id.base().strip_prefix("depot:").unwrap_or_default();
        if hash.is_empty() || hash.len() > 16 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(verification("Not a driver from the driver server."));
        }
        Ok(format!(
            "depot-{}{}",
            hash.to_ascii_lowercase(),
            detent_sdio::source::device_suffix(&c.id)
        ))
    }

    fn staged_dir(&self, c: &Candidate, staged: &Staged) -> Result<PathBuf, Failure> {
        if staged.candidate != c.id || staged.token != Self::token(c)? {
            return Err(verification(
                "The downloaded driver belongs to another offer.",
            ));
        }
        Ok(self.staging.join(&staged.token))
    }

    /// The offer, ready, as it is now: waits while it is pending.
    fn wait_ready(
        &self,
        c: &Candidate,
        cancel: &AtomicBool,
    ) -> Result<(Sha256Digest, u64), DepotError> {
        let CandidateSource::Depot {
            offer_id: id,
            hardware_id,
            ..
        } = &c.source
        else {
            return Err(DepotError::Protocol(
                "Not a driver from the driver server.".into(),
            ));
        };
        let start = Instant::now();
        loop {
            let offer = self
                .client
                .offer_for(id, Some(&c.device), Some(hardware_id))?
                .ok_or_else(|| DepotError::NotFound("this driver".into()))?;
            if !still_matches(c, &offer) {
                return Err(DepotError::Verification(
                    "The driver server now offers a different driver. Search again.".into(),
                ));
            }
            match offer.payload {
                Payload::Ready { sha256, size_bytes } => {
                    let sha = Sha256Digest::new(&sha256)
                        .map_err(|e| DepotError::Protocol(e.to_string()))?;
                    return Ok((sha, size_bytes));
                }
                Payload::Unavailable { .. } => {
                    return Err(DepotError::NotFound("this driver".into()));
                }
                Payload::Pending { .. } => {}
            }
            if start.elapsed() >= self.patience {
                return Err(DepotError::Network(
                    "it is still preparing this driver; try again later".into(),
                ));
            }
            let until = Instant::now() + PENDING_POLL.min(self.patience / 20);
            while Instant::now() < until {
                if cancel.load(Ordering::Relaxed) {
                    return Err(DepotError::Cancelled);
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }

    /// Downloads and unpacks `c`'s bundle (blocking; see the module docs).
    ///
    /// # Errors
    /// The depot, the download, the hash or the unpacking failed.
    pub fn download_blocking(
        &self,
        c: &Candidate,
        progress: &dyn Fn(u64, u64),
        cancel: &AtomicBool,
    ) -> Result<Staged, Failure> {
        let (_, sha) = parts(c)?;
        let (sha, size) = match sha {
            Some(sha) if c.size_bytes > 0 => (sha.clone(), c.size_bytes),
            Some(sha) => {
                // Size not known from the scan: ask the depot.
                let (now, size) = self
                    .wait_ready(c, cancel)
                    .map_err(DepotError::into_failure)?;
                if now != *sha {
                    return Err(verification(
                        "The driver server now offers a different bundle. Search again.",
                    ));
                }
                (now, size)
            }
            None => self
                .wait_ready(c, cancel)
                .map_err(DepotError::into_failure)?,
        };
        let token = Self::token(c)?;
        std::fs::create_dir_all(&self.staging).map_err(|e| io_failure(&self.staging, &e))?;
        let dir = self.staging.join(&token);
        let zip = self.staging.join(format!("{token}.zip"));
        // Left over from an earlier, interrupted attempt.
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&zip);
        self.client
            .download_bundle(&sha, size, &zip, progress, cancel)
            .map_err(DepotError::into_failure)?;
        let unpacked = bundle::unpack(&zip, &dir, cancel);
        let _ = std::fs::remove_file(&zip);
        unpacked.map_err(DepotError::into_failure)?;
        Ok(Staged {
            candidate: c.id.clone(),
            token,
        })
    }

    /// Re-reads the staged bundle and checks it against `c` (blocking).
    ///
    /// # Errors
    /// The staged folder doesn't belong to `c`, its manifest is for another
    /// offer, or the INF fails the package checks.
    pub fn verify_package(
        &self,
        c: &Candidate,
        staged: &Staged,
    ) -> Result<VerifiedPackage, Failure> {
        let dir = self.staged_dir(c, staged)?;
        let CandidateSource::Depot {
            offer_id,
            hardware_id,
            ..
        } = &c.source
        else {
            return Err(verification("Not a driver from the driver server."));
        };
        let man = bundle::Manifest::read(&dir).map_err(DepotError::into_failure)?;
        if man.manifest.offer_id != offer_id.as_str() {
            return Err(verification(
                "The driver bundle was made for another offer.",
            ));
        }
        // A bundle can hold several INFs (a vendor package with one per
        // device family): install the first that passes every check,
        // including listing this device's hardware id for this system.
        let mut first_error = None;
        for inf in &man.infs {
            let claim = Claim {
                inf: inf.clone(),
                hwid: hardware_id.as_str().to_owned(),
                version: c.version,
                date: c.date,
                provider: c.provider.clone(),
                class_guid: c.class_guid.clone(),
            };
            match verify_package(&dir, &claim, &self.target) {
                Ok(v) => return Ok(v),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        let e = first_error
            .ok_or_else(|| verification("The driver bundle names no INF file."))?
            .into_failure(FailureKind::Verification);
        Err(if man.infs.len() > 1 {
            Failure::new(
                e.kind,
                format!(
                    "None of the driver bundle's {} INF files is for this device on this \
                     version of Windows. The first: {}",
                    man.infs.len(),
                    e.message
                ),
                e.retryable,
            )
        } else {
            e
        })
    }

    /// The candidates the depot offers for `devices` (blocking).
    ///
    /// # Errors
    /// The depot could not be asked.
    pub fn scan_blocking(&self, devices: &[Device]) -> Result<Vec<Candidate>, Failure> {
        let facts = detent_wu::system::system_facts_blocking();
        let inv = inventory::build(devices, &self.target, &facts);
        // Only starts lookups; the answer below doesn't depend on it.
        if let Err(e) = self.client.post_inventory(&inv) {
            eprintln!("detent: the driver server did not take this PC's inventory: {e}");
        }
        let answer = self
            .client
            .match_inventory(&inv)
            .map_err(DepotError::into_failure)?;
        Ok(answer
            .offers
            .iter()
            .filter_map(|o| candidate_for(o, devices))
            .collect())
    }
}

fn verification(m: &str) -> Failure {
    Failure::new(FailureKind::Verification, m, false)
}

fn io_failure(p: &Path, e: &std::io::Error) -> Failure {
    Failure::new(FailureKind::Other, format!("{}: {e}", p.display()), true)
}

/// Shares one source between the `Source` futures (which outlive `&self`
/// on their threads).
#[derive(Debug, Clone)]
pub struct SharedDepot(pub Arc<DepotSource>);

impl Source for SharedDepot {
    fn kind(&self) -> SourceKind {
        SourceKind::Depot
    }

    fn scan<'a>(&'a self, devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        let me = self.0.clone();
        let devices = devices.to_vec();
        on_thread("detent-depot-scan", move |_| me.scan_blocking(&devices))
            .map(|r| match r {
                Ok(cs) => stream::iter(cs.into_iter().map(Ok)).boxed(),
                Err(f) => stream::once(async move { Err(f) }).boxed(),
            })
            .flatten_stream()
            .boxed()
    }

    fn download<'a>(
        &'a self,
        candidate: &'a Candidate,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        let me = self.0.clone();
        let c = candidate.clone();
        on_thread("detent-depot-download", move |cancel| {
            me.download_blocking(&c, &|d, t| progress(d, t), cancel)
        })
    }

    fn verify<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let me = self.0.clone();
        let (c, s) = (candidate.clone(), staged.clone());
        on_thread("detent-depot-verify", move |_| {
            me.verify_package(&c, &s).map(drop)
        })
    }
}
