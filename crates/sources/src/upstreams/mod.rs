//! [`LocalUpstreams`]: the upstreams a depot indexes, searched by Detent
//! itself when no depot is paired (`docs/SOURCES.md`, "Without a depot").
//!
//! Microsoft's Update Catalog and NVIDIA have sources of their own
//! (`detent-catalog`); this one runs the depot's other upstreams on the PC,
//! from `detent-depot`'s `upstreams` half: **AMD, Intel, Dell, HP, Lenovo,
//! ASUS and SDIO's packs**.
//!
//! - **Scan.** The PC's inventory is built as for a depot
//!   ([`crate::depot::inventory`]). Each switched-on upstream then answers
//!   on its own task, and its candidates stream in as soon as it has
//!   answered:
//!   - AMD and Intel publish one feed for every device ([`Find::Feed`]):
//!     it is read at most once a day ([`FEED_TTL`], the depot's schedule)
//!     and kept in `<cache>\<upstream>\feed.json`; a failed read falls
//!     back to an older copy.
//!   - Dell, HP, Lenovo and ASUS are asked for this PC's model
//!     ([`Find::PerPc`]); they keep each model's list for a day themselves.
//!   - SDIO ([`Find::Sdio`]): the torrent and its indexes (about 28 MB) at
//!     most once a day, conditionally; then each pack's index in turn is
//!     matched in memory against this PC's ids, never the whole release.
//!
//!   Offers are matched and ranked with the depot's own code
//!   (`detent_depot::plan`, which uses `detent_core::policy`): per device
//!   the best function driver and extension each upstream has. Policy
//!   then picks among every source's candidates as usual.
//! - **Download** ([`LocalUpstreams::prepare`]): the offer's
//!   payload is fetched from the vendor (SDIO: its web seed, else the
//!   torrent, see `SwarmConfig::pc`) and sliced into a bundle, as a depot
//!   would, written to the helper's intake folder under its SHA-256. The
//!   elevated helper copies it from there and checks the copy
//!   (THREAT_MODEL, "Local upstreams"). [`prepare::PreparingRunner`] does
//!   this before the install request.
//!
//! The cache (`%LOCALAPPDATA%\Detent\upstreams`) is the person's own: the
//! helper never reads it. It stays small (about 30 MB): packs are deleted
//! once sliced, and [`tidy`] removes leftovers and caps it at 256 MB.

pub mod prepare;
pub mod tidy;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use detent_core::{
    device::{Candidate, CandidateSource, Device, SignerClass, SourceKind, UntrustedText},
    ids::{CandidateId, DepotOfferId, Sha256Digest},
    source::{Failure, FailureKind, ProgressFn, ScanProgressFn, ScanStep, Source, Staged},
};
use detent_depot::{
    bundle::{InfFacts, inf_facts},
    plan,
    source::{Ctx, Fetcher, IndexedOffer, Indexer, Progress, SourceError, upstream_name},
    sources::{
        amd::AmdUpstream,
        asus::AsusUpstream,
        dell::DellUpstream,
        hp::HpUpstream,
        intel::IntelUpstream,
        lenovo::LenovoUpstream,
        sdio::{SdioUpstream, swarm::SwarmConfig},
    },
};
use detent_depot_proto::{BUNDLE_MANIFEST, BundleManifest, Inventory, UpstreamKind};
use detent_sdio::matcher::Target;
use detent_wu::system::SystemFacts;
use futures::{
    FutureExt, StreamExt,
    channel::mpsc,
    future::BoxFuture,
    stream::{self, BoxStream},
};
use serde::{Deserialize, Serialize};

use crate::{depot::inventory, settings::UpstreamSwitches};

/// How long a feed (AMD's, Intel's) is used before it is read again: the
/// depot's schedule.
pub const FEED_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// The upstreams this source runs, in the order they are listed.
pub const LOCAL_UPSTREAMS: [UpstreamKind; 7] = [
    UpstreamKind::Amd,
    UpstreamKind::Intel,
    UpstreamKind::Dell,
    UpstreamKind::Hp,
    UpstreamKind::Lenovo,
    UpstreamKind::Asus,
    UpstreamKind::Sdio,
];

/// Largest feed cache read back (Intel's is a few MB).
const MAX_FEED_FILE: u64 = 256 * 1024 * 1024;
/// Largest INF-facts cache read back (one entry per prepared offer).
const MAX_FACTS_FILE: u64 = 1024 * 1024;
/// Most offers remembered in one upstream's INF-facts cache.
const MAX_FACTS_ENTRIES: usize = 256;

/// The name a person knows an upstream by.
#[must_use]
pub fn upstream_label(name: &str) -> &'static str {
    match name {
        "amd" => "AMD",
        "intel" => "Intel",
        "dell" => "Dell",
        "hp" => "HP",
        "lenovo" => "Lenovo",
        "asus" => "ASUS",
        "sdio" => "SDIO packs",
        "catalog" => "Update Catalog",
        "nvidia" => "NVIDIA",
        _ => "Vendor",
    }
}

/// `%LOCALAPPDATA%\Detent\upstreams` (next to the settings file).
#[must_use]
pub fn default_cache_dir() -> PathBuf {
    crate::settings::default_path()
        .and_then(|p| p.parent().map(|d| d.join("upstreams")))
        .unwrap_or_else(|| std::env::temp_dir().join("detent-upstreams"))
}

/// Where bundles go for the helper: `%ProgramData%\Detent\intake` on
/// Windows (the helper creates it; users may only add files), else
/// `<cache>/intake` (development).
#[must_use]
pub fn default_intake_dir(cache: &Path) -> PathBuf {
    if cfg!(windows)
        && let Some(pd) = std::env::var_os("ProgramData")
    {
        return PathBuf::from(pd).join("Detent").join("intake");
    }
    cache.join("intake")
}

/// How one upstream finds offers for a PC.
#[allow(missing_debug_implementations, reason = "trait objects")]
pub enum Find {
    /// A feed for every device, read by [`Indexer::refresh`] and cached for
    /// a time.
    Feed(Arc<dyn Indexer>, Duration),
    /// Asked about this PC ([`Indexer::for_inventory`]).
    PerPc(Arc<dyn Indexer>),
    /// SDIO: its indexes, matched by id.
    Sdio(Arc<SdioUpstream>),
}

/// One upstream, ready to run.
pub struct Upstream {
    /// Which.
    pub kind: UpstreamKind,
    /// How it finds offers.
    pub find: Find,
    /// How its payloads become bundles.
    pub fetcher: Arc<dyn Fetcher>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Upstream {
    /// The real upstream `kind` (one of [`LOCAL_UPSTREAMS`]), set up for a
    /// PC: Intel's packages may be stored (the person downloads them for
    /// themselves), SDIO uses [`SwarmConfig::pc`].
    #[must_use]
    pub fn real(kind: UpstreamKind) -> Option<Self> {
        fn both<T: Indexer + Fetcher + 'static>(t: T) -> (Arc<dyn Indexer>, Arc<dyn Fetcher>) {
            let t = Arc::new(t);
            (t.clone(), t)
        }
        let (find, fetcher) = match kind {
            UpstreamKind::Amd => {
                let (i, f) = both(AmdUpstream::new());
                (Find::Feed(i, FEED_TTL), f)
            }
            UpstreamKind::Intel => {
                let (i, f) = both(IntelUpstream::new(true));
                (Find::Feed(i, FEED_TTL), f)
            }
            UpstreamKind::Dell => {
                let (i, f) = both(DellUpstream::new());
                (Find::PerPc(i), f)
            }
            UpstreamKind::Hp => {
                let (i, f) = both(HpUpstream::new());
                (Find::PerPc(i), f)
            }
            UpstreamKind::Lenovo => {
                let (i, f) = both(LenovoUpstream::new());
                (Find::PerPc(i), f)
            }
            UpstreamKind::Asus => {
                let (i, f) = both(AsusUpstream::new());
                (Find::PerPc(i), f)
            }
            UpstreamKind::Sdio => {
                let s = Arc::new(SdioUpstream::with_swarm(SwarmConfig::pc()));
                (Find::Sdio(s.clone()), s as Arc<dyn Fetcher>)
            }
            UpstreamKind::Catalog | UpstreamKind::Nvidia => return None,
        };
        Some(Self {
            kind,
            find,
            fetcher,
        })
    }
}

/// A feed as cached on disk.
#[derive(Serialize, Deserialize)]
struct FeedFile {
    /// Unix seconds.
    fetched_at: u64,
    offers: Vec<IndexedOffer>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The feed cached in `dir`, and whether it is younger than `ttl`.
fn read_feed(dir: &Path, ttl: Duration) -> Option<(Vec<IndexedOffer>, bool)> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(dir.join("feed.json"))
        .and_then(|f| f.take(MAX_FEED_FILE + 1).read_to_end(&mut bytes))
        .ok()?;
    if bytes.len() as u64 > MAX_FEED_FILE {
        return None;
    }
    let f: FeedFile = serde_json::from_slice(&bytes).ok()?;
    let age = now().saturating_sub(f.fetched_at);
    // A clock that went back makes a cache from "the future" stale.
    let fresh = f.fetched_at <= now() && age < ttl.as_secs();
    Some((f.offers, fresh))
}

fn write_feed(dir: &Path, offers: &[IndexedOffer]) -> Result<(), SourceError> {
    #[derive(Serialize)]
    struct Out<'a> {
        fetched_at: u64,
        offers: &'a [IndexedOffer],
    }
    std::fs::create_dir_all(dir)?;
    let bytes = serde_json::to_vec(&Out {
        fetched_at: now(),
        offers,
    })
    .map_err(|e| SourceError::Other(e.to_string()))?;
    let tmp = dir.join(format!("feed.json.{}.tmp", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, dir.join("feed.json")).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    Ok(())
}

/// One prepared offer's INF `[Version]` facts, cached beside the upstream's
/// feed so a source that lists only release dates (AMD) does not keep
/// re-offering a driver that was just installed once its real `DriverVer`
/// is known. Keyed by `locator` so a changed payload invalidates the entry.
#[derive(Clone, Serialize, Deserialize)]
struct CachedFacts {
    locator: serde_json::Value,
    facts: InfFacts,
}

fn read_facts(dir: &Path) -> BTreeMap<String, CachedFacts> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    let Ok(_) = std::fs::File::open(dir.join("facts.json"))
        .and_then(|f| f.take(MAX_FACTS_FILE + 1).read_to_end(&mut bytes))
    else {
        return BTreeMap::new();
    };
    if bytes.len() as u64 > MAX_FACTS_FILE {
        return BTreeMap::new();
    }
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn record_facts(dir: &Path, offer_id: &str, locator: serde_json::Value, facts: InfFacts) {
    let mut map = read_facts(dir);
    map.insert(offer_id.to_owned(), CachedFacts { locator, facts });
    while map.len() > MAX_FACTS_ENTRIES {
        let Some(first) = map.keys().next().cloned() else {
            break;
        };
        map.remove(&first);
    }
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let Ok(bytes) = serde_json::to_vec(&map) else {
        return;
    };
    let tmp = dir.join(format!("facts.json.{}.tmp", std::process::id()));
    if std::fs::write(&tmp, bytes).is_ok() && std::fs::rename(&tmp, dir.join("facts.json")).is_err()
    {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Reads `InfFacts` from a single-INF bundle zip. Multi-INF vendor bundles
/// hold several device families with different `DriverVer`s, so their
/// manifest's first INF is not applied to the whole offer.
fn single_inf_facts(zip_path: &Path) -> Option<InfFacts> {
    use std::io::Read as _;
    let mut z = zip::ZipArchive::new(std::fs::File::open(zip_path).ok()?).ok()?;
    let mut buf = Vec::new();
    z.by_name(BUNDLE_MANIFEST)
        .ok()?
        .take(64 * 1024)
        .read_to_end(&mut buf)
        .ok()?;
    let manifest: BundleManifest = serde_json::from_slice(&buf).ok()?;
    if manifest.infs.len() > 1 {
        return None;
    }
    let facts = inf_facts(zip_path).ok()?;
    (facts.version.is_some() || facts.date.is_some() || facts.provider.is_some()).then_some(facts)
}

/// Applies cached INF facts (when the payload locator still matches), the
/// same way the depot's `apply_facts` does once a bundle is on the shelf.
fn apply_cached_facts(dir: &Path, offers: &mut [IndexedOffer]) {
    let map = read_facts(dir);
    if map.is_empty() {
        return;
    }
    for o in offers {
        let Some(entry) = map.get(&o.offer_id) else {
            continue;
        };
        if entry.locator != o.payload.locator {
            continue;
        }
        if entry.facts.version.is_some() {
            o.version = entry.facts.version;
        }
        if entry.facts.date.is_some() {
            o.date = entry.facts.date;
        }
        if o.provider.is_none() {
            o.provider = entry
                .facts
                .provider
                .as_deref()
                .map(|p| UntrustedText::new(p).as_str().to_owned())
                .filter(|p| !p.is_empty());
        }
        if o.effect.is_unknown() && !entry.facts.effect.is_unknown() {
            o.effect = entry.facts.effect;
        }
    }
}

/// Every id of every device in `inv`.
fn wanted_ids(inv: &Inventory) -> HashSet<String> {
    plan::inventory_ids(inv).into_iter().collect()
}

/// `upstream`'s offers for `inv`, listing one of its ids.
async fn find(
    find: &Find,
    ctx: &Ctx,
    inv: &Inventory,
    ids: &HashSet<String>,
) -> Result<Vec<IndexedOffer>, SourceError> {
    let lists_one = |o: &IndexedOffer| o.hardware_ids.iter().any(|h| ids.contains(h.as_str()));
    let mut matched = match find {
        Find::Feed(indexer, ttl) => {
            let cached = read_feed(&ctx.work_dir, *ttl);
            let offers = match cached {
                Some((offers, true)) => offers,
                stale => match indexer.refresh(ctx).await {
                    Ok(batch) => {
                        // Not cached (a full disk, say): read again next time.
                        let _ = write_feed(&ctx.work_dir, &batch.offers);
                        batch.offers
                    }
                    Err(e) => match stale {
                        Some((offers, _)) => offers,
                        None => return Err(e),
                    },
                },
            };
            offers
                .into_iter()
                .filter(|o| lists_one(o))
                .collect::<Vec<_>>()
        }
        Find::PerPc(indexer) => indexer
            .for_inventory(ctx, inv)
            .await?
            .offers
            .into_iter()
            .filter(|o| lists_one(o))
            .collect::<Vec<_>>(),
        Find::Sdio(sdio) => sdio.offers_for_ids(ctx, ids.clone()).await?,
    };
    apply_cached_facts(&ctx.work_dir, &mut matched);
    Ok(matched)
}

/// Each device's best offers among `offers` (one upstream's), as
/// candidates, with the offers they came from. Offers the PC cannot fetch
/// (a package the upstream can't slice) are left out.
#[must_use]
pub fn candidates_for(inv: &Inventory, offers: &[IndexedOffer]) -> Vec<(Candidate, IndexedOffer)> {
    plan::plan(inv, offers, |_| true, |o| o.payload.storable)
        .into_iter()
        .filter(|p| p.fetchable)
        .filter_map(|p| {
            let device = inv.devices.iter().find(|d| d.instance_id == p.device)?;
            let c = candidate(device, &p.offer, &p.hardware_id)?;
            Some((c, p.offer))
        })
        .collect()
}

/// The candidate for `offer` on `device`, matched on `hwid`.
fn candidate(
    device: &Device,
    offer: &IndexedOffer,
    hwid: &detent_core::ids::HardwareId,
) -> Option<Candidate> {
    if offer.firmware {
        return None;
    }
    let offer_id = DepotOfferId::new(&offer.offer_id).ok()?;
    let match_rank = device.match_rank_of(hwid)?;
    let source = CandidateSource::Upstream {
        upstream: upstream_name(offer.upstream).to_owned(),
        offer_id: offer_id.clone(),
        bundle_sha256: None,
        hardware_id: hwid.clone(),
    };
    let provider = offer
        .provider
        .as_deref()
        .map(|p| UntrustedText::new(p).as_str().to_owned())
        .filter(|p| !p.is_empty());
    Some(Candidate {
        id: CandidateId::upstream(&offer_id),
        device: device.instance_id.clone(),
        source,
        version: offer.version,
        date: offer.date,
        provider,
        // What Detent downloads from the vendor; the bundle is smaller.
        size_bytes: offer.payload.upstream_bytes.unwrap_or(0),
        // Unchecked until the helper reads the certificate: the weakest
        // signature Detent installs.
        signer: SignerClass::Attestation,
        match_rank: Some(match_rank),
        class_guid: offer.class_guid.clone(),
        title: UntrustedText::new(offer.title_for(hwid)),
        reboot_likely: false,
        effect: offer.effect_for(hwid),
    })
}

fn failure(kind: UpstreamKind, e: &SourceError) -> Failure {
    let label = upstream_label(upstream_name(kind));
    let retryable = !matches!(e, SourceError::BadData(_));
    Failure::new(
        match e {
            SourceError::Network(_) => FailureKind::Network,
            SourceError::BadData(_) | SourceError::Hash(_) => FailureKind::Verification,
            _ => FailureKind::Other,
        },
        format!("{label}: {e}"),
        retryable,
    )
}

/// The upstreams, as one driver source.
pub struct LocalUpstreams {
    upstreams: Vec<Arc<Upstream>>,
    cache: PathBuf,
    intake: PathBuf,
    target: Target,
    user_agent: String,
    /// SMBIOS identity; read from Windows when `None`.
    system: Option<SystemFacts>,
    runtime: OnceLock<Result<Arc<tokio::runtime::Runtime>, String>>,
    /// The offers behind the last scan's candidates, by offer id.
    offers: Mutex<HashMap<String, IndexedOffer>>,
    /// Serialises updates to `<cache>/<upstream>/facts.json`.
    facts_lock: Arc<Mutex<()>>,
    /// [`tidy::tidy`] runs before the first scan.
    tidied: std::sync::Once,
}

impl std::fmt::Debug for LocalUpstreams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalUpstreams")
            .field(
                "upstreams",
                &self.upstreams.iter().map(|u| u.kind).collect::<Vec<_>>(),
            )
            .field("cache", &self.cache)
            .field("intake", &self.intake)
            .finish_non_exhaustive()
    }
}

impl LocalUpstreams {
    /// The real upstreams `switches` turns on, for a PC like `target`,
    /// caching in `cache` and leaving bundles in `intake`.
    #[must_use]
    pub fn real(
        switches: &UpstreamSwitches,
        target: Target,
        cache: PathBuf,
        intake: PathBuf,
    ) -> Self {
        let upstreams = LOCAL_UPSTREAMS
            .into_iter()
            .filter(|k| switches.on(upstream_name(*k)))
            .filter_map(Upstream::real)
            .collect();
        Self::new(upstreams, target, cache, intake)
    }

    /// These upstreams (tests use fakes).
    #[must_use]
    pub fn new(upstreams: Vec<Upstream>, target: Target, cache: PathBuf, intake: PathBuf) -> Self {
        Self {
            upstreams: upstreams.into_iter().map(Arc::new).collect(),
            cache,
            intake,
            target,
            user_agent: detent_catalog::USER_AGENT.to_owned(),
            system: None,
            runtime: OnceLock::new(),
            offers: Mutex::new(HashMap::new()),
            facts_lock: Arc::new(Mutex::new(())),
            tidied: std::sync::Once::new(),
        }
    }

    /// Uses `facts` as this PC's SMBIOS identity instead of asking Windows
    /// (tests, and checking another PC's inventory).
    #[must_use]
    pub fn with_system(mut self, facts: SystemFacts) -> Self {
        self.system = Some(facts);
        self
    }

    /// Which upstreams run.
    #[must_use]
    pub fn kinds(&self) -> Vec<UpstreamKind> {
        self.upstreams.iter().map(|u| u.kind).collect()
    }

    /// The intake folder bundles go to.
    #[must_use]
    pub fn intake(&self) -> &Path {
        &self.intake
    }

    fn runtime(&self) -> Result<Arc<tokio::runtime::Runtime>, Failure> {
        self.runtime
            .get_or_init(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .max_blocking_threads(8)
                    .thread_name("detent-upstreams")
                    .enable_all()
                    .build()
                    .map(Arc::new)
                    .map_err(|e| e.to_string())
            })
            .clone()
            .map_err(|e| Failure::new(FailureKind::Other, e, true))
    }

    fn ctx(&self, kind: UpstreamKind) -> Ctx {
        let work = self.cache.join(upstream_name(kind));
        Ctx {
            work_dir: work,
            shelf_dir: self.intake.clone(),
            temp_dir: self.cache.join("tmp"),
            user_agent: self.user_agent.clone(),
            progress: Progress::default(),
        }
    }

    /// This PC's inventory for `devices`.
    #[must_use]
    pub fn inventory(&self, devices: &[Device]) -> Inventory {
        let facts = self
            .system
            .clone()
            .unwrap_or_else(detent_wu::system::system_facts_blocking);
        inventory::build(devices, &self.target, &facts)
    }

    /// Scans `devices`: one item per upstream as it answers (its
    /// candidates, or its failure). Dropping the stream stops the rest.
    pub fn scan_by_upstream(
        self: &Arc<Self>,
        devices: &[Device],
    ) -> BoxStream<'static, (UpstreamKind, Result<Vec<Candidate>, Failure>)> {
        let rt = match self.runtime() {
            Ok(rt) => rt,
            Err(f) => {
                let all: Vec<_> = self
                    .upstreams
                    .iter()
                    .map(|u| (u.kind, Err(f.clone())))
                    .collect();
                return stream::iter(all).boxed();
            }
        };
        self.tidied
            .call_once(|| tidy::tidy(&self.cache, &self.intake));
        let inv = Arc::new(self.inventory(devices));
        let ids = Arc::new(wanted_ids(&inv));
        let (tx, rx) = mpsc::unbounded();
        let mut tasks = Vec::new();
        for up in &self.upstreams {
            let (me, up, inv, ids, tx) = (
                self.clone(),
                up.clone(),
                inv.clone(),
                ids.clone(),
                tx.clone(),
            );
            tasks.push(rt.spawn(async move {
                let ctx = me.ctx(up.kind);
                let found = find(&up.find, &ctx, &inv, &ids).await;
                let r = match found {
                    Ok(offers) => {
                        let pairs = candidates_for(&inv, &offers);
                        if let Ok(mut map) = me.offers.lock() {
                            for (_, o) in &pairs {
                                map.insert(o.offer_id.clone(), o.clone());
                            }
                        }
                        Ok(pairs.into_iter().map(|(c, _)| c).collect())
                    }
                    Err(e) => Err(failure(up.kind, &e)),
                };
                let _ = tx.unbounded_send((up.kind, r));
            }));
        }
        drop(tx);
        struct AbortOnDrop(Vec<tokio::task::JoinHandle<()>>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                for t in &self.0 {
                    t.abort();
                }
            }
        }
        let guard = AbortOnDrop(tasks);
        rx.map(move |item| {
            let _keep = &guard;
            item
        })
        .boxed()
    }

    /// Scans `devices`, streaming individual candidates and errors as each
    /// upstream answers (including live streaming from SDIO as pack indexes
    /// verify on disk). If `progress` is given, reports SDIO pack indexing
    /// progress with `background = true` once every faster upstream has
    /// finished. Dropping the stream cancels every running task.
    pub fn scan_streaming(
        self: &Arc<Self>,
        devices: &[Device],
        progress: Option<&ScanProgressFn>,
    ) -> BoxStream<'static, Result<Candidate, Failure>> {
        let rt = match self.runtime() {
            Ok(rt) => rt,
            Err(f) => {
                let all: Vec<_> = self.upstreams.iter().map(|_| Err(f.clone())).collect();
                return stream::iter(all).boxed();
            }
        };
        self.tidied
            .call_once(|| tidy::tidy(&self.cache, &self.intake));
        let inv = Arc::new(self.inventory(devices));
        let ids = Arc::new(wanted_ids(&inv));
        let (tx, rx) = mpsc::unbounded();
        let fast_count = self
            .upstreams
            .iter()
            .filter(|u| !matches!(u.find, Find::Sdio(_)))
            .count();
        let fast_left = Arc::new(AtomicUsize::new(fast_count));
        let last_sdio_step = Arc::new(Mutex::new(None::<ScanStep>));
        let mut tasks = Vec::new();
        for up in &self.upstreams {
            let (me, up, inv, ids, tx, fast_left, last_step, progress) = (
                self.clone(),
                up.clone(),
                inv.clone(),
                ids.clone(),
                tx.clone(),
                fast_left.clone(),
                last_sdio_step.clone(),
                progress.cloned(),
            );
            tasks.push(rt.spawn(async move {
                let ctx = me.ctx(up.kind);
                match &up.find {
                    Find::Sdio(sdio) => {
                        let on_progress = progress.map(|cb| {
                            let fast_left = fast_left.clone();
                            let last_step = last_step.clone();
                            Arc::new(move |p: detent_depot::sources::sdio::IndexProgress| {
                                let step = ScanStep::IndexingPacks {
                                    done: p.done,
                                    total: p.total,
                                    bytes_done: p.bytes_done,
                                    bytes_total: p.bytes_total,
                                };
                                if let Ok(mut slot) = last_step.lock() {
                                    *slot = Some(step.clone());
                                }
                                cb(step, fast_left.load(Ordering::SeqCst) == 0);
                            }) as detent_depot::sources::sdio::IndexProgressFn
                        });
                        let (me_o, inv_o, tx_o) = (me.clone(), inv.clone(), tx.clone());
                        let on_offers: detent_depot::sources::sdio::OffersChunkFn =
                            Arc::new(move |offers| {
                                let pairs = candidates_for(&inv_o, &offers);
                                if let Ok(mut map) = me_o.offers.lock() {
                                    for (_, o) in &pairs {
                                        map.insert(o.offer_id.clone(), o.clone());
                                    }
                                }
                                for (c, _) in pairs {
                                    let _ = tx_o.unbounded_send(Ok(c));
                                }
                            });
                        match sdio
                            .offers_for_ids_streaming(&ctx, (*ids).clone(), on_progress, on_offers)
                            .await
                        {
                            Ok(report) => {
                                if let Ok(mut slot) = last_step.lock() {
                                    *slot = None;
                                }
                                if report.failed_packs > 0 {
                                    let detail = report
                                        .last_error
                                        .as_deref()
                                        .map(|e| format!(" ({e})"))
                                        .unwrap_or_default();
                                    let _ = tx.unbounded_send(Err(Failure::new(
                                        FailureKind::Network,
                                        format!(
                                            "SDIO packs: couldn't read {} driver pack indexes{detail}",
                                            report.failed_packs
                                        ),
                                        true,
                                    )));
                                }
                            }
                            Err(e) => {
                                if let Ok(mut slot) = last_step.lock() {
                                    *slot = None;
                                }
                                let _ = tx.unbounded_send(Err(failure(up.kind, &e)));
                            }
                        }
                    }
                    _ => {
                        match find(&up.find, &ctx, &inv, &ids).await {
                            Ok(offers) => {
                                let pairs = candidates_for(&inv, &offers);
                                if let Ok(mut map) = me.offers.lock() {
                                    for (_, o) in &pairs {
                                        map.insert(o.offer_id.clone(), o.clone());
                                    }
                                }
                                for (c, _) in pairs {
                                    let _ = tx.unbounded_send(Ok(c));
                                }
                            }
                            Err(e) => {
                                let _ = tx.unbounded_send(Err(failure(up.kind, &e)));
                            }
                        }
                        if fast_left.fetch_sub(1, Ordering::SeqCst) == 1
                            && let Some(cb) = &progress
                            && let Ok(slot) = last_step.lock()
                            && let Some(step) = slot.clone()
                        {
                            cb(step, true);
                        }
                    }
                }
            }));
        }
        drop(tx);
        struct AbortOnDrop(Vec<tokio::task::JoinHandle<()>>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                for t in &self.0 {
                    t.abort();
                }
            }
        }
        let guard = AbortOnDrop(tasks);
        rx.map(move |item| {
            let _keep = &guard;
            item
        })
        .boxed()
    }

    /// The offer behind `c` from the last scan.
    fn offer_of(&self, c: &Candidate) -> Result<(Arc<Upstream>, IndexedOffer), Failure> {
        let CandidateSource::Upstream { offer_id, .. } = &c.source else {
            return Err(Failure::new(
                FailureKind::Other,
                "Not a driver Detent found itself.",
                false,
            ));
        };
        let offer = self
            .offers
            .lock()
            .ok()
            .and_then(|m| m.get(offer_id.as_str()).cloned())
            .ok_or_else(|| {
                Failure::new(
                    FailureKind::Other,
                    "This driver is not in the last search. Search again.",
                    false,
                )
            })?;
        let up = self
            .upstreams
            .iter()
            .find(|u| u.kind == offer.upstream)
            .cloned()
            .ok_or_else(|| {
                Failure::new(
                    FailureKind::Other,
                    format!(
                        "{} is switched off. Search again.",
                        upstream_label(upstream_name(offer.upstream))
                    ),
                    false,
                )
            })?;
        Ok((up, offer))
    }

    /// Downloads `c`'s payload from its upstream and slices it into a
    /// bundle in the intake folder. Resolves to the bundle's SHA-256: `c`
    /// with it is what the install request names. Dropping the future
    /// stops the download (fetchers are cancel-safe). `progress` is told
    /// how far the download is.
    pub fn prepare(
        &self,
        c: &Candidate,
        progress: Progress,
    ) -> BoxFuture<'static, Result<Sha256Digest, Failure>> {
        let ready = self.offer_of(c).and_then(|(up, offer)| {
            let ctx = Ctx {
                progress,
                ..self.ctx(up.kind)
            };
            std::fs::create_dir_all(&ctx.temp_dir)
                .and_then(|()| std::fs::create_dir_all(&ctx.shelf_dir))
                .map_err(|e| Failure::new(FailureKind::Other, e.to_string(), true))?;
            Ok((self.runtime()?, up, offer, ctx))
        });
        let (rt, up, offer, ctx) = match ready {
            Ok(r) => r,
            Err(f) => return futures::future::ready(Err(f)).boxed(),
        };
        let kind = up.kind;
        let facts_lock = self.facts_lock.clone();
        let task = rt.spawn(async move {
            let bundle = up.fetcher.fetch(&ctx, &offer).await?;
            let path = bundle.path.clone();
            let work_dir = ctx.work_dir.clone();
            let offer_id = offer.offer_id.clone();
            let locator = offer.payload.locator.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(facts) = single_inf_facts(&path) {
                    let _guard = facts_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    record_facts(&work_dir, &offer_id, locator, facts);
                }
            })
            .await;
            Ok::<_, SourceError>(bundle)
        });
        struct AbortOnDrop(tokio::task::AbortHandle);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let guard = AbortOnDrop(task.abort_handle());
        async move {
            let _guard = guard;
            let bundle = task
                .await
                .map_err(|e| Failure::new(FailureKind::Other, e.to_string(), true))?
                .map_err(|e| failure(kind, &e))?;
            Sha256Digest::new(&bundle.sha256)
                .map_err(|e| Failure::new(FailureKind::Verification, e.to_string(), false))
        }
        .boxed()
    }

    /// Removes the bundle `sha` from the intake folder (after the install).
    pub fn discard(&self, sha: &Sha256Digest) {
        let _ = std::fs::remove_file(self.intake.join(format!("{}.zip", sha.as_str())));
    }
}

/// The process's [`LocalUpstreams`] for these switches and this PC: the
/// same one for a scan and the install after it (it remembers the offers
/// behind its candidates), a new one when the switches change.
#[must_use]
pub fn shared(switches: &UpstreamSwitches, target: &Target) -> Arc<LocalUpstreams> {
    type Slot = Option<(UpstreamSwitches, Target, Arc<LocalUpstreams>)>;
    static SHARED: Mutex<Slot> = Mutex::new(None);
    let mut slot = SHARED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((s, t, me)) = slot.as_ref()
        && s == switches
        && t == target
    {
        return me.clone();
    }
    let cache = default_cache_dir();
    let intake = default_intake_dir(&cache);
    let me = Arc::new(LocalUpstreams::real(
        switches,
        target.clone(),
        cache,
        intake,
    ));
    *slot = Some((*switches, target.clone(), me.clone()));
    me
}

/// Shares one [`LocalUpstreams`] as a core `Source`.
#[derive(Debug, Clone)]
pub struct SharedUpstreams(pub Arc<LocalUpstreams>);

impl Source for SharedUpstreams {
    fn kind(&self) -> SourceKind {
        SourceKind::Upstream
    }

    fn scan<'a>(&'a self, devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        self.0.scan_streaming(devices, None)
    }

    fn scan_reporting<'a>(
        &'a self,
        devices: &'a [Device],
        progress: ScanProgressFn,
    ) -> BoxStream<'a, Result<Candidate, Failure>> {
        self.0.scan_streaming(devices, Some(&progress))
    }

    fn download<'a>(
        &'a self,
        _candidate: &'a Candidate,
        _progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        // Installs go through the helper, which takes the bundle
        // `LocalUpstreams::prepare` made (see `prepare`); nothing is
        // staged here.
        futures::future::ready(Err(Failure::new(
            FailureKind::Other,
            "Drivers Detent finds itself are installed through Detent's helper.",
            false,
        )))
        .boxed()
    }

    fn verify<'a>(
        &'a self,
        _candidate: &'a Candidate,
        _staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        futures::future::ready(Err(Failure::new(
            FailureKind::Other,
            "Drivers Detent finds itself are checked by Detent's helper.",
            false,
        )))
        .boxed()
    }
}

#[cfg(test)]
mod tests;
