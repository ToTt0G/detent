//! The SDIO upstream: Snappy Driver Installer Origin's driver packs, from
//! SDIO's official `SDIO_Update` torrent.
//!
//! **Indexing** ([`Indexer::refresh`], once a day):
//!
//! 1. Fetch `SDIO_Update.torrent` conditionally ([`http::fetch_torrent`]);
//!    `304` or the same info hash means the release is unchanged.
//! 2. Parse it into a [`Catalog`]: packs with their families and versions,
//!    and each pack's index.
//! 3. Fetch every index (about 24 MB) from SDIO's web seed, piece by piece,
//!    each piece checked against the torrent's SHA-1 piece hashes
//!    ([`http::download_verified`]). Indexes already on disk are re-checked
//!    against the new torrent and kept if they still match.
//! 4. Read them without the packs ([`detent_sdio::listing`]) and turn every
//!    INF into one offer ([`offers::offer_for`]): a `replace_all` batch, so
//!    offers of packs whose version changed or whose family vanished are
//!    withdrawn. The family diff is logged and kept in `last-diff.json`.
//!
//! The first refresh after a start returns the full batch from what is on
//! disk, without asking SDIO's server again if it was asked less than a day
//! ago.
//!
//! **Fetching** ([`Fetcher::fetch`]): get the offer's pack, extract only
//! the INF's folder ([`detent_sdio::extract`]), and slice it into a bundle
//! ([`crate::bundle::write_bundle`]). The pack comes from, in order:
//!
//! 1. the depot's own copy, if it still holds the pack (it keeps each pack
//!    for its seeding window, so a batch of offers from one pack downloads
//!    it once; concurrent fetches of one pack wait for each other);
//! 2. the web seed over HTTPS, if it has the pack (it serves about a
//!    quarter of them), checked piece by piece;
//! 3. the torrent, with only that pack selected ([`swarm`]).
//!
//! Packs from either source are then seeded under the swarm's policy.

pub mod catalog;
pub mod http;
pub mod offers;
mod storage;
pub mod swarm;

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use catalog::{Catalog, CatalogDiff, CatalogPack};
use detent_depot_proto::{Inventory, Provenance, UpstreamKind};
use detent_sdio::listing::{IndexSet, list_infs};
use futures::{FutureExt, future::BoxFuture};
use http::{Http, TorrentFetch, UreqHttp, Validators};
use offers::SdioLocator;
use serde::{Deserialize, Serialize};
use swarm::{Swarm, SwarmConfig};
use tokio::sync::{Mutex as AsyncMutex, OnceCell};

use super::{TorrentStats, TorrentStatsSource};
#[cfg(feature = "server")]
use crate::config::TorrentConfig;
use crate::source::{
    Bundle, Ctx, Fetcher, IndexBatch, IndexedOffer, Indexer, Progress, SourceError,
};

/// How often SDIO's server is asked for a new torrent, at most.
const CHECK_INTERVAL: Duration = Duration::from_secs(20 * 60 * 60);
/// Per-file latency weight (in bytes) for index-download progress/ETA so many
/// tiny `.bin` files don't skew time remaining.
const INDEX_FILE_WEIGHT: u64 = 128 * 1024;
/// Stop trying more indexes in one pass after this many consecutive errors
/// (server unreachable or rate-limiting).
const MAX_CONSECUTIVE_INDEX_FAILURES: usize = 5;
/// Flush newly matched offers during streaming index sync at least this often.
const STREAM_FLUSH_EVERY_PACKS: usize = 10;
const STREAM_FLUSH_EVERY: Duration = Duration::from_secs(5);

/// How index fetches handle a partial failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexMode {
    /// Depot: commit a new release only when every available index succeeds,
    /// so a flaky download never withdraws offers.
    WhenComplete,
    /// PC: keep every verified index as it arrives and stream matching offers
    /// even if some packs fail; resume the rest on the next scan.
    AsTheyCome,
}

/// Progress of an SDIO index sync (`done` of `total` pack indexes, plus
/// weighted byte counts for ETA estimation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexProgress {
    /// Indexes verified or accounted for so far.
    pub done: usize,
    /// Total packs with indexes in the release.
    pub total: usize,
    /// Weighted bytes completed so far.
    pub bytes_done: u64,
    /// Total weighted bytes across all indexes.
    pub bytes_total: u64,
}

/// Outcome of an SDIO index sync in [`IndexMode::AsTheyCome`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Packs whose index could not be downloaded (network/error, not 404).
    pub failed_packs: usize,
    /// Last error seen when `failed_packs > 0`.
    pub last_error: Option<String>,
    /// Whether every available index in the current release is on disk.
    pub complete: bool,
}

/// Callback invoked as index downloads progress.
pub type IndexProgressFn = Arc<dyn Fn(IndexProgress) + Send + Sync>;
/// Callback invoked as matching offers are extracted from verified indexes.
pub type OffersChunkFn = Arc<dyn Fn(Vec<IndexedOffer>) + Send + Sync>;

/// The swarm settings for `depot.toml`'s `[torrent]` section.
#[cfg(feature = "server")]
#[must_use]
pub fn swarm_config(t: &TorrentConfig) -> SwarmConfig {
    SwarmConfig {
        upload_bps: u32::try_from(t.upload_limit_bytes()).unwrap_or(u32::MAX),
        peer_port: t.peer_port,
        seed_ratio: if t.seed_ratio.is_finite() && t.seed_ratio >= 0.0 {
            t.seed_ratio
        } else {
            1.0
        },
        seed_window: t.seed_window(),
        ..SwarmConfig::default()
    }
}

/// What is kept between runs (`state.json` in the work dir).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Persisted {
    validators: Validators,
    /// Unix seconds of the last complete torrent check (or 304).
    last_check: u64,
    /// Unix seconds of the last time every available index was verified.
    #[serde(default)]
    last_complete: u64,
    /// Last index sync error, cleared once complete.
    #[serde(default)]
    last_error: Option<String>,
    /// Packs whose index returned HTTP 404 in this release (`pack -> unix_secs`),
    /// so missing web-seed indexes don't force full re-checks until `CHECK_INTERVAL`.
    #[serde(default)]
    absent: HashMap<String, u64>,
}

struct Current {
    catalog: Arc<Catalog>,
    torrent: Vec<u8>,
}

#[derive(Default)]
struct State {
    current: Option<Current>,
    /// Whether this process returned a full batch yet.
    published: bool,
}

/// The SDIO upstream: indexer and fetcher.
pub struct SdioUpstream {
    config: SwarmConfig,
    /// Whether to try SDIO's web seed for packs before the torrent.
    prefer_web_seed: bool,
    /// Made on first use, with the depot's user agent.
    http: std::sync::OnceLock<Arc<dyn Http>>,
    web_seed_bytes: Arc<AtomicU64>,
    state: AsyncMutex<State>,
    /// Serialises index syncs without blocking `state` reads in `fetch_inner`.
    index_lock: AsyncMutex<()>,
    swarm: OnceCell<Arc<Swarm>>,
    /// One fetch per pack at a time.
    pack_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
}

impl std::fmt::Debug for SdioUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdioUpstream")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, SourceError> + Send + 'static,
) -> Result<T, SourceError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| SourceError::Other(e.to_string()))?
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), SourceError> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(
        ".{}-{:08x}.tmp",
        std::process::id(),
        rand::random::<u32>()
    ));
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn json<T: Serialize>(v: &T) -> Result<Vec<u8>, SourceError> {
    serde_json::to_vec_pretty(v).map_err(|e| SourceError::Other(e.to_string()))
}

impl SdioUpstream {
    /// The upstream with `depot.toml`'s `[torrent]` settings.
    #[cfg(feature = "server")]
    #[must_use]
    pub fn new(torrent: &TorrentConfig) -> Self {
        Self::with_swarm(swarm_config(torrent))
    }

    /// The upstream with these torrent settings.
    #[must_use]
    pub fn with_swarm(config: SwarmConfig) -> Self {
        Self {
            config,
            prefer_web_seed: true,
            http: std::sync::OnceLock::new(),
            web_seed_bytes: Arc::new(AtomicU64::new(0)),
            state: AsyncMutex::new(State::default()),
            index_lock: AsyncMutex::new(()),
            swarm: OnceCell::new(),
            pack_locks: Mutex::new(HashMap::new()),
        }
    }

    fn http(&self, ctx: &Ctx) -> Arc<dyn Http> {
        self.http
            .get_or_init(|| Arc::new(UreqHttp::new(&ctx.user_agent, self.web_seed_bytes.clone())))
            .clone()
    }

    async fn swarm(&self, ctx: &Ctx) -> Result<Arc<Swarm>, SourceError> {
        self.swarm
            .get_or_try_init(|| async {
                let swarm = Swarm::new(ctx.work_dir.join("packs"), self.config.clone())?;
                swarm.sweep().await?;
                // The seeding policy runs once a minute while the swarm
                // exists.
                let weak = Arc::downgrade(&swarm);
                tokio::spawn(async move {
                    let mut every = tokio::time::interval(Duration::from_secs(60));
                    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        every.tick().await;
                        let Some(swarm) = weak.upgrade() else { break };
                        if let Err(e) = swarm.tick().await {
                            tracing::warn!("SDIO: seeding policy: {e}");
                        }
                    }
                });
                Ok::<_, SourceError>(swarm)
            })
            .await
            .cloned()
    }

    /// Bytes this process fetched from SDIO's web seed (indexes and packs).
    #[must_use]
    pub fn web_seed_bytes(&self) -> u64 {
        self.web_seed_bytes.load(Ordering::Relaxed)
    }

    /// `(fetched, uploaded)` bytes over BitTorrent by this process.
    #[must_use]
    pub fn torrent_transferred(&self) -> (u64, u64) {
        self.swarm.get().map_or((0, 0), |s| s.transferred())
    }

    /// The catalog of the current release, once one is loaded.
    pub async fn catalog(&self) -> Option<Arc<Catalog>> {
        self.state
            .lock()
            .await
            .current
            .as_ref()
            .map(|c| c.catalog.clone())
    }

    async fn refresh_inner(&self, ctx: &Ctx) -> Result<IndexBatch, SourceError> {
        let _idx = self.index_lock.lock().await;
        self.sync_with(ctx, IndexMode::WhenComplete, None, None, None)
            .await?;
        let state = self.state.lock().await;
        let Some(current) = state.current.as_ref() else {
            return Ok(IndexBatch::default());
        };
        if state.published {
            return Ok(IndexBatch::default());
        }
        let catalog = current.catalog.clone();
        drop(state);
        let work = ctx.work_dir.clone();
        let offers =
            blocking(move || Ok(offers_from_disk(&work.join("indexes"), &catalog, None))).await?;
        self.state.lock().await.published = true;
        Ok(IndexBatch {
            offers,
            replace_all: true,
        })
    }

    /// The offers of the current release that list one of `ids`
    /// (normalised upper case), after bringing the release up to date as
    /// [`Indexer::refresh`] does (the torrent at most every
    /// [`CHECK_INTERVAL`], conditionally; indexes only when it changed).
    /// Indexes are read one pack at a time, so memory holds one index and
    /// the matching offers, never the whole release: this is how a PC
    /// without a depot searches SDIO's packs.
    ///
    /// # Errors
    /// SDIO could not be reached and nothing is on disk yet, or the disk
    /// failed.
    pub async fn offers_for_ids(
        &self,
        ctx: &Ctx,
        ids: HashSet<String>,
    ) -> Result<Vec<IndexedOffer>, SourceError> {
        let collected = Arc::new(Mutex::new(Vec::<IndexedOffer>::new()));
        let out = collected.clone();
        let on_offers: OffersChunkFn = Arc::new(move |mut batch| {
            out.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .append(&mut batch);
        });
        let _report = self
            .offers_for_ids_streaming(ctx, ids, None, on_offers)
            .await?;
        let mut offers = std::mem::take(
            &mut *collected
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let mut seen = HashSet::new();
        offers.retain(|o| seen.insert(o.offer_id.clone()));
        Ok(offers)
    }

    /// Like [`SdioUpstream::offers_for_ids`], but streams matching offers
    /// through `on_offers` as pack indexes are verified on disk and reports
    /// download progress through `on_progress`. Keeps verified indexes on
    /// disk across partial failures so the next scan resumes cleanly.
    ///
    /// # Errors
    /// SDIO could not be reached and no usable indexes are on disk, or the
    /// disk failed.
    pub async fn offers_for_ids_streaming(
        &self,
        ctx: &Ctx,
        ids: HashSet<String>,
        on_progress: Option<IndexProgressFn>,
        on_offers: OffersChunkFn,
    ) -> Result<SyncReport, SourceError> {
        let _idx = self.index_lock.lock().await;
        self.sync_with(
            ctx,
            IndexMode::AsTheyCome,
            on_progress,
            Some(Arc::new(ids)),
            Some(on_offers),
        )
        .await
    }

    /// Brings the release on disk and in `state` up to date (see the
    /// module docs, steps 1–3). Caller must hold `self.index_lock`.
    async fn sync_with(
        &self,
        ctx: &Ctx,
        mode: IndexMode,
        on_progress: Option<IndexProgressFn>,
        only_ids: Option<Arc<HashSet<String>>>,
        on_offers: Option<OffersChunkFn>,
    ) -> Result<SyncReport, SourceError> {
        let work = ctx.work_dir.clone();
        fs::create_dir_all(work.join("indexes"))?;
        let mut persisted: Persisted = fs::read(work.join("state.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();

        // What the last run left (brief state lock).
        let current = {
            let mut state = self.state.lock().await;
            if state.current.is_none()
                && let (Ok(torrent), Ok(cat)) = (
                    fs::read(work.join("SDIO_Update.torrent")),
                    fs::read(work.join("catalog.json")),
                )
                && let Ok(catalog) = serde_json::from_slice::<Catalog>(&cat)
            {
                state.current = Some(Current {
                    catalog: Arc::new(catalog),
                    torrent,
                });
            }
            state
                .current
                .as_ref()
                .map(|c| (c.catalog.clone(), c.torrent.clone()))
        };

        let emit_from_disk = |catalog: Arc<Catalog>,
                              work: PathBuf,
                              only_ids: Option<Arc<HashSet<String>>>,
                              on_offers: Option<OffersChunkFn>| async move {
            if let Some(cb) = on_offers {
                let offers = blocking(move || {
                    Ok(offers_from_disk(
                        &work.join("indexes"),
                        &catalog,
                        only_ids.as_deref(),
                    ))
                })
                .await?;
                if !offers.is_empty() {
                    cb(offers);
                }
            }
            Ok::<_, SourceError>(())
        };

        let check_now = now();
        // A run that stopped between fetching a release's indexes and
        // recording the release leaves indexes missing: fetch it again.
        // Packs recorded in `absent` (404 on web seed within CHECK_INTERVAL)
        // count as accounted for so they don't trigger endless re-checks.
        let complete = current.as_ref().is_some_and(|(c, _)| {
            c.packs.values().all(|p| {
                p.index.is_none()
                    || work.join("indexes").join(p.index_name()).is_file()
                    || persisted
                        .absent
                        .get(&p.name)
                        .is_some_and(|&t| check_now.saturating_sub(t) < CHECK_INTERVAL.as_secs())
            })
        });
        let due =
            !complete || check_now.saturating_sub(persisted.last_check) >= CHECK_INTERVAL.as_secs();

        let cancel = Arc::new(AtomicBool::new(false));
        let _stop = StopOnDrop(cancel.clone());

        let mut new_release = None;
        if due {
            let http = self.http(ctx);
            let validators = if complete {
                persisted.validators.clone()
            } else {
                Validators::default()
            };
            let c_flag = cancel.clone();
            let fetched = match blocking(move || {
                http::fetch_torrent_cancelable(http.as_ref(), &validators, &c_flag)
            })
            .await
            {
                Ok(f) => f,
                Err(e) => {
                    // On a PC with cached indexes already on disk, emit them
                    // and surface a partial warning rather than throwing away
                    // working cached data.
                    if mode == IndexMode::AsTheyCome
                        && let Some((cat, _)) = current.as_ref()
                    {
                        emit_from_disk(cat.clone(), work.clone(), only_ids, on_offers).await?;
                        return Ok(SyncReport {
                            failed_packs: 1,
                            last_error: Some(e.to_string()),
                            complete: false,
                        });
                    }
                    return Err(e);
                }
            };
            match fetched {
                TorrentFetch::NotModified => {
                    persisted.last_check = now();
                    persisted.last_error = None;
                    write_atomic(&work.join("state.json"), &json(&persisted)?)?;
                }
                TorrentFetch::Fetched { bytes, validators } => {
                    let parsed = {
                        let b = bytes.clone();
                        blocking(move || Catalog::parse(&b)).await?
                    };
                    let same = complete
                        && current
                            .as_ref()
                            .is_some_and(|(c, _)| c.info_hash == parsed.info_hash);
                    if same {
                        persisted.last_check = now();
                        persisted.validators = validators;
                        persisted.last_error = None;
                        write_atomic(&work.join("state.json"), &json(&persisted)?)?;
                    } else {
                        new_release = Some((parsed, bytes, validators));
                    }
                }
            }
        }

        let mut report = SyncReport {
            failed_packs: 0,
            last_error: None,
            complete: true,
        };

        if let Some((parsed, torrent, validators)) = new_release {
            let old = current.as_ref().map(|(c, _)| c.clone());
            let changed = old.as_ref().is_none_or(|o| o.info_hash != parsed.info_hash);
            if changed {
                persisted.absent.clear();
            }
            let catalog = Arc::new(parsed);
            // In PC streaming mode, publish the catalog right away so offers
            // streamed from verified indexes can be installed immediately even
            // while remaining indexes download or if a later index fails.
            if mode == IndexMode::AsTheyCome {
                write_atomic(&work.join("SDIO_Update.torrent"), &torrent)?;
                write_atomic(&work.join("catalog.json"), &json(catalog.as_ref())?)?;
                let mut state = self.state.lock().await;
                state.current = Some(Current {
                    catalog: catalog.clone(),
                    torrent: torrent.clone(),
                });
                state.published = false;
            }
            let outcome = self
                .fetch_indexes(
                    self.http(ctx),
                    &work,
                    &catalog,
                    persisted.absent.clone(),
                    cancel.clone(),
                    on_progress,
                    only_ids,
                    on_offers,
                )
                .await?;
            persisted.absent = outcome.absent;

            if outcome.failed_packs == 0 {
                let diff = CatalogDiff::between(old.as_deref(), &catalog);
                tracing::info!(
                    info_hash = %catalog.info_hash,
                    packs = catalog.packs.len(),
                    unchanged = diff.unchanged.len(),
                    updated = diff.updated.len(),
                    added = diff.added.len(),
                    removed = diff.removed.len(),
                    "SDIO: new release"
                );
                if mode == IndexMode::WhenComplete {
                    write_atomic(&work.join("SDIO_Update.torrent"), &torrent)?;
                    write_atomic(&work.join("catalog.json"), &json(catalog.as_ref())?)?;
                }
                write_atomic(&work.join("last-diff.json"), &json(&diff)?)?;
                let ts = now();
                persisted.validators = validators;
                persisted.last_check = ts;
                persisted.last_complete = ts;
                persisted.last_error = None;
                write_atomic(&work.join("state.json"), &json(&persisted)?)?;
                let mut state = self.state.lock().await;
                state.current = Some(Current { catalog, torrent });
                state.published = false;
            } else {
                // Leave `last_check` and `validators` unchanged so the next
                // scan resumes the missing indexes.
                persisted.last_error = outcome.last_error.clone();
                write_atomic(&work.join("state.json"), &json(&persisted)?)?;
                let err_msg = outcome.last_error.clone().unwrap_or_else(|| {
                    format!("{} driver pack indexes failed", outcome.failed_packs)
                });
                if mode == IndexMode::WhenComplete || outcome.usable_packs == 0 {
                    return Err(SourceError::Network(err_msg));
                }
                report = SyncReport {
                    failed_packs: outcome.failed_packs,
                    last_error: outcome.last_error,
                    complete: false,
                };
            }
        } else if let Some((cat, _)) = current.as_ref() {
            emit_from_disk(cat.clone(), work.clone(), only_ids, on_offers).await?;
        }

        let active = {
            let state = self.state.lock().await;
            state
                .current
                .as_ref()
                .map(|c| (c.catalog.clone(), c.torrent.clone()))
        };
        let Some((catalog, torrent)) = active else {
            return Ok(report);
        };
        // Held packs follow the current release (a new one drops packs it
        // no longer has). Only if a swarm exists or packs are on disk.
        if self.swarm.initialized() || work.join("packs").join("swarm.json").is_file() {
            let swarm = self.swarm(ctx).await?;
            swarm.resume(torrent, &catalog).await?;
        }
        Ok(report)
    }

    /// Downloads and verifies every missing index of `catalog` into
    /// `indexes/`. Keeps verified files on disk across partial failures, runs
    /// a second pass for transient failures, stops early after
    /// [`MAX_CONSECUTIVE_INDEX_FAILURES`], records 404s in `absent`, and
    /// streams matching offers through `on_offers` as packs arrive.
    #[allow(clippy::too_many_arguments, reason = "internal sync worker")]
    async fn fetch_indexes(
        &self,
        http: Arc<dyn Http>,
        work: &Path,
        catalog: &Arc<Catalog>,
        mut absent: HashMap<String, u64>,
        cancel: Arc<AtomicBool>,
        on_progress: Option<IndexProgressFn>,
        only_ids: Option<Arc<HashSet<String>>>,
        on_offers: Option<OffersChunkFn>,
    ) -> Result<FetchIndexesOutcome, SourceError> {
        let catalog = catalog.clone();
        let dir = work.join("indexes");
        blocking(move || {
            let check_now = now();
            let mut wanted = HashSet::new();
            let mut missing_in_torrent = Vec::new();
            let mut packs: Vec<&CatalogPack> = catalog.packs.values().collect();
            packs.sort_by(|a, b| a.name.cmp(&b.name));

            let mut indexed: Vec<(&CatalogPack, &catalog::TorrentFile)> = Vec::new();
            let mut bytes_total: u64 = 0;
            for pack in packs {
                let Some(file) = &pack.index else {
                    missing_in_torrent.push(pack.name.clone());
                    continue;
                };
                wanted.insert(pack.index_name());
                bytes_total = bytes_total
                    .saturating_add(file.len)
                    .saturating_add(INDEX_FILE_WEIGHT);
                indexed.push((pack, file));
            }
            let total = indexed.len();
            let mut done = 0usize;
            let mut bytes_done: u64 = 0;
            let mut usable_packs = 0usize;
            let mut todo: Vec<(&CatalogPack, &catalog::TorrentFile)> = Vec::new();
            let mut seen_offers = HashSet::<String>::new();
            let mut cached_offers = Vec::<IndexedOffer>::new();

            // Pass 0: verify indexes already on disk and count recently-absent 404s.
            for (pack, file) in indexed {
                if cancel.load(Ordering::Relaxed) {
                    return Err(SourceError::Other("cancelled".into()));
                }
                let path = dir.join(pack.index_name());
                if let Ok(bytes) = fs::read(&path)
                    && catalog.verify_file(file, &bytes).is_ok()
                {
                    done += 1;
                    usable_packs += 1;
                    bytes_done = bytes_done
                        .saturating_add(file.len)
                        .saturating_add(INDEX_FILE_WEIGHT);
                    if on_offers.is_some() {
                        collect_pack_offers(
                            &dir,
                            pack,
                            &catalog,
                            only_ids.as_deref(),
                            &mut seen_offers,
                            &mut cached_offers,
                        );
                    }
                    continue;
                }
                if absent
                    .get(&pack.name)
                    .is_some_and(|&t| check_now.saturating_sub(t) < CHECK_INTERVAL.as_secs())
                {
                    done += 1;
                    bytes_done = bytes_done
                        .saturating_add(file.len)
                        .saturating_add(INDEX_FILE_WEIGHT);
                    continue;
                }
                todo.push((pack, file));
            }

            // Flush matches from already-cached indexes right away.
            if let Some(cb) = &on_offers
                && !cached_offers.is_empty()
            {
                cb(std::mem::take(&mut cached_offers));
            }

            let emit_progress = |done: usize, bytes_done: u64| {
                if let Some(cb) = &on_progress {
                    cb(IndexProgress {
                        done,
                        total,
                        bytes_done: bytes_done.min(bytes_total),
                        bytes_total,
                    });
                }
            };
            if !todo.is_empty() {
                emit_progress(done, bytes_done);
            }

            let mut pending_offers = Vec::<IndexedOffer>::new();
            let mut since_flush = 0usize;
            let mut last_flush = Instant::now();
            let mut failed_pass1: Vec<(&CatalogPack, &catalog::TorrentFile)> = Vec::new();
            let mut consecutive_failures = 0usize;
            let mut aborted_early = false;
            let mut unattempted = 0usize;
            let mut last_error: Option<String> = None;

            let mut download_one = |pack: &CatalogPack,
                                    file: &catalog::TorrentFile,
                                    done: &mut usize,
                                    bytes_done: &mut u64,
                                    usable_packs: &mut usize,
                                    absent: &mut HashMap<String, u64>,
                                    pending_offers: &mut Vec<IndexedOffer>,
                                    since_flush: &mut usize,
                                    last_flush: &mut Instant|
             -> Result<DownloadStep, SourceError> {
                let path = dir.join(pack.index_name());
                let base_bytes = *bytes_done;
                let cur_done = *done;
                let progress_cb = on_progress.clone();
                let last_tick = Arc::new(Mutex::new(Instant::now() - Duration::from_secs(1)));
                let file_progress = Progress::new(move |dl_done, _dl_total| {
                    if let Some(cb) = &progress_cb {
                        let mut t = last_tick
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if t.elapsed() >= Duration::from_millis(200) {
                            *t = Instant::now();
                            cb(IndexProgress {
                                done: cur_done,
                                total,
                                bytes_done: base_bytes.saturating_add(dl_done).min(bytes_total),
                                bytes_total,
                            });
                        }
                    }
                });
                match http::download_verified(
                    http.as_ref(),
                    &catalog,
                    &pack.index_torrent_path(),
                    file,
                    &path,
                    &cancel,
                    &file_progress,
                ) {
                    Ok(()) => {
                        absent.remove(&pack.name);
                        *done += 1;
                        *usable_packs += 1;
                        *bytes_done = (*bytes_done)
                            .saturating_add(file.len)
                            .saturating_add(INDEX_FILE_WEIGHT);
                        emit_progress(*done, *bytes_done);
                        if let Some(cb) = &on_offers {
                            collect_pack_offers(
                                &dir,
                                pack,
                                &catalog,
                                only_ids.as_deref(),
                                &mut seen_offers,
                                pending_offers,
                            );
                            *since_flush += 1;
                            if !pending_offers.is_empty()
                                && (*since_flush >= STREAM_FLUSH_EVERY_PACKS
                                    || last_flush.elapsed() >= STREAM_FLUSH_EVERY)
                            {
                                cb(std::mem::take(pending_offers));
                                *since_flush = 0;
                                *last_flush = Instant::now();
                            }
                        }
                        Ok(DownloadStep::Ok)
                    }
                    Err(SourceError::Network(e)) if e.contains("HTTP 404") => {
                        absent.insert(pack.name.clone(), now());
                        *done += 1;
                        *bytes_done = (*bytes_done)
                            .saturating_add(file.len)
                            .saturating_add(INDEX_FILE_WEIGHT);
                        emit_progress(*done, *bytes_done);
                        Ok(DownloadStep::NotFound)
                    }
                    Err(SourceError::Other(e)) if e == "cancelled" => Err(SourceError::Other(e)),
                    Err(e) => Ok(DownloadStep::Failed(e.to_string())),
                }
            };

            // Pass 1: independent per-file downloads.
            for (idx, (pack, file)) in todo.iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    return Err(SourceError::Other("cancelled".into()));
                }
                if consecutive_failures >= MAX_CONSECUTIVE_INDEX_FAILURES {
                    aborted_early = true;
                    unattempted = todo.len() - idx;
                    tracing::warn!(
                        consecutive_failures,
                        unattempted,
                        "SDIO: stopping index pass early after consecutive errors"
                    );
                    break;
                }
                match download_one(
                    pack,
                    file,
                    &mut done,
                    &mut bytes_done,
                    &mut usable_packs,
                    &mut absent,
                    &mut pending_offers,
                    &mut since_flush,
                    &mut last_flush,
                )? {
                    DownloadStep::Ok | DownloadStep::NotFound => {
                        consecutive_failures = 0;
                    }
                    DownloadStep::Failed(msg) => {
                        consecutive_failures += 1;
                        last_error = Some(msg);
                        failed_pass1.push((pack, file));
                    }
                }
            }

            // Pass 2: retry transient per-file failures once if we didn't abort early.
            let mut still_failed = unattempted;
            if !aborted_early && !failed_pass1.is_empty() {
                let pause = Duration::from_millis(if cfg!(test) { 1 } else { 1500 });
                if !http::sleep_cancelable(pause, &cancel) {
                    return Err(SourceError::Other("cancelled".into()));
                }
                consecutive_failures = 0;
                for (idx, (pack, file)) in failed_pass1.iter().enumerate() {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(SourceError::Other("cancelled".into()));
                    }
                    if consecutive_failures >= MAX_CONSECUTIVE_INDEX_FAILURES {
                        still_failed += failed_pass1.len() - idx;
                        break;
                    }
                    match download_one(
                        pack,
                        file,
                        &mut done,
                        &mut bytes_done,
                        &mut usable_packs,
                        &mut absent,
                        &mut pending_offers,
                        &mut since_flush,
                        &mut last_flush,
                    )? {
                        DownloadStep::Ok | DownloadStep::NotFound => {
                            consecutive_failures = 0;
                        }
                        DownloadStep::Failed(msg) => {
                            consecutive_failures += 1;
                            last_error = Some(msg);
                            still_failed += 1;
                        }
                    }
                }
            } else {
                still_failed += failed_pass1.len();
            }

            if let Some(cb) = &on_offers
                && !pending_offers.is_empty()
            {
                cb(std::mem::take(&mut pending_offers));
            }
            if !missing_in_torrent.is_empty() {
                tracing::warn!(
                    ?missing_in_torrent,
                    "SDIO: packs without an index; they get no offers"
                );
            }
            // Only remove stale index files once the new release is complete.
            if still_failed == 0 {
                for e in fs::read_dir(&dir)?.filter_map(Result::ok) {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if !wanted.contains(&name) {
                        let _ = fs::remove_file(e.path());
                    }
                }
            }
            Ok(FetchIndexesOutcome {
                absent,
                failed_packs: still_failed,
                last_error,
                usable_packs,
            })
        })
        .await
    }

    fn pack_lock(&self, pack: &str) -> Arc<AsyncMutex<()>> {
        self.pack_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(pack.to_owned())
            .or_default()
            .clone()
    }

    async fn fetch_inner(&self, ctx: &Ctx, offer: &IndexedOffer) -> Result<Bundle, SourceError> {
        if offer.upstream != UpstreamKind::Sdio {
            return Err(SourceError::Other("not an SDIO offer".into()));
        }
        let loc: SdioLocator = serde_json::from_value(offer.payload.locator.clone())
            .map_err(|e| SourceError::BadData(format!("SDIO locator: {e}")))?;
        let (catalog, torrent, pack) = {
            let state = self.state.lock().await;
            let current = state
                .current
                .as_ref()
                .ok_or_else(|| SourceError::Other("no SDIO release loaded yet".into()))?;
            let pack = current
                .catalog
                .packs
                .get(&loc.pack)
                .cloned()
                .ok_or_else(|| {
                    SourceError::BadData(format!("{} is no longer in SDIO's torrent", loc.pack))
                })?;
            (current.catalog.clone(), current.torrent.clone(), pack)
        };
        let swarm = self.swarm(ctx).await?;
        // The swarm follows the current release (a no-op once it does).
        swarm.resume(torrent, &catalog).await?;
        let lock = self.pack_lock(&pack.name);
        let guard = lock.lock().await;
        let (pack_path, lease) = self
            .get_pack(self.http(ctx), &swarm, &catalog, &pack, &ctx.progress)
            .await?;
        drop(guard);

        let temp = ctx.temp_dir.join(format!(
            "sdio-{}-{:x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let shelf = ctx.shelf_dir.clone();
        let offer_id = offer.offer_id.clone();
        let provenance = Provenance {
            source: format!(
                "SDIO_Update torrent {}: drivers/{}",
                catalog.info_hash, pack.name
            ),
            upstream_sha256: None,
            fetched_at: time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
        };
        let result = blocking(move || {
            let r = slice(&pack_path, &loc, &temp, &shelf, &offer_id, provenance);
            let _ = fs::remove_dir_all(&temp);
            r
        })
        .await;
        drop(lease);
        if !self.config.seeds() {
            // Not a seeder (a PC): the pack goes once nothing uses it.
            if let Err(e) = swarm.tick().await {
                tracing::warn!("SDIO: removing a used pack: {e}");
            }
        }
        result
    }

    /// The pack on disk, with a lease that keeps it there.
    async fn get_pack(
        &self,
        http: Arc<dyn Http>,
        swarm: &Arc<Swarm>,
        catalog: &Arc<Catalog>,
        pack: &CatalogPack,
        progress: &Progress,
    ) -> Result<(PathBuf, swarm::Lease), SourceError> {
        if let Some(held) = swarm.complete_pack(&pack.name).await {
            return Ok(held);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        if self.prefer_web_seed {
            let h = http.clone();
            let path = pack.torrent_path();
            let on_web_seed = blocking(move || http::web_seed_has(h.as_ref(), &path)).await;
            if matches!(on_web_seed, Ok(true)) {
                let catalog = catalog.clone();
                let p = pack.clone();
                let dest = swarm.pack_path(&pack.name);
                let c = cancel.clone();
                let told = progress.clone();
                // Stops the download if this future is dropped.
                let _stop = StopOnDrop(cancel.clone());
                let got = blocking(move || {
                    http::download_verified(
                        http.as_ref(),
                        &catalog,
                        &p.torrent_path(),
                        &p.file,
                        &dest,
                        &c,
                        &told,
                    )
                })
                .await;
                match got {
                    Ok(()) => {
                        let lease = swarm.adopt(pack).await?;
                        return Ok((swarm.pack_path(&pack.name), lease));
                    }
                    Err(e) => {
                        tracing::warn!(pack = %pack.name, "SDIO: web seed failed ({e}); using the torrent");
                    }
                }
            }
        }
        let _stop = StopOnDrop(cancel.clone());
        swarm.download(pack, &cancel, progress).await
    }
}

/// Sets the flag when dropped (a cancelled fetch).
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

enum DownloadStep {
    Ok,
    NotFound,
    Failed(String),
}

struct FetchIndexesOutcome {
    absent: HashMap<String, u64>,
    failed_packs: usize,
    last_error: Option<String>,
    usable_packs: usize,
}

/// Loads one pack's index from `index_dir` and pushes matching offers into
/// `out`, deduplicating by `offer_id` via `seen`.
fn collect_pack_offers(
    index_dir: &Path,
    pack: &CatalogPack,
    catalog: &Catalog,
    only: Option<&HashSet<String>>,
    seen: &mut HashSet<String>,
    out: &mut Vec<IndexedOffer>,
) {
    let set = IndexSet::load(index_dir, std::slice::from_ref(&pack.name));
    for p in &set.problems {
        tracing::warn!("SDIO: {p}");
    }
    for indexed in &set.packs {
        for inf in list_infs(&indexed.index) {
            if let Some(o) = offers::offer_for(pack, &catalog.info_hash, &inf)
                && only.is_none_or(|ids| o.hardware_ids.iter().any(|h| ids.contains(h.as_str())))
                && seen.insert(o.offer_id.clone())
            {
                out.push(o);
            }
        }
    }
}

/// Offers for every pack in `catalog` whose index is in `index_dir`; with
/// `only`, just those listing one of those ids. Each pack's index is
/// loaded, read and dropped in turn.
fn offers_from_disk(
    index_dir: &Path,
    catalog: &Catalog,
    only: Option<&HashSet<String>>,
) -> Vec<IndexedOffer> {
    let mut offers = Vec::new();
    let mut seen = HashSet::new();
    for pack in catalog.packs.values() {
        collect_pack_offers(index_dir, pack, catalog, only, &mut seen, &mut offers);
    }
    offers
}

/// Extracts the offer's folder from the pack into `temp` and writes the
/// bundle.
fn slice(
    pack: &Path,
    loc: &SdioLocator,
    temp: &Path,
    shelf: &Path,
    offer_id: &str,
    provenance: Provenance,
) -> Result<Bundle, SourceError> {
    fs::create_dir_all(temp.parent().unwrap_or(temp))?;
    let cancel = AtomicBool::new(false);
    let extracted =
        detent_sdio::extract::extract_folder(pack, &loc.folder, temp, &|_, _| {}, &cancel)
            .map_err(|e| SourceError::BadData(e.to_string()))?;
    let want = format!("{}{}", loc.folder, loc.inf)
        .replace('/', "\\")
        .to_ascii_lowercase();
    let inf = extracted
        .files
        .iter()
        .find(|f| f.to_string_lossy().replace('/', "\\").to_ascii_lowercase() == want)
        .ok_or_else(|| SourceError::BadData(format!("{} is not in the pack", loc.inf)))?;
    crate::bundle::write_bundle(
        shelf,
        &temp.join(inf),
        offer_id,
        UpstreamKind::Sdio,
        provenance,
    )
}

impl Indexer for SdioUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Sdio
    }

    fn refresh<'a>(&'a self, ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        self.refresh_inner(ctx).boxed()
    }

    fn for_inventory<'a>(
        &'a self,
        _ctx: &'a Ctx,
        _inventory: &'a Inventory,
    ) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        // The whole index comes from `refresh`; nothing to look up per PC.
        async { Ok(IndexBatch::default()) }.boxed()
    }
}

impl Fetcher for SdioUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Sdio
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        self.fetch_inner(ctx, offer).boxed()
    }
}

impl TorrentStatsSource for SdioUpstream {
    fn torrent_stats(&self) -> TorrentStats {
        self.swarm
            .get()
            .map_or_else(TorrentStats::default, |s| s.stats())
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, io::Read};

    use super::*;
    use crate::sources::sdio::{
        catalog::{TORRENT_NAME, tests::make_torrent},
        http::tests::FakeHttp,
    };

    /// SDIO's real index of `DP_APO_SDIO02_26123.7z` (one INF, two hardware
    /// ids), from `crates/sdio/tests/fixtures/index`.
    const INDEX: &[u8] =
        include_bytes!("../../../sdio/tests/fixtures/index/DP_APO_SDIO02_26123.bin");
    const FOLDER: &str = "steelseries/10x64/ApoComponent_Install_3.10.0.0/";
    const INF: &str = "[Version]\r\n\
        Signature=\"$WINDOWS NT$\"\r\n\
        Class=AudioProcessingObject\r\n\
        ClassGuid={5989fce8-9cd0-467d-8a6a-5419e31529d4}\r\n\
        Provider=%P%\r\n\
        CatalogFile=Sonar.APO.cat\r\n\
        DriverVer=01/01/2025,3.10.0.0\r\n\
        [SourceDisksNames]\r\n1=%Disk%\r\n\
        [SourceDisksFiles]\r\nSonarApo.dll=1\r\n\
        [DestinationDirs]\r\nFiles=13\r\n\
        [Manufacturer]\r\n%P%=apocomponents,NTamd64.10.0...17763\r\n\
        [apocomponents.NTamd64.10.0...17763]\r\n\
        %D%=ApoComponent_Install,SWC\\VEN_SSGG&AID_0001,SWC\\VEN_SSGG&AID_FFFE\r\n\
        [ApoComponent_Install]\r\nCopyFiles=Files\r\n\
        [Files]\r\nSonarApo.dll\r\n\
        [Strings]\r\nP=\"SteelSeries ApS\"\r\nD=\"Sonar APO\"\r\nDisk=\"Disk\"\r\n";

    /// A pack holding the INF's folder, plus files that must not end up in
    /// the bundle.
    fn pack(dir: &Path) -> Vec<u8> {
        use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
        let path = dir.join("pack.7z");
        let mut w = ArchiveWriter::create(&path).unwrap();
        for (name, data) in [
            (format!("{FOLDER}Sonar.Apo.inf"), INF.as_bytes()),
            (format!("{FOLDER}Sonar.APO.cat"), &b"catalog"[..]),
            (format!("{FOLDER}SonarApo.dll"), &b"MZ dll"[..]),
            (format!("{FOLDER}readme.txt"), &b"not referenced"[..]),
            ("other/x.inf".to_owned(), &b"[Version]"[..]),
        ] {
            w.push_archive_entry(ArchiveEntry::new_file(&name), Some(data))
                .unwrap();
        }
        w.finish().unwrap();
        let bytes = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        bytes
    }

    fn upstream(http: &Arc<FakeHttp>) -> SdioUpstream {
        let up = SdioUpstream::with_swarm(SwarmConfig {
            upload_bps: 0,
            ..SwarmConfig::default()
        });
        let dyn_http: Arc<dyn Http> = http.clone();
        up.http.set(dyn_http).ok().unwrap();
        up
    }

    fn release(pack_name: &str, pack: &[u8], etag: &str) -> Arc<FakeHttp> {
        let stem = pack_name.strip_suffix(".7z").unwrap();
        let (p, i) = (
            format!("drivers/{pack_name}"),
            format!("indexes/SDIO/{stem}.bin"),
        );
        let torrent = make_torrent(TORRENT_NAME, &[(&p, pack), (&i, INDEX)]);
        Arc::new(FakeHttp {
            files: [(p, pack.to_vec()), (i, INDEX.to_vec())].into(),
            torrent: Some((torrent, etag.into())),
            ..FakeHttp::default()
        })
    }

    fn zip_names(path: &Path) -> BTreeSet<String> {
        let mut z = zip::ZipArchive::new(fs::File::open(path).unwrap()).unwrap();
        (0..z.len())
            .map(|i| z.by_index(i).unwrap().name().unwrap().into_owned())
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refresh_fetch_and_a_new_release() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx {
            work_dir: dir.path().join("upstreams/sdio"),
            shelf_dir: dir.path().join("shelf"),
            temp_dir: dir.path().join("tmp"),
            user_agent: "test".into(),
            progress: crate::source::Progress::default(),
        };
        fs::create_dir_all(&ctx.shelf_dir).unwrap();
        let pack = pack(dir.path());

        let http = release("DP_APO_SDIO02_26123.7z", &pack, "\"1\"");
        let up = upstream(&http);
        let batch = up.refresh(&ctx).await.unwrap();
        assert!(batch.replace_all);
        assert_eq!(batch.offers.len(), 1);
        let offer = &batch.offers[0];
        assert_eq!(
            offer.offer_id,
            "sdio:DP_APO_SDIO02_26123.7z/steelseries/10x64/ApoComponent_Install_3.10.0.0/Sonar.Apo.inf"
        );
        assert_eq!(offer.hardware_ids.len(), 2);
        assert_eq!(offer.os[0].arch, "amd64");
        assert_eq!(offer.os[0].min_build, 17763);
        // Nothing new: an empty merge batch, and no second request.
        let again = up.refresh(&ctx).await.unwrap();
        assert!(again.offers.is_empty() && !again.replace_all);

        let bundle = up.fetch(&ctx, offer).await.unwrap();
        assert_eq!(
            zip_names(&bundle.path),
            [
                "Sonar.APO.cat",
                "Sonar.Apo.inf",
                "SonarApo.dll",
                "detent-bundle.json"
            ]
            .map(String::from)
            .into()
        );
        let mut manifest = String::new();
        zip::ZipArchive::new(fs::File::open(&bundle.path).unwrap())
            .unwrap()
            .by_name("detent-bundle.json")
            .unwrap()
            .read_to_string(&mut manifest)
            .unwrap();
        assert!(manifest.contains(&offer.offer_id), "{manifest}");
        // A second fetch reuses the held pack: one pack download in all.
        up.fetch(&ctx, offer).await.unwrap();
        let pack_gets = http
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("GET") && l.contains("/drivers/"))
            .count();
        assert_eq!(pack_gets, 1);
        assert!(fs::read_dir(&ctx.temp_dir).unwrap().next().is_none());
        let held = ctx.work_dir.join("packs/DP_APO_SDIO02_26123.7z");
        assert!(held.is_file());

        // The next release bumps the pack: a new replace_all batch with the
        // new offer id, and the old pack leaves the disk.
        let mut state: Persisted =
            serde_json::from_slice(&fs::read(ctx.work_dir.join("state.json")).unwrap()).unwrap();
        state.last_check = 0;
        fs::write(ctx.work_dir.join("state.json"), json(&state).unwrap()).unwrap();
        let up = upstream(&release("DP_APO_SDIO02_26124.7z", &pack, "\"2\""));
        let batch = up.refresh(&ctx).await.unwrap();
        assert!(batch.replace_all);
        assert!(
            batch.offers[0]
                .offer_id
                .starts_with("sdio:DP_APO_SDIO02_26124.7z/")
        );
        let diff: CatalogDiff =
            serde_json::from_slice(&fs::read(ctx.work_dir.join("last-diff.json")).unwrap())
                .unwrap();
        assert_eq!(
            diff.updated,
            [(
                "DP_APO_SDIO02_26123.7z".to_owned(),
                "DP_APO_SDIO02_26124.7z".to_owned()
            )]
        );
        assert!(!held.exists());
        let indexes: Vec<_> = fs::read_dir(ctx.work_dir.join("indexes"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(indexes, ["DP_APO_SDIO02_26124.bin"]);
        // An offer of the old release is withdrawn.
        assert!(matches!(
            up.fetch(&ctx, offer).await,
            Err(SourceError::BadData(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn partial_index_failure_resumes_on_next_scan_and_404_marks_absent() {
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx {
            work_dir: dir.path().join("upstreams/sdio"),
            shelf_dir: dir.path().join("shelf"),
            temp_dir: dir.path().join("tmp"),
            user_agent: "test".into(),
            progress: Progress::default(),
        };
        let pack_bytes = pack(dir.path());
        let p1 = "drivers/DP_APO_SDIO02_26123.7z";
        let i1 = "indexes/SDIO/DP_APO_SDIO02_26123.bin";
        let p2 = "drivers/DP_B_SDIO02_26123.7z";
        const I2: &str = "indexes/SDIO/DP_B_SDIO02_26123.bin";
        let p3 = "drivers/DP_C_SDIO02_26123.7z";
        const I3: &str = "indexes/SDIO/DP_C_SDIO02_26123.bin";
        let torrent = make_torrent(
            TORRENT_NAME,
            &[
                (p1, &pack_bytes),
                (i1, INDEX),
                (p2, &pack_bytes),
                (I2, INDEX),
                (p3, &pack_bytes),
                (I3, INDEX),
            ],
        );

        struct FlakyHttp {
            inner: FakeHttp,
            fail_i2: AtomicBool,
            i2_calls: AtomicUsize,
            i3_calls: AtomicUsize,
        }
        impl Http for FlakyHttp {
            fn get(
                &self,
                url: &str,
                headers: &[(&str, String)],
                limit: u64,
            ) -> Result<http::Answer, SourceError> {
                if url.ends_with(I2) {
                    self.i2_calls.fetch_add(1, Ordering::SeqCst);
                    if self.fail_i2.load(Ordering::SeqCst) {
                        return Err(SourceError::Network("Peer disconnected".into()));
                    }
                }
                if url.ends_with(I3) {
                    self.i3_calls.fetch_add(1, Ordering::SeqCst);
                    return Ok(http::Answer {
                        status: 404,
                        ..http::Answer::default()
                    });
                }
                self.inner.get(url, headers, limit)
            }
            fn head(&self, url: &str) -> Result<http::Answer, SourceError> {
                self.inner.head(url)
            }
        }

        let flaky = Arc::new(FlakyHttp {
            inner: FakeHttp {
                files: [
                    (p1.into(), pack_bytes.clone()),
                    (i1.into(), INDEX.to_vec()),
                    (p2.into(), pack_bytes.clone()),
                    (I2.into(), INDEX.to_vec()),
                    (p3.into(), pack_bytes),
                ]
                .into(),
                torrent: Some((torrent, "\"v1\"".into())),
                ..FakeHttp::default()
            },
            fail_i2: AtomicBool::new(true),
            i2_calls: AtomicUsize::new(0),
            i3_calls: AtomicUsize::new(0),
        });

        let up = SdioUpstream::with_swarm(SwarmConfig {
            upload_bps: 0,
            ..SwarmConfig::default()
        });
        let dyn_http: Arc<dyn Http> = flaky.clone();
        up.http.set(dyn_http).ok().unwrap();

        // Depot mode (WhenComplete) refuses to commit a partial release.
        assert!(up.refresh(&ctx).await.is_err());

        // PC mode (AsTheyCome): i1 succeeds and streams its offer, i2 fails,
        // i3 returns 404 (recorded in `absent`).
        let ids: HashSet<String> = ["SWC\\VEN_SSGG&AID_0001".into()].into();
        let streamed = Arc::new(Mutex::new(Vec::<IndexedOffer>::new()));
        let s_cb = streamed.clone();
        let progress_events = Arc::new(Mutex::new(Vec::<IndexProgress>::new()));
        let p_cb = progress_events.clone();
        let report = up
            .offers_for_ids_streaming(
                &ctx,
                ids.clone(),
                Some(Arc::new(move |p| p_cb.lock().unwrap().push(p))),
                Arc::new(move |mut batch| s_cb.lock().unwrap().append(&mut batch)),
            )
            .await
            .unwrap();
        assert!(!report.complete);
        assert_eq!(report.failed_packs, 1);
        assert!(
            report
                .last_error
                .as_deref()
                .unwrap()
                .contains("Peer disconnected")
        );
        assert_eq!(streamed.lock().unwrap().len(), 1);
        assert!(!progress_events.lock().unwrap().is_empty());

        // Second scan: i2 recovers; i1 is already verified on disk and i3 is
        // in `absent`, so neither is re-requested!
        flaky.fail_i2.store(false, Ordering::SeqCst);
        let i3_before = flaky.i3_calls.load(Ordering::SeqCst);
        streamed.lock().unwrap().clear();
        let report2 = up
            .offers_for_ids_streaming(
                &ctx,
                ids.clone(),
                None,
                Arc::new({
                    let s = streamed.clone();
                    move |mut batch| s.lock().unwrap().append(&mut batch)
                }),
            )
            .await
            .unwrap();
        assert!(report2.complete);
        assert_eq!(report2.failed_packs, 0);
        assert_eq!(flaky.i3_calls.load(Ordering::SeqCst), i3_before);
        // Both DP_APO and DP_B match the hardware id now.
        assert_eq!(streamed.lock().unwrap().len(), 2);

        // Third scan: complete and fresh — zero HTTP calls!
        let calls_before = flaky.inner.log.lock().unwrap().len();
        let report3 = up
            .offers_for_ids_streaming(&ctx, ids, None, Arc::new(|_| {}))
            .await
            .unwrap();
        assert!(report3.complete);
        assert_eq!(flaky.inner.log.lock().unwrap().len(), calls_before);
    }
}
