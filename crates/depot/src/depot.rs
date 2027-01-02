//! The running depot: plans, the feed, the fetch queue, the scheduler and
//! shelf collection, around the [`Store`](crate::store::Store).
//!
//! - **Plans** ([`crate::plan`]) live in memory, one per subscriber with an
//!   inventory, and are recomputed when an inventory arrives, after every
//!   index change, after every fetch and every few minutes.
//! - **Ready set and generation.** After each recompute, a subscriber's
//!   ready set (planned offers whose bundle is on the shelf) is compared
//!   with the stored one; if it changed, the generation goes up and the
//!   newly ready offers are stamped with it (`new_since`). Long polls wait
//!   on a watch channel that ticks whenever any generation changes.
//! - **Fetch queue.** Every planned, fetchable offer without a bundle is
//!   fetched through its upstream's [`Fetcher`](crate::source::Fetcher), at
//!   most [`FETCHES_PER_UPSTREAM`] at a time per upstream. Each finished
//!   bundle is re-hashed before it is recorded. A failure is retried with
//!   exponential backoff (1 h, 2 h, ... up to a day); after
//!   [`FAILED_AFTER`] failures the offer shows as unavailable with the error
//!   until a retry succeeds or the upstream changes the offer.
//! - **Scheduler.** Each enabled upstream's `refresh` runs on its schedule
//!   with ±10 % jitter, counted from the last attempt (so a restart does not
//!   re-index everything), and on `detent-depot reindex`. A new or changed
//!   inventory runs every enabled upstream's `for_inventory`.
//! - **Shelf collection** ([`crate::shelf`]) runs hourly and after fetches.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use detent_core::device::UntrustedText;
use detent_depot_proto::{
    DepotStatus, Inventory, InventoryAck, MAX_WAIT_SECS, MatchResponse, Offer, PairRequest,
    PairResponse, Payload, UpdatesResponse, UpstreamKind, UpstreamStatus,
};
use rand::Rng;
use tokio::sync::{Notify, Semaphore, watch};

use crate::{
    config::{ALL_UPSTREAMS, Config, upstream_name},
    plan::{self, Planned},
    shelf,
    source::{Ctx, IndexBatch, IndexedOffer, bundle_path},
    sources::{TorrentStats, Upstream},
    store::{Db, DbError, OfferRow, SubscriberRow, sha256_hex},
};

/// Concurrent fetches per upstream.
pub const FETCHES_PER_UPSTREAM: usize = 2;
/// Failures after which an offer shows as unavailable.
pub const FAILED_AFTER: u32 = 3;
/// Longest a single fetch may take.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(6 * 3600);
/// Longest a single index run may take.
pub const INDEX_TIMEOUT: Duration = Duration::from_secs(3 * 3600);
/// How long a pairing code works.
pub const PAIR_CODE_TTL_SECS: i64 = 600;
/// Pairing code length.
pub const PAIR_CODE_LEN: usize = 8;
/// Pairing code alphabet: no 0/O, 1/I/L, U/V.
pub const PAIR_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTWXYZ23456789";
/// Failed pairing attempts allowed per [`PAIR_WINDOW_SECS`], from all
/// clients together; then pairing locks for [`PAIR_WINDOW_SECS`], twice as
/// long each time after, up to an hour. (The HTTP layer also limits each
/// client address.)
pub const PAIR_FAILURES_ALLOWED: u32 = 20;
/// Long-polls (`GET /v1/updates` with a wait) one device may have open.
pub const MAX_POLLS_PER_DEVICE: usize = 4;
/// The pairing limiter's window.
pub const PAIR_WINDOW_SECS: i64 = 600;
/// Most offers kept from one index batch.
pub const MAX_BATCH_OFFERS: usize = 2_000_000;
/// Most hardware ids kept per offer.
pub const MAX_OFFER_HWIDS: usize = 4_096;
/// Offers serialized at a time, and written per transaction when added
/// in place.
const INDEX_CHUNK: usize = 500;

/// Now, in Unix seconds.
#[must_use]
pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Unix seconds as RFC 3339.
#[must_use]
pub fn rfc3339(secs: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(secs)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// A failure the API reports to the PC.
#[derive(Debug, thiserror::Error)]
pub enum DepotError {
    /// The request is invalid.
    #[error("{0}")]
    BadRequest(String),
    /// Bad or missing token, or a wrong pairing code.
    #[error("{0}")]
    Unauthorized(String),
    /// No such thing.
    #[error("{0}")]
    NotFound(String),
    /// Too many attempts.
    #[error("{0}")]
    TooMany(String),
    /// Something broke on the depot.
    #[error("{0}")]
    Internal(String),
}

impl From<DbError> for DepotError {
    fn from(e: DbError) -> Self {
        tracing::error!("{e}");
        Self::Internal("database error".into())
    }
}

/// Result alias.
pub type DepotResult<T> = Result<T, DepotError>;

/// A freshly made pairing code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairCode {
    /// The code, `ABCD-EFGH`.
    pub code: String,
    /// When it stops working (Unix seconds).
    pub expires_at: i64,
}

/// The shelf's state after the last collection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShelfState {
    /// Bytes on the shelf.
    pub bytes: u64,
    /// Bytes pinned bundles take.
    pub pinned_bytes: u64,
    /// Pinned bundles alone exceed the quota.
    pub over_quota: bool,
}

/// One subscriber on the status page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriberStatus {
    /// Id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Last request (Unix seconds).
    pub last_seen: i64,
    /// Offers ready.
    pub ready: u32,
    /// Offers being fetched or queued.
    pub pending: u32,
}

/// Everything the status page shows.
#[derive(Debug, Clone)]
pub struct PageStatus {
    /// The API's status.
    pub status: DepotStatus,
    /// Subscribers.
    pub subscribers: Vec<SubscriberStatus>,
    /// Shelf.
    pub shelf: ShelfState,
    /// Offer ids being fetched now.
    pub fetching: Vec<String>,
    /// Torrent figures, if an upstream runs a torrent client.
    pub torrent: Option<TorrentStats>,
}

/// Holds one of a device's long-poll slots.
struct PollSlot<'a> {
    polls: &'a Mutex<HashMap<String, usize>>,
    id: String,
}

impl Drop for PollSlot<'_> {
    fn drop(&mut self) {
        let mut p = lock(self.polls);
        if let Some(n) = p.get_mut(&self.id) {
            *n -= 1;
            if *n == 0 {
                p.remove(&self.id);
            }
        }
    }
}

struct Inner {
    cfg: Config,
    db: Db,
    upstreams: Vec<Upstream>,
    plans: Mutex<HashMap<String, Arc<Vec<Planned>>>>,
    /// Ticks whenever any subscriber's generation changes.
    feed: watch::Sender<u64>,
    replan: Notify,
    gc: Notify,
    reindex: HashMap<UpstreamKind, Arc<Notify>>,
    lookup_locks: HashMap<UpstreamKind, Arc<tokio::sync::Mutex<()>>>,
    fetch_slots: HashMap<UpstreamKind, Arc<Semaphore>>,
    in_flight: Mutex<HashSet<String>>,
    pinned: Mutex<HashSet<String>>,
    shelf: Mutex<ShelfState>,
    pair_limiter: crate::guard::Limiter<()>,
    polls: Mutex<HashMap<String, usize>>,
    temp_seq: AtomicU64,
}

/// The depot. Cheap to clone.
#[derive(Clone)]
pub struct Depot(Arc<Inner>);

impl std::fmt::Debug for Depot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Depot")
            .field("name", &self.0.cfg.name)
            .field("upstreams", &self.0.upstreams)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Makes a one-time pairing code valid for [`PAIR_CODE_TTL_SECS`] and
/// stores its hash (used by the server and by `detent-depot pair`).
pub fn new_pair_code(store: &crate::store::Store, now: i64) -> Result<PairCode, DbError> {
    let raw: String = {
        let mut rng = rand::rng();
        (0..PAIR_CODE_LEN)
            .map(|_| char::from(PAIR_ALPHABET[rng.random_range(0..PAIR_ALPHABET.len())]))
            .collect()
    };
    let expires_at = now + PAIR_CODE_TTL_SECS;
    store.add_pair_code(&sha256_hex(raw.as_bytes()), expires_at)?;
    let (a, b) = raw.split_at(PAIR_CODE_LEN / 2);
    Ok(PairCode {
        code: format!("{a}-{b}"),
        expires_at,
    })
}

impl Depot {
    /// A depot over `db` with these upstreams. Prepares the data folder:
    /// creates the shelf, upstream and temp folders, empties the temp
    /// folder and reconciles the shelf with the database.
    pub async fn new(cfg: Config, db: Db, upstreams: Vec<Upstream>) -> DepotResult<Self> {
        let io = |e: std::io::Error| DepotError::Internal(format!("data folder: {e}"));
        let tmp = cfg.temp_dir();
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp).map_err(io)?;
        }
        std::fs::create_dir_all(&tmp).map_err(io)?;
        for u in &upstreams {
            std::fs::create_dir_all(cfg.upstream_dir(u.kind)).map_err(io)?;
        }
        let known = db.call(|s| s.bundles()).await?;
        let missing = shelf::reconcile(&cfg.shelf_dir(), &known).map_err(io)?;
        if !missing.is_empty() {
            tracing::warn!(
                "shelf: {} bundles were missing and are forgotten",
                missing.len()
            );
            db.call(move |s| {
                for m in &missing {
                    s.remove_bundle(m)?;
                }
                Ok(())
            })
            .await?;
        }
        let kinds: Vec<UpstreamKind> = upstreams.iter().map(|u| u.kind).collect();
        Ok(Self(Arc::new(Inner {
            reindex: kinds
                .iter()
                .map(|k| (*k, Arc::new(Notify::new())))
                .collect(),
            lookup_locks: kinds
                .iter()
                .map(|k| (*k, Arc::new(tokio::sync::Mutex::new(()))))
                .collect(),
            fetch_slots: kinds
                .iter()
                .map(|k| (*k, Arc::new(Semaphore::new(FETCHES_PER_UPSTREAM))))
                .collect(),
            cfg,
            db,
            upstreams,
            plans: Mutex::default(),
            feed: watch::Sender::new(0),
            replan: Notify::new(),
            gc: Notify::new(),
            in_flight: Mutex::default(),
            pinned: Mutex::default(),
            shelf: Mutex::default(),
            pair_limiter: crate::guard::Limiter::new(
                PAIR_FAILURES_ALLOWED,
                PAIR_WINDOW_SECS,
                PAIR_WINDOW_SECS,
                3600,
            ),
            polls: Mutex::default(),
            temp_seq: AtomicU64::new(0),
        })))
    }

    /// The settings.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.0.cfg
    }

    /// The database.
    #[must_use]
    pub fn db(&self) -> &Db {
        &self.0.db
    }

    fn upstream(&self, kind: UpstreamKind) -> Option<&Upstream> {
        self.0.upstreams.iter().find(|u| u.kind == kind)
    }

    fn enabled(&self, kind: UpstreamKind) -> bool {
        self.upstream(kind).is_some_and(|u| u.enabled)
    }

    fn fetchable(&self, offer: &IndexedOffer) -> bool {
        offer.payload.storable
            && self
                .upstream(offer.upstream)
                .is_some_and(|u| u.enabled && u.store)
    }

    /// Starts the background work: the scheduler, the planner, shelf
    /// collection and the CLI request poller. Runs until the runtime stops.
    pub fn start(&self) {
        for u in &self.0.upstreams {
            if u.enabled {
                tokio::spawn(self.clone().schedule_loop(u.kind));
            }
        }
        tokio::spawn(self.clone().plan_loop());
        tokio::spawn(self.clone().gc_loop());
        tokio::spawn(self.clone().request_loop());
    }

    // ---- scheduler --------------------------------------------------------

    fn jitter(d: Duration) -> Duration {
        let f = rand::rng().random_range(0.9..1.1);
        d.mul_f64(f)
    }

    async fn schedule_loop(self, kind: UpstreamKind) {
        let Some(up) = self.upstream(kind).cloned() else {
            return;
        };
        let Some(notify) = self.0.reindex.get(&kind).cloned() else {
            return;
        };
        let mut failed = false;
        loop {
            let last = self
                .0
                .db
                .call(move |s| Ok(s.upstream_rows()?.get(&kind).and_then(|r| r.last_attempt)))
                .await
                .unwrap_or(None);
            let every = if failed {
                up.schedule.min(Duration::from_secs(3600))
            } else {
                up.schedule
            };
            let wait = match last {
                None => Duration::from_secs(5),
                Some(t) => {
                    let since = u64::try_from(now().saturating_sub(t)).unwrap_or(0);
                    Self::jitter(every).saturating_sub(Duration::from_secs(since))
                }
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = notify.notified() => {}
            }
            failed = self.refresh_upstream(kind).await.is_err();
        }
    }

    /// A per-call context; its temp folder is removed by the caller.
    fn ctx(&self, kind: UpstreamKind) -> std::io::Result<Ctx> {
        let cfg = &self.0.cfg;
        let n = self.0.temp_seq.fetch_add(1, Ordering::Relaxed);
        let temp_dir = cfg.temp_dir().join(format!(
            "{}-{}-{n}",
            upstream_name(kind),
            std::process::id()
        ));
        std::fs::create_dir_all(&temp_dir)?;
        std::fs::create_dir_all(cfg.upstream_dir(kind))?;
        std::fs::create_dir_all(cfg.shelf_dir())?;
        Ok(Ctx {
            work_dir: cfg.upstream_dir(kind),
            shelf_dir: cfg.shelf_dir(),
            temp_dir,
            user_agent: format!("detent-depot/{}", env!("CARGO_PKG_VERSION")),
            progress: crate::source::Progress::default(),
        })
    }

    fn drop_temp(ctx: &Ctx) {
        if let Err(e) = std::fs::remove_dir_all(&ctx.temp_dir)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("could not remove {}: {e}", ctx.temp_dir.display());
        }
    }

    /// Runs `kind`'s scheduled index now and stores the result.
    pub async fn refresh_upstream(&self, kind: UpstreamKind) -> Result<(), String> {
        let up = self
            .upstream(kind)
            .cloned()
            .ok_or_else(|| format!("{} is not in this build", upstream_name(kind)))?;
        tracing::info!("{}: indexing", upstream_name(kind));
        let ctx = self.ctx(kind).map_err(|e| e.to_string())?;
        let r = tokio::time::timeout(INDEX_TIMEOUT, up.indexer.refresh(&ctx)).await;
        Self::drop_temp(&ctx);
        let r = match r {
            Ok(Ok(batch)) => self.store_batch(kind, batch).await,
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("timed out".into()),
        };
        let err = r.as_ref().err().cloned();
        match &err {
            Some(e) => tracing::warn!("{}: index failed: {e}", upstream_name(kind)),
            None => tracing::info!("{}: indexed", upstream_name(kind)),
        }
        let _ = self
            .0
            .db
            .call(move |s| s.set_upstream_result(kind, now(), err.as_deref()))
            .await;
        self.0.replan.notify_one();
        r
    }

    /// Checks and stores one batch from `kind`.
    async fn store_batch(&self, kind: UpstreamKind, batch: IndexBatch) -> Result<(), String> {
        let total = batch.offers.len();
        if total > MAX_BATCH_OFFERS {
            return Err(format!("{total} offers is more than the depot accepts"));
        }
        let offers: Vec<IndexedOffer> = batch
            .offers
            .into_iter()
            .filter(|o| o.upstream == kind && plan::valid_offer_id(kind, &o.offer_id))
            .map(|mut o| {
                o.hardware_ids.truncate(MAX_OFFER_HWIDS);
                o.title = UntrustedText::new(&o.title).as_str().to_owned();
                let ids = &o.hardware_ids;
                o.model_titles.retain(|id, _| ids.contains(id));
                for t in o.model_titles.values_mut() {
                    *t = UntrustedText::new(&*t).as_str().to_owned();
                }
                o.provider = o
                    .provider
                    .map(|p| UntrustedText::new(p).as_str().to_owned());
                o
            })
            .collect();
        if offers.len() < total {
            tracing::warn!(
                "{}: dropped {} offers with a bad id or upstream",
                upstream_name(kind),
                total - offers.len()
            );
        }
        if offers.is_empty() && !batch.replace_all {
            return Ok(());
        }
        let n = offers.len();
        let replace = batch.replace_all;
        let (written, removed) = self
            .write_index(kind, offers, replace)
            .await
            .map_err(|e| e.to_string())?;
        tracing::info!(
            "{}: {n} offers{}: {written} new or changed, {removed} removed",
            upstream_name(kind),
            if replace { " (full index)" } else { "" }
        );
        Ok(())
    }

    /// Writes `offers` to `kind`'s index. `replace_all`: a new index file
    /// is built off the database lock and swapped in; else the offers are
    /// added in place, in transactions of [`INDEX_CHUNK`]. Serializing runs
    /// off the lock either way. Returns (new or changed, removed).
    async fn write_index(
        &self,
        kind: UpstreamKind,
        offers: Vec<IndexedOffer>,
        replace_all: bool,
    ) -> Result<(usize, usize), DepotError> {
        let existing = self.0.db.call(move |s| s.offer_hashes(kind)).await?;
        if replace_all {
            let next = self.0.db.call(move |s| Ok(s.next_index_path(kind))).await?;
            let (built, changed, removed) = tokio::task::spawn_blocking(move || {
                let mut b = crate::store::IndexBuilder::create(&next)?;
                let mut changed = 0;
                let mut seen: HashSet<String> = HashSet::with_capacity(offers.len());
                let mut it = offers.into_iter();
                loop {
                    let chunk: Vec<IndexedOffer> = it.by_ref().take(INDEX_CHUNK).collect();
                    if chunk.is_empty() {
                        break;
                    }
                    let rows = chunk
                        .iter()
                        .map(OfferRow::new)
                        .collect::<Result<Vec<_>, _>>()?;
                    for r in &rows {
                        if existing.get(&r.offer_id) != Some(&r.hash) {
                            changed += 1;
                        }
                        seen.insert(r.offer_id.clone());
                    }
                    b.add(&rows)?;
                }
                let removed = existing.keys().filter(|k| !seen.contains(*k)).count();
                Ok::<_, DbError>((b.finish()?, changed, removed))
            })
            .await
            .map_err(|e| DepotError::Internal(e.to_string()))??;
            let old = self.0.db.call(move |s| s.swap_index(kind, &built)).await?;
            let _ =
                tokio::task::spawn_blocking(move || crate::store::remove_index_file(&old)).await;
            return Ok((changed, removed));
        }
        let existing = Arc::new(existing);
        let mut written = 0;
        let mut it = offers.into_iter();
        loop {
            let chunk: Vec<IndexedOffer> = it.by_ref().take(INDEX_CHUNK).collect();
            if chunk.is_empty() {
                break;
            }
            let ex = Arc::clone(&existing);
            let rows = tokio::task::spawn_blocking(move || {
                let mut rows = Vec::new();
                for o in &chunk {
                    let r = OfferRow::new(o)?;
                    if ex.get(&r.offer_id) != Some(&r.hash) {
                        rows.push(r);
                    }
                }
                Ok::<_, DbError>(rows)
            })
            .await
            .map_err(|e| DepotError::Internal(e.to_string()))??;
            if rows.is_empty() {
                continue;
            }
            written += rows.len();
            self.0
                .db
                .call(move |s| s.put_offer_rows(kind, &rows))
                .await?;
        }
        Ok((written, 0))
    }

    /// Runs every enabled upstream's on-demand lookup for `inv`, then
    /// replans. Lookups of one upstream run one at a time.
    fn lookup_for(&self, inv: &Arc<Inventory>) {
        for up in self.0.upstreams.iter().filter(|u| u.enabled) {
            let this = self.clone();
            let inv = Arc::clone(inv);
            let kind = up.kind;
            let indexer = Arc::clone(&up.indexer);
            let Some(lock) = self.0.lookup_locks.get(&kind).cloned() else {
                continue;
            };
            tokio::spawn(async move {
                let _guard = lock.lock().await;
                let Ok(ctx) = this.ctx(kind) else { return };
                let r =
                    tokio::time::timeout(INDEX_TIMEOUT, indexer.for_inventory(&ctx, &inv)).await;
                Self::drop_temp(&ctx);
                match r {
                    Ok(Ok(batch)) => {
                        if !batch.offers.is_empty() || batch.replace_all {
                            if let Err(e) = this.store_batch(kind, batch).await {
                                tracing::warn!("{}: lookup: {e}", upstream_name(kind));
                            }
                            this.0.replan.notify_one();
                        }
                    }
                    Ok(Err(e)) => tracing::warn!("{}: lookup failed: {e}", upstream_name(kind)),
                    Err(_) => tracing::warn!("{}: lookup timed out", upstream_name(kind)),
                }
            });
        }
    }

    // ---- plans and the feed -----------------------------------------------

    async fn plan_loop(self) {
        loop {
            if let Err(e) = self.replan_all().await {
                tracing::error!("planning failed: {e}");
            }
            tokio::select! {
                () = self.0.replan.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(300)) => {}
            }
            // Coalesce bursts (many fetches finishing at once).
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// The plan for `inv` against the current index.
    pub async fn compute_plan(&self, inv: Arc<Inventory>) -> DepotResult<Vec<Planned>> {
        let ids = plan::inventory_ids(&inv);
        let offers = self
            .0
            .db
            .call(move |s| {
                let mut offers = s.offers_for_hwids(&ids)?;
                for o in &mut offers {
                    Self::apply_facts(s, o)?;
                }
                Ok(offers)
            })
            .await?;
        Ok(plan::plan(
            &inv,
            &offers,
            |k| self.enabled(k),
            |o| self.fetchable(o),
        ))
    }

    /// Recomputes every subscriber's plan, ready set and generation, queues
    /// fetches and updates the pin set.
    pub async fn replan_all(&self) -> DepotResult<()> {
        let subs = self.0.db.call(|s| s.subscribers()).await?;
        let mut keep = HashSet::new();
        for sub in subs {
            keep.insert(sub.id.clone());
            let Some(inv) = sub.inventory else { continue };
            let p = self.compute_plan(Arc::new(inv)).await?;
            lock(&self.0.plans).insert(sub.id.clone(), Arc::new(p));
        }
        lock(&self.0.plans).retain(|id, _| keep.contains(id));
        let ids: Vec<String> = lock(&self.0.plans).keys().cloned().collect();
        let mut pinned = HashSet::new();
        for id in ids {
            pinned.extend(self.sync_subscriber(&id).await?);
        }
        *lock(&self.0.pinned) = pinned;
        self.0.gc.notify_one();
        Ok(())
    }

    /// Updates one subscriber's ready set from its plan and queues fetches
    /// for what is missing. Returns the bundles its plan pins.
    async fn sync_subscriber(&self, id: &str) -> DepotResult<HashSet<String>> {
        let Some(plan) = lock(&self.0.plans).get(id).cloned() else {
            return Ok(HashSet::new());
        };
        let id = id.to_owned();
        let (before, after, pinned, missing) = self
            .0
            .db
            .call(move |s| {
                let before = s.generation(&id)?.unwrap_or(0);
                let mut ready = BTreeSet::new();
                let mut pinned = HashSet::new();
                let mut missing = Vec::new();
                for p in plan.iter().filter(|p| p.fetchable) {
                    let Some(hash) = s.offer_hash(&p.offer.offer_id)? else {
                        continue;
                    };
                    match s.bundle_for_offer(&p.offer.offer_id, &hash)? {
                        Some(b) => {
                            ready.insert(p.offer.offer_id.clone());
                            pinned.insert(b.sha256);
                        }
                        None => missing.push((p.offer.clone(), hash)),
                    }
                }
                let after = s.update_ready_set(&id, &ready)?;
                Ok((before, after, pinned, missing))
            })
            .await?;
        if after != before {
            self.0.feed.send_modify(|v| *v += 1);
        }
        for (offer, hash) in missing {
            self.enqueue_fetch(offer, hash);
        }
        Ok(pinned)
    }

    /// Once the depot has an offer's bundle, the bundle's INF is the
    /// authority on its `DriverVer` (what Windows ranks and the PC checks)
    /// and fills in a missing provider. Upstreams that list no version (AMD)
    /// are ranked by date until then.
    fn apply_facts(s: &crate::store::Store, o: &mut IndexedOffer) -> Result<(), DbError> {
        let Some(hash) = s.offer_hash(&o.offer_id)? else {
            return Ok(());
        };
        if let Some(f) = s.facts_for_offer(&o.offer_id, &hash)? {
            if f.version.is_some() {
                o.version = f.version;
            }
            if f.date.is_some() {
                o.date = f.date;
            }
            if o.provider.is_none() {
                o.provider = f
                    .provider
                    .map(|p| UntrustedText::new(p).as_str().to_owned());
            }
            if o.effect.is_unknown() && !f.effect.is_unknown() {
                o.effect = f.effect;
            }
        }
        Ok(())
    }

    /// An offer's payload state for a PC.
    fn payload(s: &crate::store::Store, p: &Planned) -> Result<Payload, DbError> {
        if !p.fetchable {
            // An upstream may say why it cannot slice a package
            // (`"unsliceable"` in its locator).
            let why = p
                .offer
                .payload
                .locator
                .get("unsliceable")
                .and_then(serde_json::Value::as_str)
                .map(|r| UntrustedText::new(r).as_str().to_owned())
                .filter(|r| !r.is_empty());
            return Ok(Payload::Unavailable {
                reason: why.unwrap_or_else(|| {
                    "This depot does not store this package; get it from its vendor.".into()
                }),
            });
        }
        let Some(hash) = s.offer_hash(&p.offer.offer_id)? else {
            return Ok(Payload::Unavailable {
                reason: "The upstream no longer lists this package.".into(),
            });
        };
        if let Some(b) = s.bundle_for_offer(&p.offer.offer_id, &hash)? {
            return Ok(Payload::Ready {
                sha256: b.sha256,
                size_bytes: b.size_bytes,
            });
        }
        if let Some(f) = s.fetch_failure(&p.offer.offer_id)?
            && f.offer_hash == hash
            && f.attempts >= FAILED_AFTER
        {
            return Ok(Payload::Unavailable {
                reason: UntrustedText::new(format!("The depot could not fetch it: {}", f.error))
                    .as_str()
                    .to_owned(),
            });
        }
        Ok(Payload::Pending {
            upstream_bytes: p.offer.payload.upstream_bytes.unwrap_or(0),
        })
    }

    fn wire_offer(p: &Planned, payload: Payload) -> Offer {
        Offer {
            offer_id: p.offer.offer_id.clone(),
            upstream: p.offer.upstream,
            device: p.device.clone(),
            hardware_id: p.hardware_id.clone(),
            version: p.offer.version,
            date: p.offer.date,
            provider: p.offer.provider.clone(),
            class_guid: p.offer.class_guid.clone(),
            title: p.offer.title_for(&p.hardware_id).to_owned(),
            firmware: p.offer.firmware,
            effect: p.offer.effect_for(&p.hardware_id),
            payload,
        }
    }

    /// The plan's offers with their payload state.
    async fn wire_offers(&self, plan: Arc<Vec<Planned>>) -> DepotResult<Vec<Offer>> {
        Ok(self
            .0
            .db
            .call(move |s| {
                plan.iter()
                    .map(|p| Ok(Self::wire_offer(p, Self::payload(s, p)?)))
                    .collect()
            })
            .await?)
    }

    fn pending(offers: &[Offer]) -> u32 {
        let n = offers
            .iter()
            .filter(|o| matches!(o.payload, Payload::Pending { .. }))
            .count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// `POST /v1/inventory`: stores the inventory, replans this PC now and,
    /// if the inventory changed, runs the upstreams' on-demand lookups.
    pub async fn post_inventory(&self, id: &str, inv: Inventory) -> DepotResult<InventoryAck> {
        plan::validate_inventory(&inv).map_err(DepotError::BadRequest)?;
        let inv = Arc::new(inv);
        let (sid, i2) = (id.to_owned(), Arc::clone(&inv));
        let changed = self.0.db.call(move |s| s.set_inventory(&sid, &i2)).await?;
        let p = Arc::new(self.compute_plan(Arc::clone(&inv)).await?);
        lock(&self.0.plans).insert(id.to_owned(), Arc::clone(&p));
        self.sync_subscriber(id).await?;
        if changed {
            tracing::info!("{id}: new inventory, {} devices", inv.devices.len());
            self.lookup_for(&inv);
            // Recomputes the pin set (other PCs' plans are unchanged, but
            // this one's pins count from now), then collects the shelf.
            self.0.replan.notify_one();
        }
        let offers = self.wire_offers(p).await?;
        let sid = id.to_owned();
        let generation = self
            .0
            .db
            .call(move |s| s.generation(&sid))
            .await?
            .unwrap_or(0);
        Ok(InventoryAck {
            generation,
            pending: Self::pending(&offers),
        })
    }

    /// `POST /v1/match`: the plan for `inv`, without subscribing.
    pub async fn match_inventory(&self, inv: Inventory) -> DepotResult<MatchResponse> {
        plan::validate_inventory(&inv).map_err(DepotError::BadRequest)?;
        let p = self.compute_plan(Arc::new(inv)).await?;
        Ok(MatchResponse {
            offers: self.wire_offers(Arc::new(p)).await?,
        })
    }

    /// `GET /v1/updates`: returns at once if the generation is past
    /// `after`, else waits up to `wait` seconds (at most
    /// [`MAX_WAIT_SECS`]) for it to move.
    pub async fn updates(&self, id: &str, after: u64, wait: u32) -> DepotResult<UpdatesResponse> {
        let wait = Duration::from_secs(u64::from(wait.min(MAX_WAIT_SECS)));
        let _slot = if wait.is_zero() {
            None
        } else {
            let mut p = lock(&self.0.polls);
            let n = p.entry(id.to_owned()).or_default();
            if *n >= MAX_POLLS_PER_DEVICE {
                return Err(DepotError::TooMany(format!(
                    "this device already has {MAX_POLLS_PER_DEVICE} long-polls open"
                )));
            }
            *n += 1;
            Some(PollSlot {
                polls: &self.0.polls,
                id: id.to_owned(),
            })
        };
        let deadline = tokio::time::Instant::now() + wait;
        let mut rx = self.0.feed.subscribe();
        let generation = loop {
            rx.borrow_and_update();
            let sid = id.to_owned();
            let g = self
                .0
                .db
                .call(move |s| s.generation(&sid))
                .await?
                .ok_or_else(|| DepotError::Unauthorized("this device was removed".into()))?;
            if g != after {
                break g;
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => break g,
            }
        };
        let plan = lock(&self.0.plans).get(id).cloned().unwrap_or_default();
        let offers = self.wire_offers(plan).await?;
        let pending = Self::pending(&offers);
        let ready = offers
            .into_iter()
            .filter(|o| matches!(o.payload, Payload::Ready { .. }))
            .collect();
        let sid = id.to_owned();
        let since = self.0.db.call(move |s| s.ready_set(&sid)).await?;
        // A client ahead of the depot (its database was reset) gets
        // everything as new.
        let new_since = since
            .into_iter()
            .filter(|(_, g)| *g > after || after > generation)
            .map(|(o, _)| o)
            .collect();
        Ok(UpdatesResponse {
            generation,
            ready,
            pending,
            new_since,
        })
    }

    /// Starts indexing `kind` now (the status page). False: not in this
    /// build.
    pub fn reindex_now(&self, kind: UpstreamKind) -> bool {
        self.0.reindex.get(&kind).is_some_and(|n| {
            n.notify_one();
            true
        })
    }

    /// `GET /v1/offers/{id}`: the offer as the current index has it, for
    /// this PC. From the PC's plan if it is there; otherwise matched
    /// against the PC's stored inventory (and unavailable unless its bundle
    /// is on the shelf, since only planned offers are fetched).
    pub async fn offer(&self, id: &str, offer_id: &str) -> DepotResult<Offer> {
        self.offer_for(id, offer_id, None, None).await
    }

    /// [`Self::offer`], optionally narrowed to one device instance and/or
    /// matched hardware id when one offer applies to several devices on the
    /// PC.
    pub async fn offer_for(
        &self,
        id: &str,
        offer_id: &str,
        device: Option<&str>,
        hardware_id: Option<&str>,
    ) -> DepotResult<Offer> {
        let not_found = || DepotError::NotFound(format!("no offer {offer_id:?} for this device"));
        let plan = lock(&self.0.plans).get(id).cloned().unwrap_or_default();
        let oid = offer_id.to_owned();
        let (current, sub) = {
            let sid = id.to_owned();
            self.0
                .db
                .call(move |s| {
                    let mut current = s.offer(&oid)?;
                    if let Some(o) = &mut current {
                        Self::apply_facts(s, o)?;
                    }
                    Ok((current, s.subscriber(&sid)?))
                })
                .await?
        };
        let current = current.ok_or_else(not_found)?;
        if !self.enabled(current.upstream) {
            return Err(not_found());
        }
        if let Some(p) = plan.iter().find(|p| {
            p.offer.offer_id == offer_id
                && device.is_none_or(|d| p.device.as_str().eq_ignore_ascii_case(d))
                && hardware_id.is_none_or(|h| p.hardware_id.as_str().eq_ignore_ascii_case(h))
        }) {
            // The index may have changed since the plan was made.
            let p = Planned {
                offer: current,
                ..p.clone()
            };
            let p2 = p.clone();
            let payload = self.0.db.call(move |s| Self::payload(s, &p2)).await?;
            return Ok(Self::wire_offer(&p, payload));
        }
        let inv = sub.and_then(|s| s.inventory).ok_or_else(not_found)?;
        if !plan::os_fits(&current, &inv.target) || (current.firmware && !inv.include_firmware) {
            return Err(not_found());
        }
        let (device, hwid) = inv
            .devices
            .iter()
            .filter(|d| device.is_none_or(|want| d.instance_id.as_str().eq_ignore_ascii_case(want)))
            .find_map(|d| {
                let h = plan::matched_id(d, &current)?;
                if hardware_id.is_some_and(|want| !h.as_str().eq_ignore_ascii_case(want)) {
                    return None;
                }
                Some((d.instance_id.clone(), h))
            })
            .ok_or_else(not_found)?;
        let p = Planned {
            fetchable: self.fetchable(&current),
            offer: current,
            device,
            hardware_id: hwid,
        };
        let p2 = p.clone();
        let payload = self
            .0
            .db
            .call(move |s| match Self::payload(s, &p2)? {
                ready @ Payload::Ready { .. } => Ok(ready),
                Payload::Unavailable { reason } => Ok(Payload::Unavailable { reason }),
                Payload::Pending { .. } => Ok(Payload::Unavailable {
                    reason: "Not in this PC's plan; send a new inventory.".into(),
                }),
            })
            .await?;
        Ok(Self::wire_offer(&p, payload))
    }

    // ---- fetching ---------------------------------------------------------

    fn enqueue_fetch(&self, offer: IndexedOffer, hash: String) {
        if lock(&self.0.shelf).over_quota {
            return;
        }
        if !lock(&self.0.in_flight).insert(offer.offer_id.clone()) {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            let id = offer.offer_id.clone();
            let r = this.fetch_one(&offer, &hash).await;
            lock(&this.0.in_flight).remove(&id);
            match r {
                Ok(true) => {
                    this.0.replan.notify_one();
                    this.0.gc.notify_one();
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!("{id}: fetch failed: {e}");
                    let (id2, e2) = (id.clone(), e.clone());
                    let _ = this
                        .0
                        .db
                        .call(move |s| s.add_fetch_failure(&id2, &hash, &e2, now()))
                        .await;
                    // The payload state may have turned unavailable.
                    this.0.replan.notify_one();
                }
            }
        });
    }

    /// Backoff before retrying after `attempts` failures.
    #[must_use]
    pub fn backoff(attempts: u32) -> i64 {
        let hours = 1i64 << attempts.saturating_sub(1).min(5);
        hours.min(24) * 3600
    }

    /// Fetches one offer. `Ok(false)`: skipped (backing off).
    async fn fetch_one(&self, offer: &IndexedOffer, hash: &str) -> Result<bool, String> {
        let kind = offer.upstream;
        let (oid, h) = (offer.offer_id.clone(), hash.to_owned());
        let failure = self
            .0
            .db
            .call(move |s| s.fetch_failure(&oid))
            .await
            .map_err(|e| e.to_string())?;
        if let Some(f) = failure
            && f.offer_hash == h
            && now() < f.last_attempt + Self::backoff(f.attempts)
        {
            return Ok(false);
        }
        let up = self
            .upstream(kind)
            .cloned()
            .ok_or_else(|| "upstream not in this build".to_owned())?;
        let slots = self
            .0
            .fetch_slots
            .get(&kind)
            .cloned()
            .ok_or_else(|| "upstream not in this build".to_owned())?;
        let _permit = slots.acquire_owned().await.map_err(|e| e.to_string())?;
        tracing::info!("{}: fetching", offer.offer_id);
        let ctx = self.ctx(kind).map_err(|e| e.to_string())?;
        let r = tokio::time::timeout(FETCH_TIMEOUT, up.fetcher.fetch(&ctx, offer)).await;
        Self::drop_temp(&ctx);
        let bundle = match r {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("timed out".into()),
        };
        let shelf_dir = self.0.cfg.shelf_dir();
        if !shelf::is_sha256(&bundle.sha256)
            || bundle.path != bundle_path(&shelf_dir, &bundle.sha256)
        {
            return Err(format!(
                "the fetcher wrote an unexpected path {}",
                bundle.path.display()
            ));
        }
        let path = bundle.path.clone();
        let ((sha, size), facts) = tokio::task::spawn_blocking(move || {
            let h = crate::bundle::hash_file(&path)?;
            let facts = crate::bundle::inf_facts(&path);
            Ok::<_, std::io::Error>((h, facts))
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("reading the bundle: {e}"))?;
        if sha != bundle.sha256 || size != bundle.size_bytes {
            let _ = std::fs::remove_file(&bundle.path);
            return Err("the bundle's hash does not match its name".into());
        }
        let facts = facts.unwrap_or_else(|e| {
            tracing::warn!("{}: could not read the bundle's INF: {e}", offer.offer_id);
            crate::bundle::InfFacts::default()
        });
        let (oid, h) = (offer.offer_id.clone(), hash.to_owned());
        self.0
            .db
            .call(move |s| {
                s.set_bundle_facts(&sha, &facts)?;
                s.add_bundle(&sha, size, &oid, &h, now())
            })
            .await
            .map_err(|e| e.to_string())?;
        tracing::info!("{}: bundle ready ({size} bytes)", offer.offer_id);
        Ok(true)
    }

    // ---- shelf ------------------------------------------------------------

    async fn gc_loop(self) {
        loop {
            tokio::select! {
                () = self.0.gc.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(3600)) => {}
            }
            if let Err(e) = self.collect_shelf().await {
                tracing::error!("shelf collection failed: {e}");
            }
        }
    }

    /// One collection pass (see [`crate::shelf`]).
    pub async fn collect_shelf(&self) -> DepotResult<ShelfState> {
        let pinned = lock(&self.0.pinned).clone();
        let grace = i64::try_from(self.0.cfg.bundle_grace().as_secs()).unwrap_or(i64::MAX);
        let quota = self.0.cfg.shelf_quota_bytes();
        let shelf_dir = self.0.cfg.shelf_dir();
        let decision = self
            .0
            .db
            .call(move |s| {
                let t = now();
                s.touch_bundles(pinned.iter().map(String::as_str), t)?;
                let c = shelf::collect(&s.bundles()?, &pinned, t, grace, quota);
                for sha in &c.delete {
                    match std::fs::remove_file(bundle_path(&shelf_dir, sha)) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            tracing::warn!("shelf: could not delete {sha}: {e}");
                            continue;
                        }
                    }
                    s.remove_bundle(sha)?;
                }
                Ok(c)
            })
            .await?;
        if !decision.delete.is_empty() {
            tracing::info!("shelf: deleted {} bundles", decision.delete.len());
        }
        if decision.over_quota {
            tracing::warn!(
                "shelf: pinned bundles ({} bytes) exceed the quota ({quota} bytes)",
                decision.pinned_bytes
            );
        }
        let was_over = lock(&self.0.shelf).over_quota;
        let state = ShelfState {
            bytes: decision.bytes_after,
            pinned_bytes: decision.pinned_bytes,
            over_quota: decision.over_quota,
        };
        *lock(&self.0.shelf) = state;
        if was_over && !state.over_quota {
            self.0.replan.notify_one();
        }
        Ok(state)
    }

    /// The path of a bundle on the shelf, if it is there; marks it used.
    pub async fn bundle_file(&self, sha256: &str) -> DepotResult<PathBuf> {
        let sha = sha256.to_ascii_lowercase();
        if !shelf::is_sha256(&sha) {
            return Err(DepotError::NotFound("no such bundle".into()));
        }
        let s2 = sha.clone();
        let found = self
            .0
            .db
            .call(move |s| {
                let b = s.bundle(&s2)?;
                if b.is_some() {
                    s.touch_bundles([s2.as_str()], now())?;
                }
                Ok(b)
            })
            .await?;
        found.ok_or_else(|| DepotError::NotFound("no such bundle".into()))?;
        Ok(bundle_path(&self.0.cfg.shelf_dir(), &sha))
    }

    // ---- CLI requests -----------------------------------------------------

    async fn request_loop(self) {
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let reqs = self
                .0
                .db
                .call(crate::store::Store::take_requests)
                .await
                .unwrap_or_default();
            for r in reqs {
                if let Some(name) = r.strip_prefix("reindex:") {
                    match crate::config::parse_upstream(name).and_then(|k| self.0.reindex.get(&k)) {
                        Some(n) => n.notify_one(),
                        None => tracing::warn!("reindex: {name} is not in this build"),
                    }
                } else if r == "subscribers" {
                    self.0.replan.notify_one();
                }
            }
        }
    }

    // ---- pairing and subscribers ------------------------------------------

    /// Makes a one-time pairing code.
    pub async fn create_pair_code(&self) -> DepotResult<PairCode> {
        Ok(self.0.db.call(|s| new_pair_code(s, now())).await?)
    }

    /// Normalizes a typed code: upper case, without separators.
    fn normalize_code(code: &str) -> String {
        code.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_uppercase())
            .take(64)
            .collect()
    }

    /// `POST /v1/pair`.
    pub async fn pair(&self, req: PairRequest) -> DepotResult<PairResponse> {
        let t = now();
        if self.0.pair_limiter.check(&(), t).is_err() {
            return Err(DepotError::TooMany(
                "too many wrong codes; try again later".into(),
            ));
        }
        let hash = sha256_hex(Self::normalize_code(&req.code).as_bytes());
        let ok = self.0.db.call(move |s| s.take_pair_code(&hash, t)).await?;
        if !ok {
            self.0.pair_limiter.hit(&(), t);
            return Err(DepotError::Unauthorized(
                "this pairing code is wrong, used or expired".into(),
            ));
        }
        let name = UntrustedText::new(&req.device_name);
        let name: String = name.as_str().chars().take(64).collect();
        let name = if name.is_empty() {
            "PC".to_owned()
        } else {
            name
        };
        let version: String = req
            .client_version
            .chars()
            .filter(char::is_ascii_graphic)
            .take(32)
            .collect();
        let device_id = format!("pc-{}", hex::encode(rand::random::<[u8; 6]>()));
        let token = hex::encode(rand::random::<[u8; 32]>());
        let token_hash = sha256_hex(token.as_bytes());
        let (id2, name2) = (device_id.clone(), name.clone());
        self.0
            .db
            .call(move |s| s.add_subscriber(&id2, &name2, &version, &token_hash, t))
            .await?;
        tracing::info!("paired {device_id} ({name})");
        Ok(PairResponse {
            device_id,
            token,
            depot_name: self.0.cfg.name.clone(),
            depot_version: env!("CARGO_PKG_VERSION").to_owned(),
        })
    }

    /// The subscriber a bearer token belongs to. Updates `last_seen` at most
    /// once a minute.
    pub async fn authenticate(&self, token: &str) -> DepotResult<String> {
        let unauthorized = || DepotError::Unauthorized("unknown or revoked token".into());
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(unauthorized());
        }
        let hash = sha256_hex(token.to_ascii_lowercase().as_bytes());
        self.0
            .db
            .call(move |s| {
                let found = s.subscriber_by_token(&hash)?;
                if let Some((id, last_seen)) = &found {
                    let t = now();
                    if t - last_seen >= 60 {
                        s.touch_subscriber(id, t)?;
                    }
                }
                Ok(found.map(|(id, _)| id))
            })
            .await?
            .ok_or_else(unauthorized)
    }

    /// Removes a subscriber (`DELETE /v1/device`, `devices revoke`).
    pub async fn remove_subscriber(&self, id: &str) -> DepotResult<bool> {
        let sid = id.to_owned();
        let removed = self.0.db.call(move |s| s.remove_subscriber(&sid)).await?;
        lock(&self.0.plans).remove(id);
        self.0.replan.notify_one();
        self.0.feed.send_modify(|v| *v += 1);
        Ok(removed)
    }

    // ---- status -----------------------------------------------------------

    /// `GET /v1/status`.
    pub async fn status(&self) -> DepotResult<DepotStatus> {
        let (rows, subs) = self
            .0
            .db
            .call(|s| Ok((s.upstream_rows()?, s.subscribers()?.len())))
            .await?;
        let upstreams = ALL_UPSTREAMS
            .into_iter()
            .filter_map(|k| {
                let up = self.upstream(k);
                let row = rows.get(&k).cloned().unwrap_or_default();
                (up.is_some() || row.offers > 0).then(|| UpstreamStatus {
                    upstream: k,
                    enabled: up.is_some_and(|u| u.enabled),
                    offers: row.offers,
                    last_indexed: row.last_indexed.map(rfc3339),
                    last_error: row.last_error,
                })
            })
            .collect();
        Ok(DepotStatus {
            name: self.0.cfg.name.clone(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            upstreams,
            shelf_bytes: lock(&self.0.shelf).bytes,
            shelf_quota_bytes: self.0.cfg.shelf_quota_bytes(),
            subscribers: u32::try_from(subs).unwrap_or(u32::MAX),
        })
    }

    /// Everything the status page shows.
    pub async fn page_status(&self) -> DepotResult<PageStatus> {
        let status = self.status().await?;
        let subs: Vec<SubscriberRow> = self.0.db.call(|s| s.subscribers()).await?;
        let mut subscribers = Vec::new();
        for s in subs {
            let plan = lock(&self.0.plans).get(&s.id).cloned().unwrap_or_default();
            let offers = self.wire_offers(plan).await?;
            let ready = offers
                .iter()
                .filter(|o| matches!(o.payload, Payload::Ready { .. }))
                .count();
            subscribers.push(SubscriberStatus {
                id: s.id,
                name: s.name,
                last_seen: s.last_seen,
                ready: u32::try_from(ready).unwrap_or(u32::MAX),
                pending: Self::pending(&offers),
            });
        }
        let mut fetching: Vec<String> = lock(&self.0.in_flight).iter().cloned().collect();
        fetching.sort();
        let torrent = self
            .0
            .upstreams
            .iter()
            .find_map(|u| u.torrent.as_ref().map(|t| t.torrent_stats()));
        Ok(PageStatus {
            status,
            subscribers,
            shelf: *lock(&self.0.shelf),
            fetching,
            torrent,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::testing::{FakeUpstream, inventory, test_depot};
    use detent_core::ids::{DeviceInstanceId, HardwareId};

    #[test]
    fn backoff_grows_to_a_day() {
        assert_eq!(Depot::backoff(1), 3600);
        assert_eq!(Depot::backoff(2), 7200);
        assert_eq!(Depot::backoff(4), 8 * 3600);
        assert_eq!(Depot::backoff(30), 24 * 3600);
    }

    #[tokio::test]
    async fn pairing_codes_are_single_use_and_auth_works() {
        let (depot, _dir) = test_depot(FakeUpstream::new()).await;
        let code = depot.create_pair_code().await.unwrap();
        assert_eq!(code.code.len(), PAIR_CODE_LEN + 1);
        let req = |c: &str| PairRequest {
            code: c.into(),
            device_name: "Desk\u{202e}top".into(),
            client_version: "0.1.0".into(),
        };
        // Typed in lower case without the dash still works.
        let typed = code.code.replace('-', "").to_lowercase();
        let r = depot.pair(req(&typed)).await.unwrap();
        assert_eq!(depot.authenticate(&r.token).await.unwrap(), r.device_id);
        assert!(matches!(
            depot.pair(req(&code.code)).await,
            Err(DepotError::Unauthorized(_))
        ));
        assert!(depot.authenticate(&"0".repeat(64)).await.is_err());
        assert!(depot.authenticate("short").await.is_err());
        let subs = depot.db().call(|s| s.subscribers()).await.unwrap();
        assert_eq!(subs[0].name, "Desktop", "untrusted name sanitized");
        // Revoked: the token stops working.
        assert!(depot.remove_subscriber(&r.device_id).await.unwrap());
        assert!(depot.authenticate(&r.token).await.is_err());
    }

    #[tokio::test]
    async fn expired_codes_fail_and_guessing_is_limited() {
        let (depot, _dir) = test_depot(FakeUpstream::new()).await;
        let hash = sha256_hex(b"ABCDEFGH");
        depot
            .db()
            .call(move |s| s.add_pair_code(&hash, now() - 1))
            .await
            .unwrap();
        let req = |c: &str| PairRequest {
            code: c.into(),
            device_name: "pc".into(),
            client_version: "1".into(),
        };
        assert!(matches!(
            depot.pair(req("ABCD-EFGH")).await,
            Err(DepotError::Unauthorized(_))
        ));
        for _ in 1..PAIR_FAILURES_ALLOWED {
            let _ = depot.pair(req("WRONG")).await;
        }
        let good = depot.create_pair_code().await.unwrap();
        assert!(matches!(
            depot.pair(req(&good.code)).await,
            Err(DepotError::TooMany(_))
        ));
    }

    #[tokio::test]
    async fn plan_fetch_ready_and_generation() {
        let fake = FakeUpstream::new();
        let (depot, _dir) = test_depot(fake.clone()).await;
        depot.refresh_upstream(UpstreamKind::Sdio).await.unwrap();
        let r = depot.pair(pair_req(&depot).await).await.unwrap();
        let id = r.device_id;
        let ack = depot.post_inventory(&id, inventory()).await.unwrap();
        assert_eq!(ack.generation, 0);
        assert_eq!(ack.pending, 1);
        // Nothing ready yet: a short poll times out at generation 0.
        let u = depot.updates(&id, 0, 0).await.unwrap();
        assert_eq!((u.generation, u.ready.len(), u.pending), (0, 0, 1));
        // The long poll returns once the fetch finished and a replan ran.
        let waiter = {
            let depot = depot.clone();
            let id = id.clone();
            tokio::spawn(async move { depot.updates(&id, 0, 30).await })
        };
        wait_bundles(&depot, &fake, 1).await;
        depot.replan_all().await.unwrap();
        let u = waiter.await.unwrap().unwrap();
        assert_eq!(u.generation, 1);
        assert_eq!(u.new_since, ["sdio:wifi-2"]);
        assert_eq!(u.pending, 0);
        let Payload::Ready { sha256, .. } = &u.ready[0].payload else {
            panic!("not ready")
        };
        assert!(depot.bundle_file(sha256).await.unwrap().exists());
        // Nothing new since generation 1.
        let u = depot.updates(&id, 1, 0).await.unwrap();
        assert!(u.new_since.is_empty());
        assert_eq!(u.ready.len(), 1);
        // A re-sent identical inventory changes nothing.
        let ack = depot.post_inventory(&id, inventory()).await.unwrap();
        assert_eq!((ack.generation, ack.pending), (1, 0));
    }

    /// Waits for `n` fetches and for their bundles to be recorded.
    async fn wait_bundles(depot: &Depot, fake: &FakeUpstream, n: usize) {
        fake.wait_fetches(n).await;
        for _ in 0..500 {
            if depot.db().call(|s| s.bundles()).await.unwrap().len() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("bundles were not recorded");
    }

    async fn pair_req(depot: &Depot) -> PairRequest {
        PairRequest {
            code: depot.create_pair_code().await.unwrap().code,
            device_name: "pc".into(),
            client_version: "1".into(),
        }
    }

    #[tokio::test]
    async fn pinned_bundles_survive_gc_and_unpinned_go_after_grace() {
        let fake = FakeUpstream::new();
        let (depot, _dir) = test_depot(fake.clone()).await;
        depot.refresh_upstream(UpstreamKind::Sdio).await.unwrap();
        let id = depot.pair(pair_req(&depot).await).await.unwrap().device_id;
        depot.post_inventory(&id, inventory()).await.unwrap();
        wait_bundles(&depot, &fake, 1).await;
        depot.replan_all().await.unwrap();
        let state = depot.collect_shelf().await.unwrap();
        assert!(state.pinned_bytes > 0);
        assert_eq!(state.bytes, state.pinned_bytes);
        let bundles = depot.db().call(|s| s.bundles()).await.unwrap();
        assert_eq!(bundles.len(), 1);
        let file = bundle_path(&depot.config().shelf_dir(), &bundles[0].sha256);
        // The PC goes away: the bundle is unpinned but within its grace period.
        depot.remove_subscriber(&id).await.unwrap();
        depot.replan_all().await.unwrap();
        let state = depot.collect_shelf().await.unwrap();
        assert_eq!(state.pinned_bytes, 0);
        assert!(file.exists());
        // Past the grace period it goes.
        let sha = bundles[0].sha256.clone();
        depot
            .db()
            .call(move |s| s.touch_bundles([sha.as_str()], 0))
            .await
            .unwrap();
        let state = depot.collect_shelf().await.unwrap();
        assert_eq!(state.bytes, 0);
        assert!(!file.exists());
        assert!(depot.db().call(|s| s.bundles()).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failing_fetch_turns_unavailable() {
        let fake = FakeUpstream::new();
        fake.fail_fetches(true);
        let (depot, _dir) = test_depot(fake.clone()).await;
        depot.refresh_upstream(UpstreamKind::Sdio).await.unwrap();
        let id = depot.pair(pair_req(&depot).await).await.unwrap().device_id;
        depot.post_inventory(&id, inventory()).await.unwrap();
        fake.wait_fetches(1).await;
        // Let the failure be recorded.
        for _ in 0..100 {
            let f = depot
                .db()
                .call(|s| s.fetch_failure("sdio:wifi-2"))
                .await
                .unwrap();
            if f.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        depot
            .db()
            .call(|s| {
                let h = s.offer_hash("sdio:wifi-2")?.unwrap();
                s.add_fetch_failure("sdio:wifi-2", &h, "boom", now())?;
                s.add_fetch_failure("sdio:wifi-2", &h, "boom", now())
            })
            .await
            .unwrap();
        let u = depot.updates(&id, 0, 0).await.unwrap();
        assert_eq!(u.pending, 0);
        let m = depot.match_inventory(inventory()).await.unwrap();
        assert!(
            matches!(&m.offers[0].payload, Payload::Unavailable { reason } if reason.contains("boom"))
        );
    }

    #[tokio::test]
    async fn long_polls_per_device_are_capped() {
        let (depot, _dir) = test_depot(FakeUpstream::new()).await;
        let id = depot.pair(pair_req(&depot).await).await.unwrap().device_id;
        let polls: Vec<_> = (0..MAX_POLLS_PER_DEVICE)
            .map(|_| {
                let (depot, id) = (depot.clone(), id.clone());
                tokio::spawn(async move { depot.updates(&id, 0, 30).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(
            depot.updates(&id, 0, 30).await,
            Err(DepotError::TooMany(_))
        ));
        // A poll without a wait is not counted.
        assert!(depot.updates(&id, 0, 0).await.is_ok());
        for p in &polls {
            p.abort();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(lock(&depot.0.polls).is_empty());
    }

    #[tokio::test]
    async fn a_refresh_writes_changes_and_removes_what_is_gone() {
        let (depot, _dir) = test_depot(FakeUpstream::new()).await;
        let mk = |n: u32| {
            let mut o = crate::testing::fixture_offer(n, "2026-01-01");
            o.offer_id = format!("sdio:pack/{n}.inf");
            o
        };
        let r = depot
            .write_index(UpstreamKind::Sdio, (0..5).map(mk).collect(), true)
            .await
            .unwrap();
        assert_eq!(r, (5, 0));
        // 0..3 unchanged, 3 changed, 4 gone, 5 new.
        let mut next: Vec<_> = (0..4).map(mk).collect();
        next[3].title = "changed".into();
        next.push(mk(5));
        let r = depot
            .write_index(UpstreamKind::Sdio, next, true)
            .await
            .unwrap();
        assert_eq!(r, (2, 1));
        let ids: BTreeSet<String> = depot
            .db()
            .call(|s| s.offer_hashes(UpstreamKind::Sdio))
            .await
            .unwrap()
            .into_keys()
            .collect();
        assert_eq!(ids.len(), 5);
        assert!(!ids.contains("sdio:pack/4.inf"));
        let o = depot
            .db()
            .call(|s| s.offer("sdio:pack/3.inf"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(o.title, "changed");
        let found = depot
            .db()
            .call(|s| s.offers_for_hwids(&[crate::testing::HWID.to_owned()].into()))
            .await
            .unwrap();
        assert_eq!(found.len(), 5);
    }

    /// SDIO's size: about 50 000 offers listing 2.4 million hardware ids,
    /// in a file database. Run with
    /// `cargo test -p detent-depot --lib sdio_scale -- --ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "slow: a scale check"]
    async fn sdio_scale() {
        use std::time::Instant;
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            data_dir: dir.path().to_path_buf(),
            ..Config::default()
        };
        let db = Db::new(crate::store::Store::open(&cfg.db_path()).unwrap());
        let depot = Depot::new(cfg.clone(), db, vec![]).await.unwrap();
        let hwid = |n: u32| {
            format!(
                "PCI\\VEN_{:04X}&DEV_{:04X}&SUBSYS_{:08X}",
                n % 977,
                n % 65521,
                n
            )
        };
        let generic = |n: u32| format!("PCI\\CC_{:04X}", n % 50);
        let offers = move |rev: u32| -> Vec<IndexedOffer> {
            (0..49_600u32)
                .map(|i| {
                    let mut o = crate::testing::fixture_offer(1, "2026-01-01");
                    o.offer_id =
                        format!("sdio:DP_Net_SDIO01_2612{}/drivers/net/x64/n{i}.inf", i % 10);
                    o.title = format!("Device {i}");
                    // 48 specific ids from a pool of 400 000; 2% of the
                    // offers also list a generic class id (50 of them).
                    o.hardware_ids = (0..48)
                        .map(|k| hwid((i * 48 + k) % 400_000))
                        .chain((i % 50 == 7).then(|| generic(i / 50)))
                        .map(|h| HardwareId::new(h).unwrap())
                        .collect();
                    // A new pack revision changes 2% of the offers.
                    if i % 50 == 0 {
                        o.score_hint = Some(rev);
                    }
                    o
                })
                .collect()
        };
        // Probe the API's view of the database while the index is written.
        let worst = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let probe = {
            let db = depot.db().clone();
            let worst = Arc::clone(&worst);
            tokio::spawn(async move {
                loop {
                    let t = Instant::now();
                    db.call(|s| s.generation("probe")).await.unwrap();
                    let ms = u64::try_from(t.elapsed().as_millis()).unwrap();
                    worst.fetch_max(ms, std::sync::atomic::Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        for (label, rev) in [("first import", 1), ("unchanged", 1), ("2% changed", 2)] {
            let o = tokio::task::spawn_blocking(move || offers(rev))
                .await
                .unwrap();
            let t = Instant::now();
            let r = depot
                .write_index(UpstreamKind::Sdio, o, true)
                .await
                .unwrap();
            println!(
                "{label}: {r:?} in {:.1?}; longest API wait {} ms",
                t.elapsed(),
                worst.swap(0, std::sync::atomic::Ordering::Relaxed)
            );
        }
        probe.abort();
        let index = std::fs::metadata(cfg.data_dir.join("index").join("sdio.sqlite"))
            .unwrap()
            .len();
        println!("SDIO index file: {} MB", index / 1_000_000);
        // A PC with 200 devices, 4 specific and 2 generic ids each.
        let mut inv = inventory();
        let template = inv.devices[0].clone();
        inv.devices = (0..200u32)
            .map(|d| {
                let mut dev = template.clone();
                dev.instance_id = DeviceInstanceId::new(format!("PCI\\X\\{d}")).unwrap();
                dev.hardware_ids = (0..4)
                    .map(|k| HardwareId::new(hwid(d * 2000 + k)).unwrap())
                    .collect();
                dev.compatible_ids = vec![
                    HardwareId::new(generic(d)).unwrap(),
                    HardwareId::new(generic(d + 1)).unwrap(),
                ];
                dev
            })
            .collect();
        let ids = plan::inventory_ids(&inv);
        let t = Instant::now();
        let found = depot
            .db()
            .call(move |s| s.offers_for_hwids(&ids))
            .await
            .unwrap();
        println!("lookup: {} offers in {:.1?}", found.len(), t.elapsed());
        let t = Instant::now();
        let p = plan::plan(&inv, &found, |_| true, |_| true);
        println!("plan: {} picks in {:.1?}", p.len(), t.elapsed());
        let t = Instant::now();
        depot.compute_plan(Arc::new(inv)).await.unwrap();
        println!("compute_plan: {:.1?}", t.elapsed());
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        if let Some(l) = status.lines().find(|l| l.starts_with("VmHWM")) {
            println!("peak memory: {l}");
        }
    }

    #[tokio::test]
    async fn a_versionless_offer_takes_its_bundles_driver_ver() {
        let fake = FakeUpstream::new();
        let mut o = crate::testing::fixture_offer(2, "2026-01-01");
        o.version = None;
        o.provider = None;
        fake.set_offers(vec![o]);
        let (depot, _dir) = test_depot(fake.clone()).await;
        depot.refresh_upstream(UpstreamKind::Sdio).await.unwrap();
        let id = depot.pair(pair_req(&depot).await).await.unwrap().device_id;
        let ack = depot.post_inventory(&id, inventory()).await.unwrap();
        assert_eq!(ack.pending, 1);
        wait_bundles(&depot, &fake, 1).await;
        depot.replan_all().await.unwrap();
        let u = depot.updates(&id, 0, 0).await.unwrap();
        assert_eq!(u.ready.len(), 1);
        let ready = &u.ready[0];
        assert_eq!(ready.version.unwrap().to_string(), "7.7.7.7");
        assert_eq!(ready.date.unwrap().to_string(), "2026-01-01");
        let o = depot.offer(&id, "sdio:wifi-2").await.unwrap();
        assert_eq!(o.version.unwrap().to_string(), "7.7.7.7");
    }

    #[tokio::test]
    async fn unsliceable_offers_say_why() {
        let fake = FakeUpstream::new();
        let mut o = crate::testing::fixture_offer(2, "2026-01-01");
        o.payload.storable = false;
        o.payload.locator =
            serde_json::json!({ "unsliceable": "An installer, not a driver package" });
        fake.set_offers(vec![o]);
        let (depot, _dir) = test_depot(fake.clone()).await;
        depot.refresh_upstream(UpstreamKind::Sdio).await.unwrap();
        let m = depot.match_inventory(inventory()).await.unwrap();
        assert!(matches!(
            &m.offers[0].payload,
            Payload::Unavailable { reason } if reason == "An installer, not a driver package"
        ));
    }

    #[tokio::test]
    async fn offers_re_resolve_against_the_current_index() {
        let fake = FakeUpstream::new();
        let (depot, _dir) = test_depot(fake.clone()).await;
        depot.refresh_upstream(UpstreamKind::Sdio).await.unwrap();
        let id = depot.pair(pair_req(&depot).await).await.unwrap().device_id;
        depot.post_inventory(&id, inventory()).await.unwrap();
        let o = depot.offer(&id, "sdio:wifi-2").await.unwrap();
        assert_eq!(o.hardware_id.as_str(), crate::testing::HWID);
        // The older offer is not planned but still matches the PC.
        let o = depot.offer(&id, "sdio:wifi-1").await.unwrap();
        assert!(matches!(o.payload, Payload::Unavailable { .. }));
        assert!(matches!(
            depot.offer(&id, "sdio:nope").await,
            Err(DepotError::NotFound(_))
        ));
        // Withdrawn upstream-side: 404.
        fake.set_offers(vec![]);
        depot.refresh_upstream(UpstreamKind::Sdio).await.unwrap();
        assert!(matches!(
            depot.offer(&id, "sdio:wifi-2").await,
            Err(DepotError::NotFound(_))
        ));
        let m = depot.match_inventory(inventory()).await.unwrap();
        assert!(m.offers.is_empty());
    }
}
