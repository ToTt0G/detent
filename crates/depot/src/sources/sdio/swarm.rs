//! The depot's BitTorrent client for `SDIO_Update`: one embedded librqbit
//! session, the current torrent added with **only the packs the depot
//! holds** selected, and the seeding policy librqbit doesn't have.
//!
//! - **Selective:** a pack is selected when a fetch needs it and nothing
//!   else is ever downloaded. Packs live flat in `<dir>/` ([`super::storage`]).
//! - **Seeding:** upload is capped for the whole session
//!   ([`SwarmConfig::upload_bps`], changeable at runtime). With
//!   [`SwarmConfig::seed`] off (a PC, which is no seeder), peers get that
//!   capped upload only while a pack downloads: the pack leaves the session
//!   the moment it completes and is deleted once its fetch is done. A complete pack
//!   seeds until it has uploaded [`SwarmConfig::seed_ratio`] × its size or
//!   [`SwarmConfig::seed_window`] has passed since it completed, whichever
//!   comes first; then it is dropped from the session and deleted. With
//!   upload set to 0 nothing seeds, and a pack is deleted
//!   [`SwarmConfig::grace`] after its last use (so one batch of fetches
//!   reuses it). A pack is never deleted while a fetch holds a lease on it.
//! - **Re-checks:** changing which complete packs the torrent serves means
//!   re-adding the torrent, which hashes the held packs again (librqbit
//!   only checks at add time). Upload counting is paused meanwhile.
//! - **State** (held packs, completion times, upload so far) is kept in
//!   `swarm.json` so the policy survives a restart.
//!
//! librqbit loads the hybrid v1+v2 `SDIO_Update` torrent as a v1 torrent:
//! BEP-47 pad files count in its file indexes but are never written, and
//! pieces are checked with the v1 SHA-1 hashes. It has no web-seed support;
//! [`super::http`] covers that.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use librqbit::{
    AddTorrent, AddTorrentOptions, DhtSessionConfig, ListenerMode, ListenerOptions, ManagedTorrent,
    Session, SessionOptions, api::TorrentIdOrHash, dht::DhtPersistenceConfig, limits::LimitsConfig,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use super::{
    catalog::{Catalog, CatalogPack},
    storage::{PackFiles, PackStorageFactory, delete_pack},
};
use crate::{
    source::{Progress, SourceError},
    sources::TorrentStats,
};

/// How the swarm behaves.
#[derive(Debug, Clone, PartialEq)]
pub struct SwarmConfig {
    /// Session upload cap in bytes per second; 0 = never seed.
    pub upload_bps: u32,
    /// Keep complete packs in the session for others (the depot). Off:
    /// upload happens only while a pack downloads (a PC).
    pub seed: bool,
    /// TCP port for incoming peers (and the DHT's UDP port); 0 = random.
    pub peer_port: u16,
    /// Use the DHT to find peers.
    pub dht: bool,
    /// Accept incoming peer connections on `peer_port`. Off on a PC: it
    /// only connects out (and Windows asks nobody about a firewall rule).
    pub listen: bool,
    /// Stop seeding a pack once it uploaded this many times its size.
    pub seed_ratio: f64,
    /// Stop seeding a pack this long after it completed.
    pub seed_window: Duration,
    /// When not seeding: keep a pack this long after its last use.
    pub grace: Duration,
    /// Give up a torrent download after this long without progress.
    pub stall_timeout: Duration,
}

impl Default for SwarmConfig {
    fn default() -> Self {
        Self {
            upload_bps: 1_000_000,
            seed: true,
            peer_port: 6881,
            dht: true,
            listen: true,
            seed_ratio: 1.0,
            seed_window: Duration::from_secs(24 * 60 * 60),
            grace: Duration::from_secs(15 * 60),
            stall_timeout: Duration::from_secs(15 * 60),
        }
    }
}

impl SwarmConfig {
    /// A PC's settings (no depot): upload capped at 256 KiB/s and only
    /// while a pack downloads, no seeding, no listening port or DHT
    /// (trackers find peers), and each pack deleted as soon as it is
    /// sliced.
    #[must_use]
    pub fn pc() -> Self {
        Self {
            upload_bps: 256 * 1024,
            seed: false,
            peer_port: 0,
            dht: false,
            listen: false,
            grace: Duration::ZERO,
            ..Self::default()
        }
    }

    /// Whether complete packs stay in the session to seed.
    #[must_use]
    pub fn seeds(&self) -> bool {
        self.seed && self.upload_bps > 0
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn other(e: impl std::fmt::Display) -> SourceError {
    SourceError::Other(format!("torrent: {e:#}"))
}

/// A pack the depot holds or is downloading.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Held {
    file_index: usize,
    len: u64,
    complete: bool,
    /// Unix seconds.
    completed_at: Option<u64>,
    last_used: u64,
    /// Upload counted before this process (the live count adds to it).
    uploaded_before: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    held: BTreeMap<String, Held>,
}

struct Inner {
    session: Option<Arc<Session>>,
    torrent: Option<Arc<ManagedTorrent>>,
    /// The torrent the held packs belong to, and its info hash.
    torrent_bytes: Option<Vec<u8>>,
    info_hash: Option<String>,
    state: State,
}

/// Whether the seeding policy is done with a held pack, so it can leave
/// the session and the disk.
fn done_with(h: &Held, uploaded: u64, leased: bool, cfg: &SwarmConfig, now: u64) -> bool {
    if leased {
        return false;
    }
    if !h.complete {
        // A download nobody waits for any more.
        return true;
    }
    if !cfg.seeds() {
        return now.saturating_sub(h.last_used) >= cfg.grace.as_secs();
    }
    let window_over = h
        .completed_at
        .is_none_or(|c| now.saturating_sub(c) >= cfg.seed_window.as_secs());
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a ratio of a byte count"
    )]
    let target = (h.len as f64 * cfg.seed_ratio) as u64;
    window_over || uploaded >= target
}

/// The embedded BitTorrent client. Cheap to share (`Arc`).
pub struct Swarm {
    config: Mutex<SwarmConfig>,
    dir: PathBuf,
    files: Arc<PackFiles>,
    inner: AsyncMutex<Inner>,
    /// Fetches using a pack right now.
    leases: Mutex<HashMap<String, usize>>,
    /// For [`Self::stats`] without the async lock: the session, and
    /// `(downloading, seeding, bytes held)`.
    live: Mutex<Option<Arc<Session>>>,
    counts: Mutex<(u32, u32, u64)>,
}

impl std::fmt::Debug for Swarm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Swarm")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// Keeps a pack on disk while a fetch uses it.
#[derive(Debug)]
pub struct Lease {
    swarm: Arc<Swarm>,
    pack: String,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut l = self
            .swarm
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = l.get_mut(&self.pack) {
            *n -= 1;
            if *n == 0 {
                l.remove(&self.pack);
            }
        }
    }
}

impl Swarm {
    /// A swarm keeping packs and state in `dir`. Starts no session yet:
    /// that happens when a pack is first needed, or on [`Self::resume`].
    pub fn new(dir: PathBuf, config: SwarmConfig) -> Result<Arc<Self>, SourceError> {
        std::fs::create_dir_all(&dir)?;
        let state: State = std::fs::read(dir.join("swarm.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Ok(Arc::new(Self {
            config: Mutex::new(config),
            dir,
            files: Arc::new(PackFiles::default()),
            inner: AsyncMutex::new(Inner {
                session: None,
                torrent: None,
                torrent_bytes: None,
                info_hash: None,
                state,
            }),
            leases: Mutex::new(HashMap::new()),
            live: Mutex::new(None),
            counts: Mutex::new((0, 0, 0)),
        }))
    }

    fn config(&self) -> SwarmConfig {
        self.config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Where a pack lives.
    #[must_use]
    pub fn pack_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn lease(self: &Arc<Self>, pack: &str) -> Lease {
        *self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(pack.to_owned())
            .or_default() += 1;
        Lease {
            swarm: self.clone(),
            pack: pack.to_owned(),
        }
    }

    fn leased(&self, pack: &str) -> bool {
        self.leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(pack)
    }

    fn save(&self, inner: &Inner) {
        let seeding = self.config().seeds() && inner.torrent.is_some();
        let held = inner.state.held.values();
        *self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (
            u32::try_from(held.clone().filter(|h| !h.complete).count()).unwrap_or(u32::MAX),
            if seeding {
                u32::try_from(held.clone().filter(|h| h.complete).count()).unwrap_or(u32::MAX)
            } else {
                0
            },
            held.map(|h| h.len).sum(),
        );
        let mut state = State {
            held: inner.state.held.clone(),
        };
        for h in state.held.values_mut() {
            if let Some(f) = self.files.get(h.file_index) {
                h.uploaded_before += f.uploaded();
            }
        }
        let path = self.dir.join("swarm.json");
        let tmp = self.dir.join("swarm.json.tmp");
        let result = serde_json::to_vec_pretty(&state)
            .map_err(std::io::Error::other)
            .and_then(|b| std::fs::write(&tmp, b))
            .and_then(|()| std::fs::rename(&tmp, &path));
        if let Err(e) = result {
            tracing::warn!("SDIO: could not save torrent state: {e}");
        }
    }

    fn uploaded(&self, h: &Held) -> u64 {
        h.uploaded_before + self.files.get(h.file_index).map_or(0, |f| f.uploaded())
    }

    /// Sets the session's upload cap (0 = stop seeding at the next tick).
    pub async fn set_upload_bps(&self, bps: u32) {
        self.config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .upload_bps = bps;
        let inner = self.inner.lock().await;
        if let Some(s) = &inner.session {
            s.ratelimits.set_upload_bps(NonZeroU32::new(bps));
        }
    }

    async fn session(&self, inner: &mut Inner) -> Result<Arc<Session>, SourceError> {
        if let Some(s) = &inner.session {
            return Ok(s.clone());
        }
        let cfg = self.config();
        let dht = cfg.dht.then(|| DhtSessionConfig {
            bootstrap_addrs: None,
            port: (cfg.peer_port != 0).then_some(cfg.peer_port),
            persistence: Some(DhtPersistenceConfig {
                dump_interval: None,
                config_filename: Some(self.dir.join("dht.json")),
            }),
        });
        let opts = SessionOptions {
            dht,
            disable_trackers: false,
            fastresume: false,
            persistence: None,
            listen: cfg.listen.then(|| ListenerOptions {
                mode: ListenerMode::TcpOnly,
                listen_addr: SocketAddr::from((Ipv6Addr::UNSPECIFIED, cfg.peer_port)),
                enable_upnp_port_forwarding: false,
                ..ListenerOptions::default()
            }),
            default_storage_factory: Some(PackStorageFactory::boxed(self.files.clone())),
            concurrent_init_limit: Some(1),
            ratelimits: LimitsConfig {
                upload_bps: NonZeroU32::new(cfg.upload_bps),
                download_bps: None,
            },
            disable_local_service_discovery: true,
            peer_limit: Some(50),
            ..SessionOptions::default()
        };
        let session = Session::new_with_opts(self.dir.clone(), opts)
            .await
            .map_err(other)?;
        inner.session = Some(session.clone());
        *self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(session.clone());
        Ok(session)
    }

    /// Torrent file indexes the session should have selected: every pack
    /// being downloaded, plus complete packs if seeding is on.
    fn wanted(&self, inner: &Inner) -> Vec<usize> {
        let seeding = self.config().seeds();
        inner
            .state
            .held
            .values()
            .filter(|h| seeding || !h.complete)
            .map(|h| h.file_index)
            .collect()
    }

    /// Re-adds the torrent with the wanted packs selected (or drops it if
    /// none are), and re-arms upload counting once the check is done.
    async fn reload(&self, inner: &mut Inner) -> Result<(), SourceError> {
        if let Some(t) = inner.torrent.take()
            && let Some(s) = &inner.session
        {
            s.delete(TorrentIdOrHash::Id(t.id()), false)
                .await
                .map_err(other)?;
        }
        self.files.disarm_all();
        let wanted = self.wanted(inner);
        let Some(bytes) = inner.torrent_bytes.clone() else {
            return Ok(());
        };
        if wanted.is_empty() {
            return Ok(());
        }
        let session = self.session(inner).await?;
        let opts = AddTorrentOptions {
            only_files: Some(wanted),
            overwrite: true,
            output_folder: Some(self.dir.to_string_lossy().into_owned()),
            ..AddTorrentOptions::default()
        };
        let handle = session
            .add_torrent(AddTorrent::from_bytes(bytes), Some(opts))
            .await
            .map_err(other)?
            .into_handle()
            .ok_or_else(|| other("the torrent was not added"))?;
        handle.wait_until_initialized().await.map_err(other)?;
        let progress = handle.stats().file_progress;
        for (name, h) in &mut inner.state.held {
            let have = progress.get(h.file_index).copied().unwrap_or(0);
            if h.complete && have != h.len {
                tracing::warn!(pack = %name, "SDIO: a held pack failed its re-check");
                h.complete = false;
            }
            if h.complete
                && let Some(f) = self.files.get(h.file_index)
            {
                f.arm(true);
            }
        }
        inner.torrent = Some(handle);
        Ok(())
    }

    /// Takes over the torrent of a (new) release. Held packs the release no
    /// longer has are deleted; the rest move to their new file indexes and
    /// keep their seeding state.
    pub async fn resume(&self, torrent: Vec<u8>, catalog: &Catalog) -> Result<(), SourceError> {
        let mut inner = self.inner.lock().await;
        let same = inner.info_hash.as_deref() == Some(catalog.info_hash.as_str());
        if same && inner.torrent.is_some() {
            return Ok(());
        }
        inner.torrent_bytes = Some(torrent);
        inner.info_hash = Some(catalog.info_hash.clone());
        let mut gone = Vec::new();
        let held = std::mem::take(&mut inner.state.held);
        for (name, mut h) in held {
            let old = self.files.remove(h.file_index);
            let up = old.as_ref().map_or(0, |f| f.uploaded());
            if let Some(f) = &old {
                f.close();
            }
            h.uploaded_before += up;
            match catalog.packs.get(&name) {
                // A download nobody waits for any more (a restart) is dropped.
                Some(_) if !h.complete && !self.leased(&name) => gone.push(name),
                Some(p) if p.file.len == h.len && self.pack_path(&name).is_file() => {
                    h.file_index = p.file.file_index;
                    self.files
                        .insert(h.file_index, &self.pack_path(&name), h.len);
                    inner.state.held.insert(name, h);
                }
                _ => gone.push(name),
            }
        }
        for name in &gone {
            tracing::info!(pack = %name, "SDIO: pack no longer in the torrent; deleting it");
            delete_pack(&self.pack_path(name))?;
        }
        self.reload(&mut inner).await?;
        self.save(&inner);
        Ok(())
    }

    /// The path of `pack` if it is complete on disk, with a lease that keeps
    /// it there.
    pub async fn complete_pack(self: &Arc<Self>, pack: &str) -> Option<(PathBuf, Lease)> {
        let mut inner = self.inner.lock().await;
        let h = inner.state.held.get_mut(pack)?;
        if !h.complete {
            return None;
        }
        h.last_used = now();
        let lease = self.lease(pack);
        Some((self.pack_path(pack), lease))
    }

    /// Records a pack fetched over HTTP (already at [`Self::pack_path`] and
    /// verified), and seeds it if seeding is on.
    pub async fn adopt(self: &Arc<Self>, pack: &CatalogPack) -> Result<Lease, SourceError> {
        let lease = self.lease(&pack.name);
        let mut inner = self.inner.lock().await;
        let t = now();
        // A torrent download of the same pack may have left an open handle
        // on the file the web seed just replaced.
        if let Some(f) = self.files.remove(pack.file.file_index) {
            f.close();
        }
        self.files.insert(
            pack.file.file_index,
            &self.pack_path(&pack.name),
            pack.file.len,
        );
        inner.state.held.insert(
            pack.name.clone(),
            Held {
                file_index: pack.file.file_index,
                len: pack.file.len,
                complete: true,
                completed_at: Some(t),
                last_used: t,
                uploaded_before: 0,
            },
        );
        if self.config().seeds() {
            self.reload(&mut inner).await?;
        }
        self.save(&inner);
        Ok(lease)
    }

    /// Downloads `pack` through the torrent (only that file selected) and
    /// returns its path with a lease. Cancel-safe: an abandoned download is
    /// deselected and deleted by the next [`Self::tick`].
    pub async fn download(
        self: &Arc<Self>,
        pack: &CatalogPack,
        cancel: &AtomicBool,
        progress: &Progress,
    ) -> Result<(PathBuf, Lease), SourceError> {
        let lease = self.lease(&pack.name);
        let handle = {
            let mut inner = self.inner.lock().await;
            if inner.info_hash.is_none() {
                return Err(other("no torrent loaded yet"));
            }
            if !inner.state.held.contains_key(&pack.name) {
                self.files.insert(
                    pack.file.file_index,
                    &self.pack_path(&pack.name),
                    pack.file.len,
                );
                inner.state.held.insert(
                    pack.name.clone(),
                    Held {
                        file_index: pack.file.file_index,
                        len: pack.file.len,
                        complete: false,
                        completed_at: None,
                        last_used: now(),
                        uploaded_before: 0,
                    },
                );
                self.save(&inner);
            }
            match inner.torrent.clone() {
                Some(t) => {
                    let wanted: HashSet<usize> = self.wanted(&inner).into_iter().collect();
                    let session = self.session(&mut inner).await?;
                    session
                        .update_only_files(&t, &wanted)
                        .await
                        .map_err(other)?;
                    t
                }
                None => {
                    self.reload(&mut inner).await?;
                    inner
                        .torrent
                        .clone()
                        .ok_or_else(|| other("the torrent did not start"))?
                }
            }
        };
        let stall = self.config().stall_timeout;
        let mut last = (0u64, std::time::Instant::now());
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(SourceError::Other("cancelled".into()));
            }
            let stats = handle.stats();
            if let Some(e) = stats.error {
                return Err(other(e));
            }
            let have = stats
                .file_progress
                .get(pack.file.file_index)
                .copied()
                .unwrap_or(0);
            progress.report(have.min(pack.file.len), pack.file.len);
            if have >= pack.file.len {
                break;
            }
            if have > last.0 {
                last = (have, std::time::Instant::now());
            } else if last.1.elapsed() > stall {
                return Err(SourceError::Network(format!(
                    "{}: no torrent progress for {} minutes",
                    pack.name,
                    stall.as_secs() / 60
                )));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let mut inner = self.inner.lock().await;
        let t = now();
        if let Some(h) = inner.state.held.get_mut(&pack.name) {
            h.complete = true;
            h.completed_at = Some(t);
            h.last_used = t;
        }
        if let Some(f) = self.files.get(pack.file.file_index) {
            f.arm(true);
        }
        if !self.config().seeds() {
            // Not a seeder: stop serving the pack now.
            self.reload(&mut inner).await?;
        }
        self.save(&inner);
        Ok((self.pack_path(&pack.name), lease))
    }

    /// Applies the seeding policy: drops packs that are done (and not
    /// leased), and abandoned downloads. Call every minute or so.
    pub async fn tick(&self) -> Result<(), SourceError> {
        let mut inner = self.inner.lock().await;
        let cfg = self.config();
        let t = now();
        let done: Vec<String> = inner
            .state
            .held
            .iter()
            .filter(|(name, h)| done_with(h, self.uploaded(h), self.leased(name), &cfg, t))
            .map(|(n, _)| n.clone())
            .collect();
        let stop_seeding = !cfg.seeds()
            && inner.torrent.is_some()
            && inner.state.held.values().all(|h| h.complete);
        if done.is_empty() && !stop_seeding {
            return Ok(());
        }
        for name in &done {
            let h = inner.state.held.remove(name);
            if let Some(h) = h {
                tracing::info!(
                    pack = %name,
                    uploaded = self.uploaded(&h),
                    "SDIO: done with pack; deleting it"
                );
                if let Some(f) = self.files.remove(h.file_index) {
                    f.close();
                }
            }
        }
        self.reload(&mut inner).await?;
        for name in &done {
            delete_pack(&self.pack_path(name))?;
        }
        self.save(&inner);
        Ok(())
    }

    /// Current numbers for the status page (no waiting on fetches).
    pub fn stats(&self) -> TorrentStats {
        let (downloading, seeding, bytes_held) = *self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut s = TorrentStats {
            downloading,
            seeding,
            bytes_held,
            ..TorrentStats::default()
        };
        if let Some(session) = self.session_now() {
            let snap = session.stats_snapshot();
            s.download_bps = snap.download_speed.as_bytes();
            s.upload_bps = snap.upload_speed.as_bytes();
            s.peers = snap.peers.live;
        }
        s
    }

    fn session_now(&self) -> Option<Arc<Session>> {
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// `(fetched, uploaded)` bytes over BitTorrent since the session
    /// started (pieces and protocol overhead librqbit counts).
    #[must_use]
    pub fn transferred(&self) -> (u64, u64) {
        self.session_now().map_or((0, 0), |s| {
            let c = s.stats_snapshot().counters;
            (c.fetched_bytes, c.uploaded_bytes)
        })
    }

    /// Deletes packs and partial downloads the state doesn't know (left by
    /// an earlier run). Call once at start, before any fetch.
    pub async fn sweep(&self) -> Result<(), SourceError> {
        let inner = self.inner.lock().await;
        for e in std::fs::read_dir(&self.dir)?.filter_map(Result::ok) {
            let name = e.file_name().to_string_lossy().into_owned();
            let base = name.strip_suffix(".part").unwrap_or(&name);
            let stray = Path::new(base)
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("7z") || x.eq_ignore_ascii_case("bin"));
            let known = name == base && inner.state.held.contains_key(&name);
            if stray && !known && !self.leased(base) {
                delete_pack(&e.path())?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(complete: bool) -> Held {
        Held {
            file_index: 0,
            len: 1000,
            complete,
            completed_at: complete.then_some(10_000),
            last_used: 10_000,
            uploaded_before: 0,
        }
    }

    #[test]
    fn seeding_policy() {
        let cfg = SwarmConfig::default();
        let day = 24 * 3600;
        let h = held(true);
        // Seeds until a 1.0 ratio or 24 h, whichever comes first.
        assert!(!done_with(&h, 999, false, &cfg, 10_000 + day - 1));
        assert!(done_with(&h, 1000, false, &cfg, 10_001));
        assert!(done_with(&h, 0, false, &cfg, 10_000 + day));
        // Never while a fetch uses it.
        assert!(!done_with(&h, 5000, true, &cfg, 10_000 + 2 * day));
        // An abandoned download goes; one being waited for stays.
        assert!(done_with(&held(false), 0, false, &cfg, 10_000));
        assert!(!done_with(&held(false), 0, true, &cfg, 10_000));
        // Not seeding: kept for the grace period after its last use.
        let off = SwarmConfig {
            upload_bps: 0,
            ..SwarmConfig::default()
        };
        assert!(!done_with(&h, 0, false, &off, 10_000 + 14 * 60));
        assert!(done_with(&h, 0, false, &off, 10_000 + 15 * 60));
        // Seeding off with upload on (a PC): like not seeding at all.
        let pc = SwarmConfig {
            seed: false,
            grace: Duration::ZERO,
            ..SwarmConfig::default()
        };
        assert!(!pc.seeds());
        assert!(done_with(&h, 0, false, &pc, 10_000));
        assert!(!done_with(&h, 0, true, &pc, 10_000));
        // A ratio of 0 means: done as soon as it completed.
        let zero = SwarmConfig {
            seed_ratio: 0.0,
            ..SwarmConfig::default()
        };
        assert!(done_with(&h, 0, false, &zero, 10_000));
    }
}
