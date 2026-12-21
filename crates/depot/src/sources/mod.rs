//! The upstream registry: every source the depot can index, built from
//! `depot.toml`.
//!
//! Each upstream lives in its own module (`sources/<upstream>.rs` or
//! `sources/<upstream>/`) and implements [`Indexer`] and [`Fetcher`]
//! (`crate::source`). To add one: a `mod` line below and one entry in
//! [`upstreams`], built with [`Upstream::new`] (which applies the
//! upstream's `enabled` and `store` switches and its schedule).

use std::{fmt, sync::Arc, time::Duration};

use detent_depot_proto::UpstreamKind;

#[cfg(feature = "server")]
use crate::config::{Config, UpstreamSettings};
use crate::source::{Fetcher, Indexer};

// One `mod` line per upstream (cargo fmt keeps them sorted):
pub mod amd;
pub mod asus;
pub mod catalog;
pub mod dell;
pub mod hp;
pub mod intel;
pub mod lenovo;
pub mod nvidia;
pub mod sdio;
// What the Dell, HP and Lenovo upstreams share.
pub(crate) mod oem;
// Indexing packages by the INFs inside them (ASUS motherboards).
pub(crate) mod content;

/// A day, the default refresh schedule.
pub const DAILY: Duration = Duration::from_secs(24 * 3600);

/// Torrent transfer figures for the status page.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct TorrentStats {
    /// Current upload rate, bytes per second.
    pub upload_bps: u64,
    /// Current download rate, bytes per second.
    pub download_bps: u64,
    /// Connected peers.
    pub peers: u32,
    /// Packs downloading now.
    pub downloading: u32,
    /// Packs held for seeding.
    pub seeding: u32,
    /// Bytes of packs on disk (downloading or seeding).
    pub bytes_held: u64,
}

/// An upstream that runs a torrent client reports its figures through this.
pub trait TorrentStatsSource: Send + Sync {
    /// The figures now.
    fn torrent_stats(&self) -> TorrentStats;
}

/// One upstream, ready for the scheduler and the shelf.
#[derive(Clone)]
pub struct Upstream {
    /// Which.
    pub kind: UpstreamKind,
    /// Its indexer.
    pub indexer: Arc<dyn Indexer>,
    /// Its fetcher.
    pub fetcher: Arc<dyn Fetcher>,
    /// Time between scheduled [`Indexer::refresh`] runs.
    pub schedule: Duration,
    /// Indexed at all (`depot.toml`).
    pub enabled: bool,
    /// Payloads may be stored on the shelf (`depot.toml`). An offer is
    /// fetched only if this **and** its `PayloadRef::storable` are true.
    pub store: bool,
    /// Torrent figures, if this upstream runs a torrent client.
    pub torrent: Option<Arc<dyn TorrentStatsSource>>,
}

impl fmt::Debug for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upstream")
            .field("kind", &self.kind)
            .field("schedule", &self.schedule)
            .field("enabled", &self.enabled)
            .field("store", &self.store)
            .field("torrent", &self.torrent.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "server")]
impl Upstream {
    /// An upstream from one value that is both its indexer and its fetcher,
    /// with `depot.toml`'s switches for it applied (`default_schedule` unless
    /// the file sets `refresh_hours`).
    pub fn new<T>(cfg: &Config, upstream: T, default_schedule: Duration) -> Self
    where
        T: Indexer + Fetcher + 'static,
    {
        let kind = Indexer::upstream(&upstream);
        let both = Arc::new(upstream);
        Self::from_parts(
            cfg.upstream(kind),
            kind,
            both.clone(),
            both,
            default_schedule,
        )
    }

    /// An upstream from a separate indexer and fetcher.
    pub fn from_parts(
        settings: UpstreamSettings,
        kind: UpstreamKind,
        indexer: Arc<dyn Indexer>,
        fetcher: Arc<dyn Fetcher>,
        default_schedule: Duration,
    ) -> Self {
        Self {
            kind,
            indexer,
            fetcher,
            schedule: settings.refresh.unwrap_or(default_schedule),
            enabled: settings.enabled,
            store: settings.store,
            torrent: None,
        }
    }

    /// Adds torrent figures for the status page.
    #[must_use]
    pub fn with_torrent(mut self, stats: Arc<dyn TorrentStatsSource>) -> Self {
        self.torrent = Some(stats);
        self
    }
}

/// Every upstream this build has, with `cfg`'s switches applied. Disabled
/// ones are included (the status page lists them) but never run.
#[cfg(feature = "server")]
#[must_use]
pub fn upstreams(cfg: &Config) -> Vec<Upstream> {
    let mut out: Vec<Upstream> = Vec::new();
    let sdio = Arc::new(sdio::SdioUpstream::new(&cfg.torrent));
    out.push(
        Upstream::from_parts(
            cfg.upstream(UpstreamKind::Sdio),
            UpstreamKind::Sdio,
            sdio.clone(),
            sdio.clone(),
            DAILY,
        )
        .with_torrent(sdio),
    );
    out.push(Upstream::new(cfg, catalog::CatalogUpstream::new(), DAILY));
    out.push(Upstream::new(cfg, nvidia::NvidiaUpstream::new(), DAILY));
    out.push(Upstream::new(cfg, amd::AmdUpstream::new(), DAILY));
    // Intel's offers are informational unless `store = true` (its terms).
    let intel_store = cfg.upstream(UpstreamKind::Intel).store;
    out.push(Upstream::new(
        cfg,
        intel::IntelUpstream::new(intel_store),
        DAILY,
    ));
    out.push(Upstream::new(cfg, dell::DellUpstream::new(), DAILY));
    out.push(Upstream::new(cfg, hp::HpUpstream::new(), DAILY));
    out.push(Upstream::new(cfg, lenovo::LenovoUpstream::new(), DAILY));
    out.push(Upstream::new(cfg, asus::AsusUpstream::new(), DAILY));
    out
}
