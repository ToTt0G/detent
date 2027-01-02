//! The seam between the depot and each upstream (SDIO, Microsoft Update
//! Catalog, NVIDIA, AMD, Intel, Dell, HP, Lenovo).
//!
//! An [`Indexer`] turns an upstream's catalog into [`IndexedOffer`]s (no
//! payloads downloaded). A [`Fetcher`] turns one offer's [`PayloadRef`] into a
//! bundle on the shelf. Both treat everything upstream sends as untrusted.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use detent_core::{
    ids::{ClassGuid, HardwareId},
    version::{DriverDate, DriverVersion},
};
use detent_depot_proto::{Inventory, UpstreamKind};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};

/// Every upstream, in the order the status page lists them.
pub const ALL_UPSTREAMS: [UpstreamKind; 9] = [
    UpstreamKind::Sdio,
    UpstreamKind::Catalog,
    UpstreamKind::Nvidia,
    UpstreamKind::Amd,
    UpstreamKind::Intel,
    UpstreamKind::Dell,
    UpstreamKind::Hp,
    UpstreamKind::Lenovo,
    UpstreamKind::Asus,
];

/// An upstream's `snake_case` name (`sdio`, `catalog`, ...), as in
/// `depot.toml` and on the wire.
#[must_use]
pub fn upstream_name(upstream: UpstreamKind) -> &'static str {
    match upstream {
        UpstreamKind::Sdio => "sdio",
        UpstreamKind::Catalog => "catalog",
        UpstreamKind::Nvidia => "nvidia",
        UpstreamKind::Amd => "amd",
        UpstreamKind::Intel => "intel",
        UpstreamKind::Dell => "dell",
        UpstreamKind::Hp => "hp",
        UpstreamKind::Lenovo => "lenovo",
        UpstreamKind::Asus => "asus",
    }
}

/// The upstream named `name` (see [`upstream_name`]).
#[must_use]
pub fn parse_upstream(name: &str) -> Option<UpstreamKind> {
    ALL_UPSTREAMS
        .into_iter()
        .find(|u| upstream_name(*u).eq_ignore_ascii_case(name.trim()))
}

/// An upstream failure.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    /// Network or HTTP error (retry later).
    #[error("network: {0}")]
    Network(String),
    /// The upstream sent something we could not parse or that failed a check.
    #[error("bad upstream data: {0}")]
    BadData(String),
    /// Hash mismatch on a download.
    #[error("hash mismatch for {0}")]
    Hash(String),
    /// Local I/O.
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    /// Anything else.
    #[error("{0}")]
    Other(String),
}

/// Which OS builds and architectures an offer's INF section supports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsRange {
    /// `"amd64"`, `"x86"`, `"arm64"`.
    pub arch: String,
    /// Lowest Windows build the INF decorates for (0 = any).
    pub min_build: i32,
    /// Highest build (0 = no upper bound).
    pub max_build: i32,
}

/// One driver package, as an upstream lists it, before matching to a PC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedOffer {
    /// Stable id, unique at this depot: `<upstream>:<upstream id>`.
    pub offer_id: String,
    /// Upstream.
    pub upstream: UpstreamKind,
    /// Hardware and compatible ids the INF lists (normalised upper case).
    pub hardware_ids: Vec<HardwareId>,
    /// OS/arch ranges.
    pub os: Vec<OsRange>,
    /// `DriverVer` version.
    pub version: Option<DriverVersion>,
    /// `DriverVer` date.
    pub date: Option<DriverDate>,
    /// Provider. Untrusted.
    pub provider: Option<String>,
    /// Class GUID.
    pub class_guid: Option<ClassGuid>,
    /// Display title. Untrusted.
    pub title: String,
    /// Titles of the models the package lists, by hardware id, where a
    /// model's title is not `title`. An INF lists many models (one NVIDIA
    /// INF names hundreds of GPUs) and `title` is only its first, so a
    /// device is shown the model it matched ([`IndexedOffer::title_for`]).
    /// Empty when the title names the package (catalog, vendor feeds).
    /// Untrusted.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub model_titles: BTreeMap<HardwareId, String>,
    /// Firmware package.
    pub firmware: bool,
    /// Package-wide effect when uniform across every model in the INF.
    #[serde(
        default,
        skip_serializing_if = "detent_core::PackageEffect::is_unknown"
    )]
    pub effect: detent_core::PackageEffect,
    /// Hardware ids whose model lines in this INF use a null/no-driver
    /// install section (kept per id so mixed INFs stay exact).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub name_only_ids: Vec<HardwareId>,
    /// SDIO-style match quality hints, if the upstream has them
    /// (e.g. SDIO's feature score); `None` otherwise.
    pub score_hint: Option<u32>,
    /// How to get the files.
    pub payload: PayloadRef,
}

impl IndexedOffer {
    /// The title for a device matched on `hwid`: its model's, else
    /// [`IndexedOffer::title`].
    #[must_use]
    pub fn title_for(&self, hwid: &HardwareId) -> &str {
        self.model_titles
            .get(hwid)
            .map_or(&self.title, String::as_str)
    }

    /// The package effect for a device matched on `hwid`.
    #[must_use]
    pub fn effect_for(&self, hwid: &HardwareId) -> detent_core::PackageEffect {
        if self.name_only_ids.contains(hwid) {
            detent_core::PackageEffect::NameOnly
        } else if !self.effect.is_unknown() {
            self.effect
        } else {
            detent_core::effect::known_effect(&self.offer_id, self.provider.as_deref())
        }
    }
}

/// How a fetcher gets an offer's files. Opaque to everything but that
/// upstream's fetcher; stored as JSON in the index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadRef {
    /// Upstream-specific locator (URL, torrent file path, update id, ...).
    pub locator: serde_json::Value,
    /// Upstream download size, if known.
    pub upstream_bytes: Option<u64>,
    /// Whether the depot may store this payload (false: offer is
    /// informational only, e.g. Intel by default).
    pub storable: bool,
}

/// What an indexer run produced.
#[derive(Debug, Default)]
pub struct IndexBatch {
    /// Offers found.
    pub offers: Vec<IndexedOffer>,
    /// True: these offers **replace** every offer this upstream had (a full
    /// index, e.g. a new SDIO torrent). False: merge (on-demand lookups).
    pub replace_all: bool,
}

/// Where a fetch reports its download: `(done, total)` bytes, from any
/// thread. The default goes nowhere (a depot has nobody watching).
#[derive(Clone, Default)]
pub struct Progress(Option<Arc<dyn Fn(u64, u64) + Send + Sync>>);

impl Progress {
    /// Reports to `f`.
    #[must_use]
    pub fn new(f: impl Fn(u64, u64) + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(f)))
    }

    /// `done` of `total` bytes are here.
    pub fn report(&self, done: u64, total: u64) {
        if let Some(f) = &self.0 {
            f(done, total);
        }
    }
}

impl std::fmt::Debug for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Progress").field(&self.0.is_some()).finish()
    }
}

/// Shared context for indexers and fetchers.
#[derive(Debug, Clone)]
pub struct Ctx {
    /// Per-upstream working directory under the depot's data dir
    /// (`<data>/upstreams/<kind>/`), for caches and torrent state.
    pub work_dir: PathBuf,
    /// Where finished bundles go (`<data>/shelf/`).
    pub shelf_dir: PathBuf,
    /// Scratch for downloads and slicing, removed after each fetch.
    pub temp_dir: PathBuf,
    /// HTTP user agent.
    pub user_agent: String,
    /// Told how far [`Fetcher::fetch`]'s download is.
    pub progress: Progress,
}

/// Indexes one upstream.
pub trait Indexer: Send + Sync {
    /// Which upstream.
    fn upstream(&self) -> UpstreamKind;

    /// A scheduled full or incremental index (called on the upstream's
    /// schedule, e.g. daily). Upstreams that are only searchable on demand
    /// return an empty batch.
    fn refresh<'a>(&'a self, ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>>;

    /// On-demand lookups for a subscriber's devices (catalog search by
    /// hardware id, OEM catalogs by model). Called when an inventory arrives
    /// or changes; implementations rate-limit themselves (e.g. each hardware
    /// id at most once a day).
    fn for_inventory<'a>(
        &'a self,
        ctx: &'a Ctx,
        inventory: &'a Inventory,
    ) -> BoxFuture<'a, Result<IndexBatch, SourceError>>;
}

/// A finished bundle on the shelf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// Lowercase hex SHA-256 of the zip.
    pub sha256: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// The zip's path (`<shelf>/<sha256>.zip`).
    pub path: PathBuf,
}

/// Fetches and slices one upstream's payloads.
pub trait Fetcher: Send + Sync {
    /// Which upstream.
    fn upstream(&self) -> UpstreamKind;

    /// Downloads `offer`'s payload and slices it into a bundle (the INF and
    /// every file it references, plus `detent-bundle.json`), written to the
    /// shelf. Must clean up its temp files, and must be cancel-safe.
    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>>;
}

/// Helper for fetchers: the bundle path for a hash.
#[must_use]
pub fn bundle_path(shelf: &Path, sha256: &str) -> PathBuf {
    shelf.join(format!("{sha256}.zip"))
}
