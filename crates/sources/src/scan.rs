//! Every driver source a scan asks, built from the settings, scanned
//! together, and merged into offers the same way in the app and the CLI.
//!
//! 1. [`build`]: Windows Update always; the person's depot when one is
//!    paired; the Microsoft Update Catalog and NVIDIA's lookup when
//!    switched on; the other upstreams a depot indexes (AMD, Intel, the
//!    PC maker, ASUS, SDIO's packs: [`crate::upstreams`]) when any is
//!    switched on; SDIO packs on the PC when switched on and folders are
//!    picked.
//! 2. [`scan_all`]: each source scans on a thread of its own (some do
//!    blocking work while polled) and their results stream in as one
//!    [`ScanEvent`] stream, with a [`ScanEvent::SourceDone`] as each source
//!    finishes. A failing source is a [`ScanEvent::Failed`] and never stops
//!    the others. Dropping the stream stops every source.
//! 3. [`evaluate`]: candidates of switched-off sources are dropped, the same
//!    driver from several sources is kept once (Windows Update, the depot,
//!    the catalog, the device's vendor, SDIO's packs, packs on the PC:
//!    [`detent_catalog::dedupe::prefer_trusted`]),
//!    policy picks at most one offer per device, and ignored devices are set
//!    aside.

use std::{
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use detent_catalog::{CatalogConfig, CatalogSource, NvidiaConfig, NvidiaSource};
use detent_core::{
    CandidateId,
    device::{Candidate, Device, SourceKind},
    policy::{self, Blocklist, Evaluation, OfferedUpdate, PolicyOptions},
    source::{Failure, ScanProgressFn, ScanStep, Source},
};
use detent_sdio::{PackSource, matcher::Target};
use futures::{
    Stream, StreamExt,
    channel::{mpsc, oneshot},
    future::{Either, select},
};

use crate::{
    depot::{DepotSource, Endpoint, client::Client, source::SharedDepot},
    settings::{NvidiaChannel, Settings, UpstreamSwitches},
    upstreams::{LocalUpstreams, SharedUpstreams},
};

/// Where the app and the CLI keep depot downloads (they rarely download:
/// installs go through the helper, which downloads into its own staging).
#[must_use]
pub fn depot_staging() -> std::path::PathBuf {
    crate::settings::default_path()
        .and_then(|p| p.parent().map(|d| d.join("depot")))
        .unwrap_or_else(|| std::env::temp_dir().join("detent-depot"))
}

/// Where the app and the CLI cache the catalog's and NVIDIA's pages:
/// `cache\<name>` next to the settings file
/// (`%LOCALAPPDATA%\Detent\cache\catalog`), so it follows
/// `DETENT_SETTINGS` like the rest of the per-user state. `None`: no cache.
#[must_use]
pub fn page_cache(name: &str) -> Option<PathBuf> {
    page_cache_beside(crate::settings::default_path().as_deref(), name)
}

fn page_cache_beside(settings: Option<&Path>, name: &str) -> Option<PathBuf> {
    Some(settings?.parent()?.join("cache").join(name))
}

/// The catalog's settings for a scan on `target` ([`page_cache`]).
#[must_use]
pub fn catalog_config(target: &Target) -> CatalogConfig {
    let mut cfg = CatalogConfig::new(target.clone());
    cfg.cache = page_cache("catalog");
    cfg
}

/// NVIDIA's settings for a scan on `target` ([`page_cache`]).
#[must_use]
pub fn nvidia_config(target: &Target, studio: bool) -> NvidiaConfig {
    let mut cfg = NvidiaConfig::new(target.clone());
    cfg.cache = page_cache("nvidia");
    cfg.studio = studio;
    cfg
}

/// The depot source for `settings`, if a usable depot is paired.
#[must_use]
pub fn depot_source(settings: &Settings, target: &Target) -> Option<Arc<DepotSource>> {
    let d = settings.depot.as_ref()?;
    let endpoint = Endpoint::parse(&d.url).ok()?;
    Some(Arc::new(DepotSource::new(
        Client::new(endpoint, Some(d.token.clone())),
        target.clone(),
        depot_staging(),
    )))
}

/// The sources `settings` asks for on a PC like `target`, in the order they
/// are trusted (Windows Update first).
#[must_use]
pub fn build(settings: &Settings, target: &Target) -> Vec<Arc<dyn Source>> {
    let s = &settings.sources;
    let mut out: Vec<Arc<dyn Source>> = vec![Arc::new(detent_wu::WindowsUpdateSource::default())];
    if let Some(depot) = depot_source(settings, target) {
        out.push(Arc::new(SharedDepot(depot)));
    }
    if s.catalog {
        out.push(Arc::new(CatalogSource::new(catalog_config(target))));
    }
    if s.nvidia != NvidiaChannel::Off {
        out.push(Arc::new(NvidiaSource::new(nvidia_config(
            target,
            s.nvidia == NvidiaChannel::Studio,
        ))));
    }
    if let Some(u) = upstreams(settings, target) {
        out.push(Arc::new(SharedUpstreams(u)));
    }
    if s.packs_on() {
        out.push(Arc::new(PackSource::new(
            s.pack_folders.clone(),
            target.clone(),
        )));
    }
    out
}

/// The upstreams `settings` switches on, as this process shares them
/// ([`crate::upstreams::shared`]); `None` when all are off.
#[must_use]
pub fn upstreams(settings: &Settings, target: &Target) -> Option<Arc<LocalUpstreams>> {
    let u = &settings.sources.upstreams;
    (*u != UpstreamSwitches::all(false)).then(|| crate::upstreams::shared(u, target))
}

/// Whether candidates from `kind` count under `settings` (a source
/// switched off since the scan started, packs without folders, or a depot
/// unpaired since, are left out).
#[must_use]
pub fn enabled(settings: &Settings, kind: SourceKind) -> bool {
    let s = &settings.sources;
    match kind {
        SourceKind::WindowsUpdate => true,
        SourceKind::Depot => settings.depot.is_some(),
        SourceKind::Catalog => s.catalog,
        SourceKind::Nvidia => s.nvidia != NvidiaChannel::Off,
        SourceKind::Pack => s.packs_on(),
        SourceKind::Upstream => s.upstreams != UpstreamSwitches::all(false),
    }
}

/// Whether `c` counts under `settings`: its source is on and, for a
/// driver Detent found in an upstream itself, that upstream too.
#[must_use]
pub fn counts(settings: &Settings, c: &Candidate) -> bool {
    match &c.source {
        detent_core::device::CandidateSource::Upstream { upstream, .. } => {
            settings.sources.upstreams.on(upstream)
        }
        other => enabled(settings, other.kind()),
    }
}

/// The name a person knows a source by (slot text while it is searched,
/// warnings).
#[must_use]
pub fn source_name(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::WindowsUpdate => "Windows Update",
        SourceKind::Catalog => "Update Catalog",
        SourceKind::Nvidia => "NVIDIA",
        SourceKind::Pack => "Driver packs",
        SourceKind::Depot => "Driver server",
        SourceKind::Upstream => "Vendors",
    }
}

/// One thing a scan reports.
#[derive(Debug, Clone)]
pub enum ScanEvent {
    /// A source found a candidate.
    Found(Box<Candidate>),
    /// A source is doing long-running scan work (e.g. indexing driver packs).
    Progress {
        source: SourceKind,
        step: ScanStep,
        /// `true` once fast work is finished and only background indexing remains.
        background: bool,
    },
    /// A source could not do (part of) its search. Soft: the others go on.
    Failed {
        source: SourceKind,
        failure: Failure,
    },
    /// A source has finished (after its last `Found`/`Failed`).
    SourceDone(SourceKind),
}

/// The events of [`scan_all`]. Dropping it stops every source.
#[derive(Debug)]
pub struct ScanStream {
    rx: mpsc::UnboundedReceiver<ScanEvent>,
    /// Dropped with the stream: each source's thread sees its receiver
    /// cancelled and drops the source's own stream.
    _stop: Vec<oneshot::Sender<()>>,
}

impl Stream for ScanStream {
    type Item = ScanEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<ScanEvent>> {
        self.rx.poll_next_unpin(cx)
    }
}

/// Scans `devices` with every source at once, each on its own thread.
#[must_use]
pub fn scan_all(sources: Vec<Arc<dyn Source>>, devices: Vec<Device>) -> ScanStream {
    let (tx, rx) = mpsc::unbounded();
    let devices = Arc::new(devices);
    let mut stop = Vec::new();
    for src in sources {
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        stop.push(stop_tx);
        let thread_tx = tx.clone();
        let devices = devices.clone();
        let kind = src.kind();
        let work = move || {
            futures::executor::block_on(scan_one(src.as_ref(), &devices, &thread_tx, stop_rx));
        };
        let name = format!("detent-scan-{}", source_name(kind).to_lowercase());
        if let Err(e) = std::thread::Builder::new().name(name).spawn(work) {
            // Report it like any other failure of that source.
            let _ = tx.unbounded_send(ScanEvent::Failed {
                source: kind,
                failure: Failure::new(
                    detent_core::source::FailureKind::Other,
                    format!("couldn't start the search: {e}"),
                    true,
                ),
            });
            let _ = tx.unbounded_send(ScanEvent::SourceDone(kind));
        }
    }
    ScanStream { rx, _stop: stop }
}

async fn scan_one(
    src: &dyn Source,
    devices: &[Device],
    tx: &mpsc::UnboundedSender<ScanEvent>,
    mut stop: oneshot::Receiver<()>,
) {
    let kind = src.kind();
    let ptx = tx.clone();
    let progress: ScanProgressFn = Arc::new(move |step, background| {
        let _ = ptx.unbounded_send(ScanEvent::Progress {
            source: kind,
            step,
            background,
        });
    });
    let mut results = src.scan_reporting(devices, progress);
    loop {
        match select(results.next(), &mut stop).await {
            Either::Left((Some(r), _)) => {
                let ev = match r {
                    Ok(c) => ScanEvent::Found(Box::new(c)),
                    Err(failure) => ScanEvent::Failed {
                        source: kind,
                        failure,
                    },
                };
                if tx.unbounded_send(ev).is_err() {
                    return;
                }
            }
            Either::Left((None, _)) => break,
            // The stream was dropped: stop (dropping `results` cancels the source).
            Either::Right(_) => return,
        }
    }
    let _ = tx.unbounded_send(ScanEvent::SourceDone(kind));
}

/// What a scan's candidates come to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Offers {
    /// Offers (at most one per device) and policy's rejections. Ignored
    /// devices are not in `offered`.
    pub evaluation: Evaluation,
    /// Offers for devices on the ignored list.
    pub ignored: Vec<OfferedUpdate>,
    /// Candidates dropped because a more trusted source offers the same driver.
    pub duplicates: Vec<CandidateId>,
}

/// Detent's own blocklist as the helper last fetched and verified it
/// (`%ProgramData%\Detent\blocklist`, docs/BLOCKLIST.md), so blocked
/// drivers are not offered. Empty when the list is off; the helper enforces
/// it again either way.
fn cached_blocklist() -> Blocklist {
    std::env::var_os("ProgramData")
        .map(|p| {
            detent_blocklist::cached_detent_list(
                &std::path::Path::new(&p)
                    .join("Detent")
                    .join(detent_blocklist::DIR),
            )
        })
        .unwrap_or_default()
}

/// Merges and evaluates `found` for `devices` under `settings`.
#[must_use]
pub fn evaluate(devices: &[Device], found: &[Candidate], settings: &Settings) -> Offers {
    let wanted: Vec<Candidate> = found
        .iter()
        .filter(|c| counts(settings, c))
        .cloned()
        .collect();
    let (kept, duplicates) = detent_catalog::dedupe::prefer_trusted(wanted);
    let mut evaluation =
        policy::evaluate_all(devices, kept, &cached_blocklist(), PolicyOptions::default());
    let (ignored, offered) = evaluation
        .offered
        .into_iter()
        .partition(|o| settings.is_ignored(o.device_name.as_str()));
    evaluation.offered = offered;
    Offers {
        evaluation,
        ignored,
        duplicates,
    }
}

#[cfg(test)]
mod tests {
    use detent_core::fake::{FakeConfig, FakeScenario};
    use futures::executor::block_on;

    use super::*;

    #[test]
    fn page_caches_sit_beside_the_settings_file() {
        // Like the upstreams' cache: `DETENT_SETTINGS=<dir>\settings.json`
        // keeps the catalog's pages in `<dir>\cache\catalog`.
        let settings = Path::new("portable").join("settings.json");
        assert_eq!(
            page_cache_beside(Some(&settings), "catalog"),
            Some(Path::new("portable").join("cache").join("catalog"))
        );
        assert_eq!(page_cache_beside(None, "catalog"), None);
        // The configs use it.
        let t = Target::windows_x64(26100);
        assert_eq!(catalog_config(&t).cache, page_cache("catalog"));
        let n = nvidia_config(&t, true);
        assert_eq!(n.cache, page_cache("nvidia"));
        assert!(n.studio);
        assert_eq!(
            page_cache("nvidia"),
            crate::settings::default_path()
                .and_then(|p| Some(p.parent()?.join("cache").join("nvidia")))
        );
    }

    #[test]
    fn build_follows_the_switches() {
        let t = Target::windows_x64(26100);
        let kinds = |s: &Settings| build(s, &t).iter().map(|x| x.kind()).collect::<Vec<_>>();
        let mut s = Settings::default();
        assert_eq!(
            kinds(&s),
            [
                SourceKind::WindowsUpdate,
                SourceKind::Catalog,
                SourceKind::Nvidia,
                SourceKind::Upstream
            ]
        );
        s.sources.pack_folders.push("D:\\SDIO".into());
        s.sources.catalog = false;
        s.sources.nvidia = NvidiaChannel::Off;
        s.sources.upstreams = UpstreamSwitches::all(false);
        assert_eq!(kinds(&s), [SourceKind::WindowsUpdate, SourceKind::Pack]);
        assert!(!enabled(&s, SourceKind::Upstream));
        // One upstream on is enough.
        s.sources.upstreams.sdio = true;
        assert!(enabled(&s, SourceKind::Upstream));
        s.sources.upstreams.sdio = false;
        // Pairing a depot adds it and switches the local sources off.
        s.sources.driver_packs = true;
        s.sources.catalog = true;
        s.pair_depot(crate::settings::DepotSettings {
            url: "https://depot:443".into(),
            token: "t".into(),
            device_id: "pc".into(),
            name: String::new(),
            notify: true,
            sources_before: None,
        });
        assert_eq!(kinds(&s), [SourceKind::WindowsUpdate, SourceKind::Depot]);
        assert!(enabled(&s, SourceKind::Depot));
        s.unpair_depot();
        assert!(!enabled(&s, SourceKind::Depot));
        assert_eq!(
            kinds(&s),
            [
                SourceKind::WindowsUpdate,
                SourceKind::Catalog,
                SourceKind::Pack
            ]
        );
    }

    #[test]
    fn switched_off_upstreams_do_not_count() {
        let sc = FakeScenario::prototype();
        let d = &sc.devices[0];
        let source = detent_core::device::CandidateSource::Upstream {
            upstream: "intel".into(),
            offer_id: detent_core::ids::DepotOfferId::new("intel:x").unwrap(),
            bundle_sha256: None,
            hardware_id: d.hardware_ids[0].clone(),
        };
        let mut c = sc.candidates[0].clone();
        c.device = d.instance_id.clone();
        c.id = source.candidate_id();
        c.source = source;
        let mut s = Settings::default();
        assert!(counts(&s, &c));
        s.sources.upstreams.intel = false;
        assert!(!counts(&s, &c));
        // Another upstream on keeps the source, not this driver.
        assert!(enabled(&s, SourceKind::Upstream));
        let found = evaluate(&sc.devices, std::slice::from_ref(&c), &s);
        assert!(
            found
                .evaluation
                .offered
                .iter()
                .all(|o| o.candidate.id != c.id)
        );
    }

    #[test]
    fn scan_all_streams_every_source_and_says_when_each_is_done() {
        let sc = FakeScenario::prototype();
        let devices = sc.devices.clone();
        let want = sc.candidates.len();
        let (_inv, sources, _inst) = sc.into_fakes(FakeConfig::instant());
        let n_sources = sources.len();
        let events: Vec<ScanEvent> = block_on(scan_all(sources, devices).collect());
        let found = events
            .iter()
            .filter(|e| matches!(e, ScanEvent::Found(_)))
            .count();
        let done = events
            .iter()
            .filter(|e| matches!(e, ScanEvent::SourceDone(_)))
            .count();
        assert_eq!(found, want);
        assert_eq!(done, n_sources);
    }

    #[test]
    fn evaluate_sets_ignored_devices_aside() {
        let sc = FakeScenario::prototype();
        let mut s = Settings::default();
        let all = evaluate(&sc.devices, &sc.candidates, &s);
        assert!(!all.evaluation.offered.is_empty());
        let name = all.evaluation.offered[0].device_name.as_str().to_owned();
        s.ignored.push(name.clone());
        let some = evaluate(&sc.devices, &sc.candidates, &s);
        assert_eq!(some.ignored.len(), 1);
        assert_eq!(some.ignored[0].device_name.as_str(), name);
        assert_eq!(
            some.evaluation.offered.len() + 1,
            all.evaluation.offered.len()
        );
    }
}
