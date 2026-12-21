//! Every driver source a scan asks, built from the settings, scanned
//! together, and merged into offers the same way in the app and the CLI.
//!
//! 1. [`build`]: Windows Update always; the person's depot when one is
//!    paired; the Microsoft Update Catalog and NVIDIA's lookup when
//!    switched on; SDIO packs when switched on and folders are picked.
//! 2. [`scan_all`]: each source scans on a thread of its own (some do
//!    blocking work while polled) and their results stream in as one
//!    [`ScanEvent`] stream, with a [`ScanEvent::SourceDone`] as each source
//!    finishes. A failing source is a [`ScanEvent::Failed`] and never stops
//!    the others. Dropping the stream stops every source.
//! 3. [`evaluate`]: candidates of switched-off sources are dropped, the same
//!    driver from several sources is kept once (Windows Update over the
//!    depot over the catalog over NVIDIA over packs:
//!    [`detent_catalog::dedupe::prefer_trusted`]),
//!    policy picks at most one offer per device, and ignored devices are set
//!    aside.

use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use detent_catalog::{CatalogConfig, CatalogSource, NvidiaConfig, NvidiaSource};
use detent_core::{
    CandidateId,
    device::{Candidate, Device, SourceKind},
    policy::{self, Blocklist, Evaluation, OfferedUpdate, PolicyOptions},
    source::{Failure, Source},
};
use detent_sdio::{PackSource, matcher::Target};
use futures::{
    Stream, StreamExt,
    channel::{mpsc, oneshot},
    future::{Either, select},
};

use crate::{
    depot::{DepotSource, Endpoint, client::Client, source::SharedDepot},
    settings::{NvidiaChannel, Settings},
};

/// Where the app and the CLI keep depot downloads (they rarely download:
/// installs go through the helper, which downloads into its own staging).
#[must_use]
pub fn depot_staging() -> std::path::PathBuf {
    crate::settings::default_path()
        .and_then(|p| p.parent().map(|d| d.join("depot")))
        .unwrap_or_else(|| std::env::temp_dir().join("detent-depot"))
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
        out.push(Arc::new(CatalogSource::new(CatalogConfig::new(
            target.clone(),
        ))));
    }
    if s.nvidia != NvidiaChannel::Off {
        let mut cfg = NvidiaConfig::new(target.clone());
        cfg.studio = s.nvidia == NvidiaChannel::Studio;
        out.push(Arc::new(NvidiaSource::new(cfg)));
    }
    if s.packs_on() {
        out.push(Arc::new(PackSource::new(
            s.pack_folders.clone(),
            target.clone(),
        )));
    }
    out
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
    }
}

/// One thing a scan reports.
#[derive(Debug, Clone)]
pub enum ScanEvent {
    /// A source found a candidate.
    Found(Box<Candidate>),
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
    let mut results = src.scan(devices);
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

/// Merges and evaluates `found` for `devices` under `settings`.
#[must_use]
pub fn evaluate(devices: &[Device], found: &[Candidate], settings: &Settings) -> Offers {
    let wanted: Vec<Candidate> = found
        .iter()
        .filter(|c| enabled(settings, c.source.kind()))
        .cloned()
        .collect();
    let (kept, duplicates) = detent_catalog::dedupe::prefer_trusted(wanted);
    let mut evaluation = policy::evaluate_all(
        devices,
        kept,
        &Blocklist::default(),
        PolicyOptions::default(),
    );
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
    fn build_follows_the_switches() {
        let t = Target::windows_x64(26100);
        let kinds = |s: &Settings| build(s, &t).iter().map(|x| x.kind()).collect::<Vec<_>>();
        let mut s = Settings::default();
        assert_eq!(
            kinds(&s),
            [
                SourceKind::WindowsUpdate,
                SourceKind::Catalog,
                SourceKind::Nvidia
            ]
        );
        s.sources.pack_folders.push("D:\\SDIO".into());
        s.sources.catalog = false;
        s.sources.nvidia = NvidiaChannel::Off;
        assert_eq!(kinds(&s), [SourceKind::WindowsUpdate, SourceKind::Pack]);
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
