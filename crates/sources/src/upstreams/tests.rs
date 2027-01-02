use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use detent_core::{
    batch::RestorePointRule,
    device::MatchRank,
    fake::FakeScenario,
    ids::{DeviceInstanceId, HardwareId},
    pipeline::ItemState,
    policy::{OfferReason, OfferedUpdate},
    runner::BatchEvent,
    source::BatchHandle,
    version::DriverDate,
};
use detent_depot::source::{Bundle, IndexBatch, OsRange, PayloadRef};
use detent_depot_proto::{Inventory, MatchTarget, SystemInfo};
use futures::executor::block_on;

use super::{prepare::PreparingRunner, *};

const HWID: &str = r"PCI\VEN_1002&DEV_73BF&SUBSYS_0E3A1002";
const BROAD: &str = r"PCI\VEN_1002&DEV_73BF";

fn device() -> Device {
    let mut d = FakeScenario::prototype().devices[0].clone();
    d.instance_id = DeviceInstanceId::new(r"PCI\VEN_1002&DEV_73BF\4&1&0&0008").unwrap();
    d.hardware_ids = vec![
        HardwareId::new(HWID).unwrap(),
        HardwareId::new(BROAD).unwrap(),
    ];
    d.compatible_ids = vec![HardwareId::new(r"PCI\CC_030000").unwrap()];
    d.problem_code = None;
    d.extensions.clear();
    if let Some(i) = d.installed.as_mut() {
        i.version = Some("31.0.1.1".parse().unwrap());
        i.date = DriverDate::new(2024, 1, 1).ok();
        // Installed on the broad id, so offers for either id may replace it.
        i.match_rank = Some(MatchRank::HardwareId(1));
    }
    d
}

fn inventory(devices: Vec<Device>) -> Inventory {
    Inventory {
        devices,
        target: MatchTarget {
            major: 10,
            minor: 0,
            build: 26100,
            arch: "amd64".into(),
            laptop: false,
            marker: String::new(),
        },
        system: SystemInfo::default(),
        include_firmware: false,
    }
}

fn offer(id: &str, hwid: &str, version: &str, date: (u16, u8, u8)) -> IndexedOffer {
    IndexedOffer {
        offer_id: id.into(),
        upstream: UpstreamKind::Amd,
        hardware_ids: vec![HardwareId::new(hwid).unwrap()],
        os: vec![OsRange {
            arch: "amd64".into(),
            min_build: 0,
            max_build: 0,
        }],
        version: version.parse().ok(),
        date: DriverDate::new(date.0, date.1, date.2).ok(),
        provider: Some("Advanced Micro Devices, Inc.\u{202e}".into()),
        class_guid: None,
        title: "AMD Radeon\u{0007} driver".into(),
        model_titles: Default::default(),
        firmware: false,
        effect: Default::default(),
        name_only_ids: Default::default(),
        score_hint: None,
        payload: PayloadRef {
            locator: serde_json::json!({}),
            upstream_bytes: Some(1_500_000_000),
            storable: true,
        },
    }
}

fn temp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "detent-upstreams-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn ctx(dir: &Path) -> Ctx {
    Ctx {
        work_dir: dir.join("amd"),
        shelf_dir: dir.join("intake"),
        temp_dir: dir.join("tmp"),
        progress: Progress::default(),
        user_agent: "test".into(),
    }
}

/// A feed that counts its reads and can fail.
#[derive(Default)]
struct Feed {
    offers: Vec<IndexedOffer>,
    reads: AtomicUsize,
    fail: AtomicBool,
}

impl Indexer for Feed {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Amd
    }

    fn refresh<'a>(&'a self, _ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let r = if self.fail.load(Ordering::SeqCst) {
            Err(SourceError::Network("offline".into()))
        } else {
            Ok(IndexBatch {
                offers: self.offers.clone(),
                replace_all: true,
            })
        };
        futures::future::ready(r).boxed()
    }

    fn for_inventory<'a>(
        &'a self,
        _ctx: &'a Ctx,
        _inventory: &'a Inventory,
    ) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        futures::future::ready(Ok(IndexBatch::default())).boxed()
    }
}

#[test]
fn feeds_are_read_once_per_ttl_and_fall_back_to_an_old_copy() {
    let dir = temp("feed");
    let ctx = ctx(&dir);
    let inv = inventory(vec![device()]);
    let ids = wanted_ids(&inv);
    let feed = Arc::new(Feed {
        offers: vec![
            offer("amd:a", BROAD, "32.0.1.1", (2026, 1, 1)),
            offer(
                "amd:other",
                r"PCI\VEN_1002&DEV_FFFF",
                "32.0.1.1",
                (2026, 1, 1),
            ),
        ],
        ..Feed::default()
    });
    let find_with = |ttl| Find::Feed(feed.clone(), ttl);
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let run = |f: &Find| rt.block_on(find(f, &ctx, &inv, &ids));

    // First scan reads the feed and keeps only offers for this PC's ids.
    let got = run(&find_with(FEED_TTL)).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].offer_id, "amd:a");
    assert_eq!(feed.reads.load(Ordering::SeqCst), 1);
    // Within the TTL: from the cache, even with the feed down.
    feed.fail.store(true, Ordering::SeqCst);
    assert_eq!(run(&find_with(FEED_TTL)).unwrap().len(), 1);
    assert_eq!(feed.reads.load(Ordering::SeqCst), 1);
    // Past it: read again; it fails, so the old copy is used.
    assert_eq!(run(&find_with(Duration::ZERO)).unwrap().len(), 1);
    assert_eq!(feed.reads.load(Ordering::SeqCst), 2);
    // Read again when it works, and the copy is renewed.
    feed.fail.store(false, Ordering::SeqCst);
    assert_eq!(run(&find_with(Duration::ZERO)).unwrap().len(), 1);
    assert_eq!(feed.reads.load(Ordering::SeqCst), 3);
    assert!(read_feed(&ctx.work_dir, FEED_TTL).unwrap().1);
    // No copy and no feed: the failure.
    std::fs::remove_dir_all(&ctx.work_dir).unwrap();
    feed.fail.store(true, Ordering::SeqCst);
    assert!(run(&find_with(FEED_TTL)).is_err());
    // A copy from the future (the clock went back) is stale.
    std::fs::create_dir_all(&ctx.work_dir).unwrap();
    std::fs::write(
        ctx.work_dir.join("feed.json"),
        format!(r#"{{"fetched_at":{},"offers":[]}}"#, now() + 3600),
    )
    .unwrap();
    assert!(!read_feed(&ctx.work_dir, FEED_TTL).unwrap().1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn offers_become_candidates_best_first() {
    let d = device();
    let inv = inventory(vec![d.clone()]);
    let mut firmware = offer("amd:fw", HWID, "40.0.0.0", (2026, 6, 1));
    firmware.firmware = true;
    let mut unsliceable = offer("amd:big", HWID, "39.0.0.0", (2026, 5, 1));
    unsliceable.payload.storable = false;
    let offers = vec![
        offer("amd:old", BROAD, "30.0.0.0", (2023, 1, 1)),
        offer("amd:new", BROAD, "32.0.21025.1", (2026, 3, 1)),
        offer("amd:older-specific", HWID, "31.0.0.5", (2023, 6, 1)),
        firmware,
        unsliceable,
    ];
    let got = candidates_for(&inv, &offers);
    assert_eq!(got.len(), 1, "{got:?}");
    let (c, o) = &got[0];
    assert_eq!(o.offer_id, "amd:new");
    assert_eq!(c.device, d.instance_id);
    assert_eq!(
        c.id,
        CandidateId::upstream(&DepotOfferId::new("amd:new").unwrap())
    );
    assert!(matches!(
        &c.source,
        CandidateSource::Upstream { upstream, offer_id, bundle_sha256: None, hardware_id }
            if upstream == "amd" && offer_id.as_str() == "amd:new" && hardware_id.as_str() == BROAD
    ));
    assert_eq!(c.match_rank, Some(MatchRank::HardwareId(1)));
    assert_eq!(c.signer, SignerClass::Attestation);
    assert_eq!(c.size_bytes, 1_500_000_000);
    assert_eq!(c.provider.as_deref(), Some("Advanced Micro Devices, Inc."));
    assert_eq!(c.title.as_str(), "AMD Radeon driver");
    // Nothing newer than what is installed: nothing.
    let none = candidates_for(&inv, &offers[..1]);
    assert!(none.is_empty());
}

#[test]
fn a_candidate_names_the_model_it_matched() {
    // One INF for many models: the device's own model, not the first.
    let inv = inventory(vec![device()]);
    let mut o = offer("sdio:p.7z/a/b.inf", BROAD, "31.0.2.0", (2025, 2, 1));
    o.upstream = UpstreamKind::Sdio;
    o.title = "AMD Radeon RX 6400".into();
    o.hardware_ids
        .insert(0, HardwareId::new(r"PCI\VEN_1002&DEV_743F").unwrap());
    o.model_titles.insert(
        HardwareId::new(BROAD).unwrap(),
        "AMD Radeon RX 6800\u{0007}".into(),
    );
    let got = candidates_for(&inv, &[o]);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0.title.as_str(), "AMD Radeon RX 6800");
}

#[test]
fn labels() {
    assert_eq!(upstream_label("sdio"), "SDIO packs");
    assert_eq!(upstream_label("asus"), "ASUS");
    assert_eq!(upstream_label("???"), "Vendor");
    assert_eq!(LOCAL_UPSTREAMS.len(), 7);
    assert!(Upstream::real(UpstreamKind::Catalog).is_none());
    assert!(
        LOCAL_UPSTREAMS
            .into_iter()
            .all(|k| Upstream::real(k).is_some())
    );
}

/// A fetcher that writes a tiny bundle, or fails.
struct Maker {
    fail: bool,
    fetches: AtomicUsize,
}

impl Maker {
    fn new(fail: bool) -> Self {
        Self {
            fail,
            fetches: AtomicUsize::new(0),
        }
    }
}

impl Fetcher for Maker {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Amd
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let r = if self.fail {
            Err(SourceError::Network("AMD said no".into()))
        } else {
            let pkg = ctx
                .temp_dir
                .join(format!("pkg-{}", offer.offer_id.replace(':', "-")));
            std::fs::create_dir_all(&pkg).unwrap();
            std::fs::write(
                pkg.join("a.inf"),
                "[Version]\r\nSignature=\"$Windows NT$\"\r\nCatalogFile=a.cat\r\n",
            )
            .unwrap();
            std::fs::write(pkg.join("a.cat"), b"cat").unwrap();
            detent_depot::bundle::write_bundle(
                &ctx.shelf_dir,
                &pkg.join("a.inf"),
                &offer.offer_id,
                UpstreamKind::Amd,
                detent_depot_proto::Provenance {
                    source: "test".into(),
                    upstream_sha256: None,
                    fetched_at: String::new(),
                },
            )
        };
        futures::future::ready(r).boxed()
    }
}

/// Records the plan it was given, and finishes at once.
#[derive(Default)]
struct Recorder(Mutex<Vec<BatchPlan>>);

impl BatchRunner for Recorder {
    fn run(&self, plan: BatchPlan) -> (BoxFuture<'static, ()>, BatchHandle) {
        let n = plan.items.len();
        self.0.lock().unwrap().push(plan);
        let (tx, events) = mpsc::unbounded();
        let (control, _rx) = mpsc::unbounded();
        let mut report = super::prepare::report_of(&[]);
        report.summary.done = n;
        let _ = tx.unbounded_send(BatchEvent::Finished(report));
        (
            futures::future::ready(()).boxed(),
            BatchHandle { events, control },
        )
    }
}

use detent_core::{BatchPlan, source::BatchRunner};

fn local(dir: &Path, fail: bool) -> Arc<LocalUpstreams> {
    let feed = Arc::new(Feed {
        offers: vec![offer("amd:new", BROAD, "32.0.21025.1", (2026, 3, 1))],
        ..Feed::default()
    });
    Arc::new(
        LocalUpstreams::new(
            vec![Upstream {
                kind: UpstreamKind::Amd,
                find: Find::Feed(feed, FEED_TTL),
                fetcher: Arc::new(Maker::new(fail)),
            }],
            Target::windows_x64(26100),
            dir.join("cache"),
            dir.join("intake"),
        )
        .with_system(SystemFacts::default()),
    )
}

fn offered(c: Candidate, d: &Device) -> OfferedUpdate {
    OfferedUpdate {
        candidate: c,
        device_name: d.name.clone(),
        installed_version: None,
        category: detent_core::Category::Display,
        tier: detent_core::Tier::Normal,
        reason: OfferReason::Newer,
    }
}

fn scan(u: &Arc<LocalUpstreams>, d: &Device) -> Vec<Candidate> {
    let found: Vec<_> = block_on(u.scan_by_upstream(std::slice::from_ref(d)).collect());
    assert_eq!(found.len(), 1);
    found.into_iter().next().unwrap().1.unwrap()
}

#[test]
fn the_runner_prepares_bundles_before_the_batch() {
    let dir = temp("runner");
    let d = device();
    let u = local(&dir, false);
    let cands = scan(&u, &d);
    assert_eq!(cands.len(), 1);
    let inner = Arc::new(Recorder::default());
    let before_calls = Arc::new(AtomicUsize::new(0));
    let b = before_calls.clone();
    let runner = PreparingRunner::new(
        inner.clone(),
        u.clone(),
        Arc::new(move || {
            b.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
    );
    let plan = BatchPlan {
        items: vec![offered(cands[0].clone(), &d)],
        excluded: Vec::new(),
        restore_point: RestorePointRule::Recommended,
    };
    let (fut, handle) = runner.run(plan);
    block_on(fut);
    let events: Vec<BatchEvent> = block_on(handle.events.collect());
    assert_eq!(before_calls.load(Ordering::SeqCst), 1);
    // The helper's runner got the candidate with its bundle's hash, and
    // the bundle was in the intake folder meanwhile (removed afterwards).
    let plans = inner.0.lock().unwrap();
    let CandidateSource::Upstream {
        bundle_sha256: Some(sha),
        ..
    } = &plans[0].items[0].candidate.source
    else {
        panic!("not prepared: {:?}", plans[0].items[0].candidate.source);
    };
    assert_eq!(plans[0].items[0].candidate.id, cands[0].id);
    assert!(
        !dir.join("intake")
            .join(format!("{}.zip", sha.as_str()))
            .exists()
    );
    assert!(matches!(
        events.first(),
        // The size is not known yet: an unknown total.
        Some(BatchEvent::Item(v)) if v.state == ItemState::Downloading { done: 0, total: 0 }
    ));
    assert!(matches!(events.last(), Some(BatchEvent::Finished(r)) if r.summary.done == 1));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_driver_that_cannot_be_prepared_fails_alone() {
    let dir = temp("runner-fail");
    let d = device();
    let u = local(&dir, true);
    let cands = scan(&u, &d);
    let inner = Arc::new(Recorder::default());
    let runner = PreparingRunner::new(inner.clone(), u.clone(), Arc::new(|| Ok(())));
    let wu = FakeScenario::prototype().candidates[0].clone();
    let plan = BatchPlan {
        items: vec![offered(cands[0].clone(), &d), offered(wu.clone(), &d)],
        excluded: Vec::new(),
        restore_point: RestorePointRule::Recommended,
    };
    let (fut, handle) = runner.run(plan);
    block_on(fut);
    let events: Vec<BatchEvent> = block_on(handle.events.collect());
    // The rest of the batch ran without it...
    let plans = inner.0.lock().unwrap();
    assert_eq!(plans[0].items.len(), 1);
    assert_eq!(plans[0].items[0].candidate.id, wu.id);
    // ...and the report says it failed, with the upstream's reason.
    let Some(BatchEvent::Finished(r)) = events.last() else {
        panic!("{events:?}");
    };
    assert_eq!(r.summary.failed, 1);
    assert!(r.items.iter().any(|v| v.id == cands[0].id
        && matches!(&v.state, ItemState::Failed { message, .. } if message.contains("AMD said no"))));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_candidate_from_no_scan_cannot_be_prepared() {
    let dir = temp("unknown");
    let u = local(&dir, false);
    let d = device();
    let other = temp("other");
    let mut c = scan(&local(&other, false), &d).remove(0);
    c.device = d.instance_id;
    let e = block_on(u.prepare(&c, Progress::default())).unwrap_err();
    assert!(e.message.contains("Search again"), "{e:?}");
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&other).unwrap();
}

#[test]
fn preparing_reports_bytes_and_time_left() {
    use detent_core::{eta::Eta, runner::BatchEvent};

    let mut items = FakeScenario::prototype();
    let d = items.devices.remove(0);
    let mut a = offered(items.candidates[0].clone(), &d);
    a.candidate.size_bytes = 1_000;
    let mut b = offered(items.candidates[1].clone(), &d);
    b.candidate.size_bytes = 500;
    let mut m = super::prepare::Meter::new(&[a.clone(), b.clone()]);
    let first = m.at(&a.candidate.id, 0, 1_000).unwrap();
    assert!(matches!(
        &first,
        BatchEvent::Progress { downloaded_bytes: 0, total_bytes: 1_500, eta: Eta::Measuring, downloads }
            if downloads[0].total == 1_000
    ));
    // At most ten a second, but the end is always told.
    assert!(m.at(&a.candidate.id, 10, 1_000).is_none());
    assert!(m.at(&a.candidate.id, 1_000, 1_000).is_some());
    // An unknown size is no progress.
    assert!(m.at(&a.candidate.id, 10, 0).is_none());
    m.finished(&a.candidate.id, 1_000, false);
    assert!(matches!(
        m.at(&b.candidate.id, 250, 500).unwrap(),
        BatchEvent::Progress {
            downloaded_bytes: 1_250,
            total_bytes: 1_500,
            ..
        }
    ));
    // A failed download leaves the batch; what it fetched still counts
    // toward the rate, its size no longer toward the total.
    m.finished(&b.candidate.id, 500, true);
    let mut c = offered(items.candidates[2].clone(), &d);
    c.candidate.size_bytes = 100;
    let mut m2 = super::prepare::Meter::new(&[a.clone(), c.clone()]);
    m2.at(&a.candidate.id, 300, 1_000).unwrap();
    m2.finished(&a.candidate.id, 1_000, true);
    assert!(matches!(
        m2.at(&c.candidate.id, 0, 100).unwrap(),
        BatchEvent::Progress {
            downloaded_bytes: 300,
            total_bytes: 400,
            ..
        }
    ));
}

#[test]
fn preparing_runner_deduplicates_shared_offer_id() {
    let dir = temp("runner-dedupe");
    let d1 = device();
    let mut d2 = device();
    d2.instance_id = DeviceInstanceId::new(r"PCI\VEN_1002&DEV_73BF\4&1&0&0009").unwrap();

    let feed = Arc::new(Feed {
        offers: vec![offer("amd:shared", BROAD, "32.0.21025.1", (2026, 3, 1))],
        ..Feed::default()
    });
    let maker = Arc::new(Maker::new(false));
    let u = Arc::new(
        LocalUpstreams::new(
            vec![Upstream {
                kind: UpstreamKind::Amd,
                find: Find::Feed(feed, FEED_TTL),
                fetcher: maker.clone(),
            }],
            Target::windows_x64(26100),
            dir.join("cache"),
            dir.join("intake"),
        )
        .with_system(SystemFacts::default()),
    );

    let found: Vec<_> = block_on(u.scan_by_upstream(&[d1.clone(), d2.clone()]).collect());
    let cands =
        detent_core::policy::qualify_shared_ids(found.into_iter().next().unwrap().1.unwrap());
    assert_eq!(cands.len(), 2);

    let inner = Arc::new(Recorder::default());
    let runner = PreparingRunner::new(inner.clone(), u.clone(), Arc::new(|| Ok(())));
    let plan = BatchPlan {
        items: vec![
            offered(cands[0].clone(), &d1),
            offered(cands[1].clone(), &d2),
        ],
        excluded: Vec::new(),
        restore_point: RestorePointRule::Recommended,
    };
    let (fut, handle) = runner.run(plan);
    block_on(fut);
    let _events: Vec<BatchEvent> = block_on(handle.events.collect());

    // Fetched and sliced once, reused by both devices.
    assert_eq!(maker.fetches.load(Ordering::SeqCst), 1);
    let plans = inner.0.lock().unwrap();
    assert_eq!(plans[0].items.len(), 2);
    let sha0 = match &plans[0].items[0].candidate.source {
        CandidateSource::Upstream {
            bundle_sha256: Some(s),
            ..
        } => s.clone(),
        other => panic!("not prepared: {other:?}"),
    };
    let sha1 = match &plans[0].items[1].candidate.source {
        CandidateSource::Upstream {
            bundle_sha256: Some(s),
            ..
        } => s.clone(),
        other => panic!("not prepared: {other:?}"),
    };
    assert_eq!(sha0, sha1);
    std::fs::remove_dir_all(&dir).unwrap();
}
