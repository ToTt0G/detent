//! `LocalUpstreams` against fake upstreams, through the same `scan_all` the
//! app and the CLI use: candidates stream as each upstream answers, a
//! failing upstream fails alone, a feed is cached, and a candidate becomes a
//! bundle in the intake folder.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use detent_core::{
    device::{CandidateSource, Device, MatchRank, SourceKind},
    fake::FakeScenario,
    ids::{DeviceInstanceId, HardwareId},
    version::DriverDate,
};
use detent_depot::source::{
    Bundle, Ctx, Fetcher, IndexBatch, IndexedOffer, Indexer, OsRange, PayloadRef, SourceError,
};
use detent_depot_proto::{Inventory, Provenance, UpstreamKind};
use detent_sources::{
    ScanEvent, scan_all,
    upstreams::{FEED_TTL, Find, LocalUpstreams, SharedUpstreams, Upstream},
};
use detent_wu::system::SystemFacts;
use futures::{FutureExt, StreamExt, executor::block_on, future::BoxFuture};
use sha2::{Digest, Sha256};

const GPU: &str = r"PCI\VEN_1002&DEV_73BF";
const WIFI: &str = r"PCI\VEN_8086&DEV_2723";

fn device(instance: &str, hwid: &str) -> Device {
    let mut d = FakeScenario::prototype().devices[0].clone();
    d.instance_id = DeviceInstanceId::new(instance).unwrap();
    d.hardware_ids = vec![HardwareId::new(hwid).unwrap()];
    d.compatible_ids.clear();
    d.problem_code = None;
    d.extensions.clear();
    if let Some(i) = d.installed.as_mut() {
        i.version = Some("1.0.0.0".parse().unwrap());
        i.date = DriverDate::new(2020, 1, 1).ok();
        i.match_rank = Some(MatchRank::HardwareId(0));
    }
    d
}

fn offer(upstream: UpstreamKind, id: &str, hwid: &str) -> IndexedOffer {
    IndexedOffer {
        offer_id: id.into(),
        upstream,
        hardware_ids: vec![HardwareId::new(hwid).unwrap()],
        os: vec![OsRange {
            arch: "amd64".into(),
            min_build: 0,
            max_build: 0,
        }],
        version: "2.0.0.0".parse().ok(),
        date: DriverDate::new(2026, 1, 1).ok(),
        provider: Some("Vendor".into()),
        class_guid: None,
        title: format!("{id} driver"),
        model_titles: Default::default(),
        firmware: false,
        score_hint: None,
        payload: PayloadRef {
            locator: serde_json::json!({}),
            upstream_bytes: Some(1000),
            storable: true,
        },
    }
}

/// A fake upstream: a feed or a per-PC lookup, maybe slow, maybe down.
struct Fake {
    kind: UpstreamKind,
    offers: Vec<IndexedOffer>,
    delay: Duration,
    down: AtomicBool,
}

impl Fake {
    fn new(kind: UpstreamKind, offers: Vec<IndexedOffer>, delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            kind,
            offers,
            delay,
            down: AtomicBool::new(false),
        })
    }

    fn answer(&self) -> BoxFuture<'_, Result<IndexBatch, SourceError>> {
        async move {
            tokio::time::sleep(self.delay).await;
            if self.down.load(Ordering::SeqCst) {
                return Err(SourceError::Network("connection refused".into()));
            }
            Ok(IndexBatch {
                offers: self.offers.clone(),
                replace_all: true,
            })
        }
        .boxed()
    }
}

impl Indexer for Fake {
    fn upstream(&self) -> UpstreamKind {
        self.kind
    }

    fn refresh<'a>(&'a self, _ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        self.answer()
    }

    fn for_inventory<'a>(
        &'a self,
        _ctx: &'a Ctx,
        _inventory: &'a Inventory,
    ) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        self.answer()
    }
}

impl Fetcher for Fake {
    fn upstream(&self) -> UpstreamKind {
        self.kind
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        async move {
            let pkg = ctx.temp_dir.join("pkg");
            std::fs::create_dir_all(&pkg)?;
            std::fs::write(
                pkg.join("w.inf"),
                "[Version]\r\nSignature=\"$Windows NT$\"\r\nCatalogFile=w.cat\r\n",
            )?;
            std::fs::write(pkg.join("w.cat"), b"not a real catalog")?;
            let b = detent_depot::bundle::write_bundle(
                &ctx.shelf_dir,
                &pkg.join("w.inf"),
                &offer.offer_id,
                self.kind,
                Provenance {
                    source: "fake".into(),
                    upstream_sha256: None,
                    fetched_at: String::new(),
                },
            );
            let _ = std::fs::remove_dir_all(&pkg);
            b
        }
        .boxed()
    }
}

fn upstream(fake: &Arc<Fake>, feed: bool) -> Upstream {
    Upstream {
        kind: fake.kind,
        find: if feed {
            Find::Feed(fake.clone(), FEED_TTL)
        } else {
            Find::PerPc(fake.clone())
        },
        fetcher: fake.clone(),
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "detent-local-upstreams-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Everything one scan reported, with when.
fn scan(u: &Arc<LocalUpstreams>, devices: &[Device]) -> Vec<(Duration, ScanEvent)> {
    let start = Instant::now();
    block_on(
        scan_all(vec![Arc::new(SharedUpstreams(u.clone()))], devices.to_vec())
            .map(|e| (start.elapsed(), e))
            .collect(),
    )
}

#[test]
fn local_upstreams_stream_cache_and_prepare() {
    let dir = TempDir::new();
    let devices = [
        device(r"PCI\VEN_1002&DEV_73BF\4&1&0&0008", GPU),
        device(r"PCI\VEN_8086&DEV_2723\4&2&0&00E0", WIFI),
    ];
    // AMD: a feed, quick. Dell: asked about this PC, slow. Lenovo: down.
    let amd = Fake::new(
        UpstreamKind::Amd,
        vec![
            offer(UpstreamKind::Amd, "amd:gpu", GPU),
            offer(UpstreamKind::Amd, "amd:other", r"PCI\VEN_1002&DEV_FFFF"),
        ],
        Duration::ZERO,
    );
    let dell = Fake::new(
        UpstreamKind::Dell,
        vec![offer(UpstreamKind::Dell, "dell:wifi", WIFI)],
        Duration::from_millis(400),
    );
    let lenovo = Fake::new(UpstreamKind::Lenovo, Vec::new(), Duration::ZERO);
    lenovo.down.store(true, Ordering::SeqCst);
    let u = Arc::new(
        LocalUpstreams::new(
            vec![
                upstream(&amd, true),
                upstream(&dell, false),
                upstream(&lenovo, false),
            ],
            detent_sources::target::this_pc(),
            dir.path().join("cache"),
            dir.path().join("intake"),
        )
        .with_system(SystemFacts::default()),
    );

    let events = scan(&u, &devices);
    let found: Vec<_> = events
        .iter()
        .filter_map(|(t, e)| match e {
            ScanEvent::Found(c) => Some((*t, c.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(found.len(), 2, "{events:?}");
    let (t_amd, c_amd) = &found[0];
    let (t_dell, c_dell) = &found[1];
    // Streamed: AMD's candidate came before Dell answered.
    assert!(
        matches!(&c_amd.source, CandidateSource::Upstream { upstream, .. } if upstream == "amd"),
        "{c_amd:?}"
    );
    assert!(t_amd < &Duration::from_millis(300), "{t_amd:?}");
    assert!(t_dell >= &Duration::from_millis(400), "{t_dell:?}");
    assert!(
        matches!(&c_dell.source, CandidateSource::Upstream { upstream, .. } if upstream == "dell")
    );
    assert_eq!(c_dell.device, devices[1].instance_id);
    // Lenovo's failure is reported, and named.
    assert!(events.iter().any(|(_, e)| matches!(e,
        ScanEvent::Failed { source: SourceKind::Upstream, failure } if failure.message.starts_with("Lenovo:"))));
    assert!(matches!(
        events.last(),
        Some((_, ScanEvent::SourceDone(SourceKind::Upstream)))
    ));

    // The feed is cached: AMD going down changes nothing for a day.
    amd.down.store(true, Ordering::SeqCst);
    let again = scan(&u, &devices[..1]);
    assert!(
        again
            .iter()
            .any(|(_, e)| matches!(e, ScanEvent::Found(c) if c.id == c_amd.id))
    );
    assert!(
        dir.path()
            .join("cache")
            .join("amd")
            .join("feed.json")
            .is_file()
    );

    // Installing starts with a bundle in the intake folder, named by its hash.
    let sha = block_on(u.prepare(c_dell, detent_depot::source::Progress::default())).unwrap();
    let path = u.intake().join(format!("{}.zip", sha.as_str()));
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(hex(&Sha256::digest(&bytes)), sha.as_str());
    u.discard(&sha);
    assert!(!path.exists());
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
