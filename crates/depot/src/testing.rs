//! Test helpers: a fake upstream that indexes fixture offers and slices a
//! tiny fixture package, and a depot in a temp folder.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use detent_core::{
    device::{Device, InstalledDriver, MatchRank, SignerClass, UntrustedText},
    ids::{DeviceInstanceId, HardwareId},
    version::DriverDate,
};
use detent_depot_proto::{Inventory, MatchTarget, Provenance, SystemInfo, UpstreamKind};
use futures::{FutureExt, future::BoxFuture};

use crate::{
    bundle::write_bundle,
    config::Config,
    depot::Depot,
    source::{
        Bundle, Ctx, Fetcher, IndexBatch, IndexedOffer, Indexer, OsRange, PayloadRef, SourceError,
    },
    sources::{DAILY, Upstream},
    store::{Db, Store},
};

/// The fixture device's hardware id.
pub(crate) const HWID: &str = "PCI\\VEN_8086&DEV_2725&SUBSYS_00248086";

/// A fixture offer for [`HWID`].
pub(crate) fn fixture_offer(n: u32, date: &str) -> IndexedOffer {
    IndexedOffer {
        offer_id: format!("sdio:wifi-{n}"),
        upstream: UpstreamKind::Sdio,
        hardware_ids: vec![HardwareId::new(HWID).unwrap()],
        os: vec![OsRange {
            arch: "amd64".into(),
            min_build: 0,
            max_build: 0,
        }],
        version: Some(format!("{n}.0.0.0").parse().unwrap()),
        date: Some(DriverDate::parse(date).unwrap()),
        provider: Some("Intel".into()),
        class_guid: None,
        title: format!("Intel Wi-Fi {n}"),
        model_titles: Default::default(),
        firmware: false,
        effect: Default::default(),
        name_only_ids: Default::default(),
        score_hint: Some(1),
        payload: PayloadRef {
            locator: serde_json::json!({ "n": n }),
            upstream_bytes: Some(4096),
            storable: true,
        },
    }
}

#[derive(Default)]
struct State {
    offers: Mutex<Vec<IndexedOffer>>,
    fetches: AtomicUsize,
    fail: AtomicBool,
    fetched: tokio::sync::Notify,
}

/// An upstream (as SDIO) with fixture offers and a fixture package.
#[derive(Clone)]
pub(crate) struct FakeUpstream(Arc<State>);

impl FakeUpstream {
    /// Two offers for [`HWID`]: `sdio:wifi-1` (2024) and `sdio:wifi-2` (2026).
    pub(crate) fn new() -> Self {
        let s = State::default();
        *s.offers.lock().unwrap() = vec![
            fixture_offer(1, "2024-01-01"),
            fixture_offer(2, "2026-01-01"),
        ];
        Self(Arc::new(s))
    }

    /// Replaces what the next index returns.
    pub(crate) fn set_offers(&self, offers: Vec<IndexedOffer>) {
        *self.0.offers.lock().unwrap() = offers;
    }

    /// Makes fetches fail.
    pub(crate) fn fail_fetches(&self, fail: bool) {
        self.0.fail.store(fail, Ordering::SeqCst);
    }

    /// Waits until at least `n` fetches have finished.
    pub(crate) async fn wait_fetches(&self, n: usize) {
        loop {
            let notified = self.0.fetched.notified();
            if self.0.fetches.load(Ordering::SeqCst) >= n {
                return;
            }
            tokio::time::timeout(std::time::Duration::from_secs(10), notified)
                .await
                .expect("fetch did not finish");
        }
    }

    /// This fake as a registered upstream.
    pub(crate) fn upstream(&self, cfg: &Config) -> Upstream {
        Upstream::new(cfg, self.clone(), DAILY)
    }
}

impl std::fmt::Debug for FakeUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeUpstream")
    }
}

impl Indexer for FakeUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Sdio
    }

    fn refresh<'a>(&'a self, _ctx: &'a Ctx) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        let offers = self.0.offers.lock().unwrap().clone();
        async move {
            Ok(IndexBatch {
                offers,
                replace_all: true,
            })
        }
        .boxed()
    }

    fn for_inventory<'a>(
        &'a self,
        _ctx: &'a Ctx,
        _inventory: &'a Inventory,
    ) -> BoxFuture<'a, Result<IndexBatch, SourceError>> {
        async { Ok(IndexBatch::default()) }.boxed()
    }
}

impl Fetcher for FakeUpstream {
    fn upstream(&self) -> UpstreamKind {
        UpstreamKind::Sdio
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a Ctx,
        offer: &'a IndexedOffer,
    ) -> BoxFuture<'a, Result<Bundle, SourceError>> {
        async move {
            let r = if self.0.fail.load(Ordering::SeqCst) {
                Err(SourceError::Network("boom".into()))
            } else {
                let dir = ctx.temp_dir.join("pkg");
                std::fs::create_dir_all(&dir)?;
                std::fs::write(
                    dir.join("wifi.inf"),
                    format!(
                        "[Version]\r\nCatalogFile=wifi.cat\r\nDriverVer=01/01/2026,{}\r\n\
                         [SourceDisksFiles]\r\nwifi.sys=1\r\n",
                        offer
                            .version
                            .map_or_else(|| "7.7.7.7".to_owned(), |v| v.to_string())
                    ),
                )?;
                std::fs::write(dir.join("wifi.cat"), b"cat")?;
                std::fs::write(dir.join("wifi.sys"), offer.offer_id.as_bytes())?;
                let prov = Provenance {
                    source: "fixture".into(),
                    upstream_sha256: None,
                    fetched_at: "2026-01-01T00:00:00Z".into(),
                };
                let (shelf, inf, id) = (
                    ctx.shelf_dir.clone(),
                    dir.join("wifi.inf"),
                    offer.offer_id.clone(),
                );
                tokio::task::spawn_blocking(move || {
                    write_bundle(&shelf, &inf, &id, UpstreamKind::Sdio, prov)
                })
                .await
                .unwrap()
            };
            self.0.fetches.fetch_add(1, Ordering::SeqCst);
            self.0.fetched.notify_waiters();
            r
        }
        .boxed()
    }
}

/// A Windows 11 PC with one Wi-Fi card running a 2023 driver.
pub(crate) fn inventory() -> Inventory {
    Inventory {
        devices: vec![Device {
            instance_id: DeviceInstanceId::new("PCI\\VEN_8086&DEV_2725\\4&1").unwrap(),
            hardware_ids: vec![HardwareId::new(HWID).unwrap()],
            compatible_ids: vec![],
            class_guid: None,
            class_name: Some("Net".into()),
            name: UntrustedText::new("Wi-Fi 6E AX210"),
            manufacturer: None,
            installed: Some(InstalledDriver {
                inf_name: "oem3.inf".into(),
                provider: "Intel".into(),
                version: Some("0.5.0.0".parse().unwrap()),
                date: Some(DriverDate::parse("2023-01-01").unwrap()),
                signer: SignerClass::Whql,
                match_rank: Some(MatchRank::HardwareId(0)),
            }),
            problem_code: None,
            extensions: vec![],
        }],
        target: MatchTarget {
            major: 10,
            minor: 0,
            build: 22631,
            arch: "amd64".into(),
            laptop: false,
            marker: String::new(),
        },
        system: SystemInfo::default(),
        include_firmware: false,
    }
}

/// A depot in a temp folder (in-memory database) with `fake` as its only
/// upstream. Background loops are not started.
pub(crate) async fn test_depot(fake: FakeUpstream) -> (Depot, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        data_dir: dir.path().to_path_buf(),
        ..Config::default()
    };
    let up = fake.upstream(&cfg);
    let db = Db::new(Store::open_in_memory().unwrap());
    let depot = Depot::new(cfg, db, vec![up]).await.unwrap();
    (depot, dir)
}
