//! Live check of the SDIO upstream against SDIO's real servers.
//!
//! ```sh
//! cargo run -p detent-depot --example sdio_live -- <empty dir> [pack] [pack]...
//! ```
//!
//! Fetches `SDIO_Update.torrent` and every index (about 24 MB, from the web
//! seed), prints the offer and family counts, then for each named pack
//! (default: none) fetches the first offer's pack and slices it into a
//! bundle, printing what the bundle holds and what was transferred. Seeding
//! is off (upload cap 0), so nothing is uploaded. Delete the folder
//! afterwards: it holds the indexes, the bundles and the packs.

#![allow(clippy::print_stdout, clippy::unwrap_used, clippy::expect_used)]

use std::{collections::BTreeSet, path::PathBuf, time::Instant};

use detent_depot::{
    config::TorrentConfig,
    source::{Ctx, Fetcher, Indexer},
    sources::sdio::{SdioUpstream, offers::SdioLocator},
};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let mut args = std::env::args().skip(1);
    let root = PathBuf::from(args.next().expect("usage: sdio_live <dir> [pack]..."));
    let packs: Vec<String> = args.collect();
    let ctx = Ctx {
        work_dir: root.join("upstreams/sdio"),
        shelf_dir: root.join("shelf"),
        temp_dir: root.join("tmp"),
        user_agent: "detent-depot-dev".into(),
        progress: detent_depot::source::Progress::default(),
    };
    for d in [&ctx.work_dir, &ctx.shelf_dir, &ctx.temp_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let up = SdioUpstream::new(&TorrentConfig {
        upload_limit_kib: 0,
        ..TorrentConfig::default()
    });

    let t = Instant::now();
    let batch = up.refresh(&ctx).await.expect("refresh");
    let catalog = up.catalog().await.expect("catalog");
    let with_offers: BTreeSet<&str> = batch
        .offers
        .iter()
        .filter_map(|o| o.offer_id.strip_prefix("sdio:")?.split('/').next())
        .collect();
    let index_bytes: u64 = catalog
        .packs
        .values()
        .filter_map(|p| p.index.as_ref().map(|i| i.len))
        .sum();
    println!(
        "refresh: {:.1}s, replace_all={}",
        t.elapsed().as_secs_f64(),
        batch.replace_all
    );
    println!(
        "torrent: {} ({} packs = families)",
        catalog.info_hash,
        catalog.packs.len()
    );
    println!(
        "indexes: {} ({} bytes); web seed bytes received: {}",
        catalog.packs.values().filter(|p| p.index.is_some()).count(),
        index_bytes,
        up.web_seed_bytes()
    );
    println!(
        "offers: {} from {} packs; firmware: {}; hardware ids: {}",
        batch.offers.len(),
        with_offers.len(),
        batch.offers.iter().filter(|o| o.firmware).count(),
        batch
            .offers
            .iter()
            .map(|o| o.hardware_ids.len())
            .sum::<usize>()
    );

    for pack in packs {
        let candidates: Vec<_> = batch
            .offers
            .iter()
            .filter(|o| {
                serde_json::from_value::<SdioLocator>(o.payload.locator.clone())
                    .is_ok_and(|l| l.pack == pack)
            })
            .collect();
        println!("{pack}: {} offers", candidates.len());
        let web_before = up.web_seed_bytes();
        let (bt_before, _) = up.torrent_transferred();
        let t = Instant::now();
        // The first offer whose package slices (the bundle writer refuses
        // packages that could never verify).
        let mut done = None;
        for offer in candidates {
            match up.fetch(&ctx, offer).await {
                Ok(b) => {
                    done = Some((offer, b));
                    break;
                }
                Err(e) => println!("  {}: {e}", offer.offer_id),
            }
        }
        let (bt_after, up_after) = up.torrent_transferred();
        println!(
            "  {} bytes pack; {:.1}s; web seed {} bytes, torrent {} bytes in, {} out",
            catalog.packs[&pack].file.len,
            t.elapsed().as_secs_f64(),
            up.web_seed_bytes() - web_before,
            bt_after - bt_before,
            up_after
        );
        let Some((offer, bundle)) = done else {
            continue;
        };
        let mut zip = zip::ZipArchive::new(std::fs::File::open(&bundle.path).unwrap()).unwrap();
        println!(
            "  {} -> bundle {} ({} bytes):",
            offer.offer_id, bundle.sha256, bundle.size_bytes
        );
        for i in 0..zip.len() {
            let f = zip.by_index(i).unwrap();
            println!("    {} ({} bytes)", f.name().unwrap_or_default(), f.size());
        }
    }
}
