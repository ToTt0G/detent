// SPDX-License-Identifier: GPL-3.0-or-later

//! Spike S3 tool: prints the 7z block layout of SDIO driver packs and how
//! much must be decoded to extract each driver folder.
//!
//! ```sh
//! cargo run -p detent-sdio --example pack_layout -- DP_CardReader_SDIO01_26122.7z [more.7z ...]
//! ```
//!
//! Only the archive headers are read, so a pack whose middle is missing (a
//! sparse file holding just the first 32 bytes and the tail) works too.
//! Results: `docs/spikes/S3-sdio-packs.md`.

#![allow(
    clippy::print_stdout,
    clippy::cast_precision_loss,
    reason = "a report tool"
)]

use std::collections::BTreeMap;

use sevenz_rust2::{Archive, EncoderMethod, Password};

fn mib(b: u64) -> String {
    format!("{:.1} MiB", b as f64 / 1_048_576.0)
}

fn main() {
    for path in std::env::args().skip(1) {
        let mut f = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) => {
                println!("{path}: {e}");
                continue;
            }
        };
        let a = match Archive::read(&mut f, &Password::empty()) {
            Ok(a) => a,
            Err(e) => {
                println!("{path}: {e}");
                continue;
            }
        };
        let packed: u64 = a.pack_sizes().iter().sum();
        let unpacked: u64 = a
            .blocks
            .iter()
            .map(sevenz_rust2::Block::get_unpack_size)
            .sum();
        let files = a.files.iter().filter(|e| !e.is_directory()).count();
        println!("{path}");
        println!(
            "  solid: {}  blocks: {}  files: {files}  packed: {}  unpacked: {}",
            a.is_solid,
            a.blocks.len(),
            mib(packed),
            mib(unpacked)
        );
        let mut biggest = 0;
        for (b, block) in a.blocks.iter().enumerate() {
            let methods: Vec<&str> = block
                .ordered_coder_iter()
                .map(|(_, c)| EncoderMethod::by_id(c.encoder_method_id()).map_or("?", |m| m.name()))
                .collect();
            let n = a
                .stream_map
                .file_block_index
                .iter()
                .filter(|x| **x == Some(b))
                .count();
            let dict = block
                .coders
                .iter()
                .find(|c| {
                    let id = c.encoder_method_id();
                    id == EncoderMethod::ID_LZMA || id == EncoderMethod::ID_LZMA2
                })
                .map(|c| {
                    let p = c.properties();
                    if c.encoder_method_id() == EncoderMethod::ID_LZMA && p.len() >= 5 {
                        u64::from(u32::from_le_bytes([p[1], p[2], p[3], p[4]]))
                    } else if let Some(&d) = p.first() {
                        // LZMA2 dictionary byte.
                        let d = u64::from(d.min(40));
                        (2 | (d & 1)) << (d / 2 + 11)
                    } else {
                        0
                    }
                });
            biggest = biggest.max(block.get_unpack_size());
            if a.blocks.len() <= 12 || b < 6 {
                println!(
                    "  block {b}: {} files, {} unpacked, coders {methods:?}, dictionary {}",
                    n,
                    mib(block.get_unpack_size()),
                    dict.map_or("-".into(), mib)
                );
            }
        }
        if a.blocks.len() > 12 {
            println!("  ... largest block {}", mib(biggest));
        }

        // Decode cost per driver folder (folder of each .inf): bytes of
        // each touched block up to and including the folder's last file.
        let mut offset_in_block = vec![0u64; a.files.len()];
        let mut run: BTreeMap<usize, u64> = BTreeMap::new();
        for (i, e) in a.files.iter().enumerate() {
            if let Some(Some(b)) = a.stream_map.file_block_index.get(i) {
                let o = run.entry(*b).or_default();
                *o += e.size();
                offset_in_block[i] = *o;
            }
        }
        let mut folders: BTreeMap<String, BTreeMap<usize, u64>> = BTreeMap::new();
        for e in &a.files {
            let name = e.name().replace('/', "\\");
            if name.to_ascii_lowercase().ends_with(".inf")
                && let Some(cut) = name.rfind('\\')
            {
                folders
                    .entry(name[..=cut].to_ascii_lowercase())
                    .or_default();
            }
        }
        // Packed bytes of each block (all its pack streams; 4 for BCJ2).
        let block_packed: Vec<u64> = (0..a.blocks.len())
            .map(|b| {
                let first = a.stream_map.block_first_pack_stream_index()[b];
                let n = a.blocks[b].packed_streams().len();
                a.pack_sizes()[first..first + n].iter().sum()
            })
            .collect();
        let mut sizes = Vec::new();
        let mut fetch = Vec::new();
        let mut fetch_max = Vec::new();
        for (folder, cost) in &mut folders {
            let mut own = 0;
            for (i, e) in a.files.iter().enumerate() {
                if e.name()
                    .replace('/', "\\")
                    .to_ascii_lowercase()
                    .starts_with(folder.as_str())
                {
                    own += e.size();
                    if let Some(Some(b)) = a.stream_map.file_block_index.get(i) {
                        let c = cost.entry(*b).or_default();
                        *c = (*c).max(offset_in_block[i]);
                    }
                }
            }
            sizes.push((cost.values().sum::<u64>(), own, folder.clone()));
            // A selective download fetches each touched block's packed
            // stream from its start, up to (about) the share decoded.
            fetch.push(
                cost.iter()
                    .map(|(&b, &c)| {
                        let un = a.blocks[b].get_unpack_size().max(1);
                        u64::try_from(u128::from(block_packed[b]) * u128::from(c) / u128::from(un))
                            .unwrap_or(u64::MAX)
                    })
                    .sum::<u64>(),
            );
            fetch_max.push(cost.keys().map(|&b| block_packed[b]).sum::<u64>());
        }
        fetch.sort_unstable();
        fetch_max.sort_unstable();
        sizes.sort();
        if let (Some(min), Some(max)) = (sizes.first(), sizes.last()) {
            let mid = &sizes[sizes.len() / 2];
            let avg = sizes.iter().map(|s| s.0).sum::<u64>() / sizes.len() as u64;
            println!(
                "  driver folders: {}; decode cost per folder: min {} median {} mean {} max {} (of {} unpacked)",
                sizes.len(),
                mib(min.0),
                mib(mid.0),
                mib(avg),
                mib(max.0),
                mib(unpacked)
            );
            let pct = |x: u64| 100.0 * x as f64 / packed.max(1) as f64;
            let med = fetch[fetch.len() / 2];
            let mean = fetch.iter().sum::<u64>() / fetch.len() as u64;
            let worst = fetch_max[fetch_max.len() - 1];
            println!(
                "  selective download per folder: median {} ({:.0}%), mean {} ({:.0}%), worst case (whole touched blocks) {} ({:.0}%) of {} packed",
                mib(med),
                pct(med),
                mib(mean),
                pct(mean),
                mib(worst),
                pct(worst),
                mib(packed)
            );
            println!("    cheapest: {} ({} of own files)", min.2, mib(min.1));
            println!("    dearest:  {} ({} of own files)", max.2, mib(max.1));
        }
    }
}
