# Spike S3: SDIO driver packs

**Question (PLAN §M0):** can Detent read an SDIO index and match it the way
SDIO does, and are the packs solid 7z, so that one driver could not be taken
(or, later, downloaded) without the whole pack?

**Answer:**

- **Indexes:** yes. Real `.bin` indexes load, and our INF indexer produces
  them field for field.
- **Layout:** the packs are solid, but split into many blocks of about 100 to
  500 MiB. One driver needs only the blocks that hold its folder, and only
  up to its last file.
- **Extraction:** Detent already extracts a single driver folder this way.
- **Selective download:** technically feasible. It would typically fetch 3
  to 15% of a pack, except for the Sound packs. It is **not built**, because
  downloading waits on the permission question (PLAN §6).

## How packs are laid out

The data comes from 7 current packs from SDIO's official distribution, as of
2026-12-20. The pack names are below. Only the 7z headers of the 6 large ones
were fetched: the first 32 bytes, plus the last 2 MiB, as sparse files.

| Pack | Packed | Unpacked | Blocks | Files | Driver folders |
|---|---:|---:|---:|---:|---:|
| DP_Display_SDIO01_26122 | 352.6 MiB | 1794.5 MiB | 18 | 611 | 15 |
| DP_Net_SDIO01_26123 | 333.2 MiB | 2184.2 MiB | 19 | 1476 | 328 |
| DP_SoftComp_SDIO01_26123 | 1004.7 MiB | 3957.7 MiB | 37 | 1852 | 150 |
| DP_System_SDIO01_26123 | 848.8 MiB | 3930.3 MiB | 34 | 4645 | 362 |
| DP_Sounds_Realtek_26111 | 494.8 MiB | 9839.8 MiB | 21 | 7526 | 118 |
| DP_Sound_Waves_26111 | 1777.7 MiB | 6199.0 MiB | 14 | 1005 | 34 |
| DP_CardReader_SDIO01_26122 | 0.2 MiB | 0.7 MiB | 2 | 21 | 7 |

- **All packs are solid:** each block holds many files in one compressed
  stream.
- **But each pack has many blocks.** Most packs use LZMA2 blocks of about
  100 to 150 MiB unpacked, with a 32 MiB dictionary. Blocks of executables
  use LZMA2 + BCJ_X86. The two Sound packs use blocks of about 512 MiB with
  LZMA2 + BCJ2 (dictionaries up to 128 MiB).
- **A driver folder is contiguous** in pack order, so it sits in one block
  or spans a few neighbouring ones.
- **The 7z header is small (about 40 bytes, encoded) and sits at the end of
  the file.** Its packed stream lies inside the last 2 MiB. The 32-byte start
  header points at it.
- **No encryption anywhere.** Only standard codecs, all of which
  `sevenz-rust2` supports with default features off.

## What one driver costs

To extract one folder, you decode each block that holds part of it, from the
block's start to the folder's last file. Blocks it doesn't touch are skipped,
and decoding stops once the last needed file is out. `detent_sdio::extract`
does exactly this.

| Pack | Decoded per folder: median (min to max) | Selective download per folder: median (mean) | Worst case |
|---|---|---|---|
| Display | 177.5 MiB (29.2 to 688.5) | 39.4 MiB, 11% (13%) | 48% |
| Net | 135.8 MiB (0.4 to 315.6) | 11.1 MiB, 3% (7%) | 48% |
| SoftComp | 142.0 MiB (9.5 to 521.1) | 32.2 MiB, 3% (4%) | 25% |
| System | 130.1 MiB (25.5 to 859.6) | 41.3 MiB, 5% (5%) | 24% |
| Sounds_Realtek | 1653 MiB (346 to 7596) | 85.1 MiB, 17% (26%) | 100% |
| Sound_Waves | 2381 MiB (1590 to 3350) | 495.3 MiB, 28% (28%) | 80% |

How the two download columns are computed:

- **Selective download** assumes a downloader would fetch three things:
  - the tail header;
  - from each touched block, the packed bytes from the block's start up to
    the folder's end;
  - nothing else.

  "Median (mean)" estimates those bytes as the block's packed size times the
  share of the block's unpacked bytes that is decoded. Compression ratio
  varies inside a block, so these are estimates.
- **Worst case** counts every touched block in full: the folder's last file
  could sit at a block's end.

## Consequences

1. **Local packs (built):** extracting one driver from a pack on disk
   decodes about 130 to 180 MiB for the common packs. That is a few seconds
   of CPU, and no temporary copy of the whole pack. Decoder memory is
   bounded by the dictionary (at most 128 MiB here). Detent caps it at
   1.5 GiB.
2. **Selective download (not built; needs PLAN §6 first):** it is feasible
   with plain HTTP range requests:
   1. read 32 bytes to find the header;
   2. read the tail and parse it;
   3. stream each touched block's packed range through the decoder;
   4. close the connection once the folder's last file is out.

   The official web seed serves ranges (tested). For Net, System and
   SoftComp this cuts a driver from a few hundred MiB to tens of MiB. For
   the Sound packs it saves little; whole-pack download (R:I4) stays the
   honest option there.
3. **Index and pack versions must match.** `Collection::load` pairs each
   pack with the index SDIO names after it (`getindexfilename`) and
   reports packs without one. Detent never guesses a pack's contents.

## Index and matcher findings

- **Location:** current indexes live in `indexes\SDIO\` (older versions:
  `indexes\SDI\`, also read).
- **Container:** `SDW` magic, version `0x205` (or `0x204`), mode byte 0,
  then an LZMA-alone stream. The real files use mode 0. The x86 BCJ mode
  (1) is supported anyway. The payload holds six vectors: inf files,
  manufacturers, descriptions, hardware ids, text, and a hash table. The
  hash table compares only 32-bit APHash values, so Detent rebuilds an
  exact map instead.
- **INF parity check:** every INF in DP_CardReader_SDIO01_26122 (7 INFs, 62
  hardware-id rows) was extracted and indexed by our port of
  `Driverpack::indexinf`. The result equals SDIO's own index field for
  field: checksum, `[Version]` fields, catalog OSAttr, sections,
  descriptions, install sections, FeatureScore, and hardware ids with their
  order. The index of DP_Ports_SDIO01_26114 (1113 hardware ids) also loads
  and resolves. Test: `crates/sdio/tests/real_packs.rs`.
- **Matcher checks:**
  - 17 hand-traced cases in `crates/sdio/tests/fixtures/parity/` cover each
    key of `Hwidmatch::cmp`, plus decoration and build rules, notebook
    folders, duplicates and `Manager::filter`'s default view. Each case
    cites the C++ that decides it.
  - End to end on the real pack: each of its 14 distinct hardware ids gets
    SDIO's pick. The pick is extracted and re-verified.
  - One pick (`abcircle\…\comitex.inf`) names no amd64 catalog.
    Verification refuses it, as it should.
- **Catalog OSAttr:** in real catalogs, the value starts 19 bytes after the
  UTF-16 `OSAtt` (`findosattr`'s `+18+ofs` with `ofs=1`).

## Reproducing

The test data is never committed. To set it up:

```sh
mkdir -p ~/.cache/detent-test-packs/SDIO/{drivers,indexes/SDIO}
B=http://www.glenn.delahoy.com/downloads/sdio/webseed/SDIO_Update
curl -o ~/.cache/detent-test-packs/SDIO/drivers/DP_CardReader_SDIO01_26122.7z \
  $B/drivers/DP_CardReader_SDIO01_26122.7z
curl -o ~/.cache/detent-test-packs/SDIO/indexes/SDIO/DP_CardReader_SDIO01_26122.bin \
  $B/indexes/SDIO/DP_CardReader_SDIO01_26122.bin
cargo test -p detent-sdio --test real_packs      # skipped when the folder is absent
cargo run -p detent-sdio --example pack_layout -- ~/.cache/detent-test-packs/SDIO/drivers/*.7z
```

To measure a large pack without downloading all of it, write a sparse file
holding only the pack's first 32 bytes and its last 2 MiB. Fetch them with
two HTTP range requests and set the file's length to the full size. Then run
`pack_layout` on that file: it reads only headers.

Pack names change with each SDIO release; the list is in `SDIO_Update.torrent`.
Some packs on the web seed return 404, so fetch them from the torrent.
