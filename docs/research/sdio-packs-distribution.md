# SDIO driver packs: distribution, structure and fetching from a self-hosted server

This is research for the personal-use Detent "driver server". Each user runs
their own server. It fetches Snappy Driver Installer Origin (SDIO) packs from
SDIO's official channels, keeps them current, and never mirrors them publicly.
Read [S3-sdio-packs.md](../spikes/S3-sdio-packs.md) first. It covers the
pack's 7z layout, the index format and the matcher port.

Research date: **2026-12-21**. Facts marked **(verified)** were checked on
that date from basement-server. The checks were HTTP HEAD, GET and range
requests, plus `.torrent` files downloaded and parsed with a small bencode
script, and nothing else. No pack data was downloaded and no BitTorrent
client was run. Facts marked **(unverified)** come from documentation,
third-party pages or code that was read but not reproduced here.

---

## 0. Summary

- **One official channel:** SDIO ships driver packs only through one
  BitTorrent torrent, `SDIO_Update`. It is a hybrid v1+v2 torrent of 71.6 GB
  holding 110 packs, 110 indexes and the app. It comes with an HTTP **web
  seed**. On 2026-12-21 the web seed served all 110 indexes but only 27 of
  the 110 packs. SDIO offers no separate HTTP download of the packs.
- **Version discovery:** SDIO re-downloads the `.torrent` over plain HTTP
  from a fixed URL whenever it checks. It compares the `SDIO_R<rev>` in the
  exe's name and the 5-digit `_YYMMN` suffix of each pack with what is on
  disk. A new pack version gets a **new file name**. The old file is deleted.
- **Indexes are small and enough for matching:** the indexes total 24 MB
  (largest 1.3 MB). Each file in the torrent is padded to a 1 MiB piece
  boundary, so you can download only the indexes. They map hardware ids to
  `pack + INF path` without any 7z file.
- **SamLab packs:** 68 of the 110 packs are SamLab's (`DP_<Class>_<ver>`).
  The other 42 are SDIO's own (`DP_<Class>_SDIOnn_<ver>`). SamLab publishes
  the same packs, often newer, through its own torrent and through SDI. No
  source found states the redistribution or automation terms.
- **Rust:** `librqbit` 9.1.0 (Apache-2.0, so it can be used in GPL-3 code)
  covers .torrent and magnet input, picking files by index (also at
  runtime), upload and download caps, hybrid torrents with pad files, and
  DHT. It does **not** support web seeds (BEP-19) or v2 hashes.
  `cratetorrent` is abandoned.

---

## 1. Official distribution channels

### 1.1 The torrent (only official source of packs)

| What | Value |
|---|---|
| Download page | <https://www.glenn.delahoy.com/snappy-driver-installer-origin/> ("Download the application and driver packs via a torrent client") |
| `.torrent` linked from the page | <https://www.glenn.delahoy.com/downloads/sdio/SDIO_Update.torrent> |
| `.torrent` the app itself fetches | `http://www.snappy-driver-installer.org/downloads/SDIO_Update.torrent`, hard-coded in `update.cpp` (`Torrents` vector) ([source](https://sourceforge.net/p/snappy-driver-installer-origin/code/HEAD/tree/trunk/source/update.cpp)). HTTPS works too. |
| Magnet (from the page) | `magnet:?xt=urn:btih:0837810b28885d39f03feac1eb6c04dfd24dae9b&xt=urn:btmh:122033ef686b51c0e3a96a532df4a155bd7f995c210e0c4692adc506c15eb8b986e0&dn=SDIO_Update&xl=71909244928&tr=…&ws=http%3A%2F%2Fwww.glenn.delahoy.com%2Fdownloads%2Fsdio%2Fwebseed%2F` |
| Web seed (`url-list`) | `http://www.glenn.delahoy.com/downloads/sdio/webseed/`. Files are at `…/webseed/SDIO_Update/<path in torrent>` (BEP-19 multi-file layout). |
| App only (no packs) | <https://www.glenn.delahoy.com/downloads/sdio/SDIO_2.0.10.898.zip> |
| Change log | <https://www.glenn.delahoy.com/downloads/sdio/changelog.txt> |

What was verified:

- **Both URLs serve the same file (verified).** On 2026-12-21 both
  `.torrent` URLs served byte-identical files: 3,648,179 bytes, SHA-256
  `fa6c6132…ad231f`, `Last-Modified: Fri, 18 Dec 2026`. Both hosts are
  LiteSpeed servers on neighbouring IPv6 addresses.
- **Conditional GET works (verified):** `If-Modified-Since` returns `304`.
- **The URL is stable (verified via the Wayback CDX API).** The same URL has
  been captured since at least January 2025. There are 11 distinct versions
  from 2025-01 to 2026-11
  ([CDX query](https://web.archive.org/cdx/search/cdx?url=glenn.delahoy.com/downloads/sdio/SDIO_Update.torrent&output=json&collapse=digest&from=2025)).
  The info hash changes with every release, so the **URL is the stable
  handle, not the magnet**.
- **A second torrent is gone (verified).** `update.cpp` also lists
  `/downloads/Drivers.torrent`, which returns 404 today.

### 1.2 The web seed as an HTTP mirror (partial)

Every one of the torrent's 220 `drivers/` and `indexes/` paths got a HEAD
request on 2026-12-21. Results (verified):

- **Indexes:** all **110 of 110** are served (200, `Last-Modified` 18 Dec
  2026). They work over HTTPS too.
- **Packs:** only **27 of 110** are served, 9.66 GB in all. The rest return
  404. The served ones are mostly the newest SDIO packs (`_2612x`) plus a few
  Sound packs. The older SamLab packs are missing, for example
  `DP_Chipset_26111.7z` and `DP_Video_nVIDIA_DCH5x_26081.7z`.
- **Everything else:** the app exes are 404, the `.bat` files 403, and
  directory listings 403.
- **Range requests work** (`206`), as S3 already found.

So the web seed is a convenient HTTP source for **indexes** and for whatever
packs it happens to hold. It is **not** a full mirror. Nothing on the site
documents it beyond the `ws=` in the magnet and the `url-list` in the
torrent.

### 1.3 The in-app updater

These points come from reading `update.cpp`, `settings.cpp` (r898) and the
change log (unverified at run time):

- **Fetching the torrent:** `UpdaterImp::LoadTorrents()` deletes the cached
  `.\torrent\SDIO_Update.torrent` and fetches it again with WinHTTP on each
  check. It does no hash or ETag comparison.
- **Downloading:** it uses libtorrent-rasterbar 1.2.20 (change log, v2.0.0,
  11 Aug 2026).
- **App updates:** the revision is parsed from the `sdio_r<rev>` name in the
  torrent. The app is updated if that is newer than the local exe.
- **Pack updates:** `getnewver()` takes the number after the first `_`
  followed by a digit. `getcurver()` finds the local pack with the same
  prefix (`finddrp`). A pack is offered if `newver > oldver`. "Only updates"
  mode offers only packs the user already has, and indexes are fetched when
  missing. `setPriorities()` sets non-selected files to priority 0
  (libtorrent's selective download).
- **Limits:** `SetLimits()` applies `-uplimit:`/`-downlimit:` (KB/s) and
  `-connections:`. The ports come from `-port:`, `-minport:` and
  `-maxport:`, and DHT bootstrap nodes from `-dht-bootstrap-nodes:`. The
  update flags are `-checkupdates` and `-autoupdate`. There is a "Keep
  seeding" flag and a **share mode**, which re-adds the torrent in
  `seed_mode`/`upload_mode` and seeds only the files already present.
- **Script commands:** the shipped scripts use `checkupdates`,
  `get indexes`, `get driverpacks missing`, `get app` and `get everything`
  ([example-script.txt](https://sourceforge.net/p/snappy-driver-installer-origin/code/HEAD/tree/trunk/scripts/example-script.txt)).
- **Removing old packs:** `RemoveOldDriverpacks()` deletes the earlier file
  of the same prefix once a new one has been moved in.
  `RemoveRedundantDriverPacks()` deletes **hard-coded** names and patterns
  of discontinued packs, for example `DP_SDIO_*.7z` and
  `DP_DiskDrive_SDIO01_26114.7z`.
- **A build without updates:** a special build contains no torrent code at
  all ([download page](https://www.glenn.delahoy.com/snappy-driver-installer-origin/),
  change log v2.0.0).

---

## 2. Torrent structure

The torrent was parsed on 2026-12-21 (verified):

| Field | Value |
|---|---|
| name | `SDIO_Update` |
| created by / date | qBittorrent v5.3.1, 2026-12-18 04:46 UTC |
| format | **hybrid v1+v2** (`meta version 2`, `file tree`, `piece layers`, plus v1 `files`/`pieces`) |
| info hash | v1 `0837810b28885d39f03feac1eb6c04dfd24dae9b`, v2 `33ef686b…b986e0` |
| piece size | 1 MiB |
| entries | 824 = 412 real files + 412 BEP-47 pad files (`.pad/<n>`, attr `p`) |
| total | 71.56 GB (66.6 GiB) of real data |
| trackers | `tracker2.dler.org:80`, `tracker.dler.com:6969`, `tracker.opentrackr.org:1337` (udp), `open.stealth.si:80` (udp) |

Layout:

```
SDIO_Update/
  SDIO_R891.exe  SDIO_x64_R891.exe  SDIO-XP_R891.exe  SDIO-XP_x64_R891.exe
  SDIOTranslationTool.exe  SDIO_auto.bat  autorun.inf  del_old_driverpacks.bat
  docs/        SDIO Reference Manual.pdf, changelog.txt
  scripts/     9 sample scripts (autoupdate.bat, example-script.txt, ...)
  tools/SDIO/  langs/ (41), themes/ (17 themes)
  drivers/     110 x DP_*.7z           71.50 GB
  indexes/SDIO/110 x DP_*.bin          24 MB (one per pack, same base name)
```

On the exe revision: the torrent of 18 Dec still carries R891, while the
app zip of 19 Dec is 2.0.10.898. The app inside the torrent can lag behind
the zip.

### 2.1 Pack naming and version scheme

- **Pattern:** `DP_<Class>[_<Vendor/Sub>]_<YYMMN>.7z`. The trailing
  5-digit number is the release in which that pack last changed: `YY` is the
  year, `MM` the month and `N` the release within that month.
- **Matching the change log:** "SamLab Driver Packs 26.04.0" ↔
  `DP_Video_Intel-NT_26040.7z`, and SDIO's own "26.12.3" ↔
  `DP_Net_SDIO01_26123.7z`
  ([change log](https://www.glenn.delahoy.com/downloads/sdio/changelog.txt)).
- **Two families** (verified from the file list):
  - **SamLab packs (68 packs, 57.2 GB):** `DP_Chipset_26111`,
    `DP_Video_nVIDIA_DCH5x_26081`, `DP_Videos_AMD_DCH31_26054`, …
  - **SDIO's own packs (42 packs, 14.3 GB):** `DP_<Class>_SDIOnn_<ver>`,
    for example `DP_System_SDIO01_26123`, `DP_SoftComp_SDIO05_26114`, or
    the bare `DP_SDIO01_26123`. `nn` splits a class over several archives.
- **Pack identity** is the name before the version (`DP_Net_SDIO01`). That
  is the same rule as SDIO's `_<digit>` split.
- **Index name:** the index is `indexes/SDIO/<pack name>.bin`, so it is
  version-coupled to its pack (see S3 §3).

### 2.2 Sizes (verified, 2026-12-21)

| | Value |
|---|---|
| Packs | 110 |
| Total | 71.5 GB |
| Median / mean | 229 MB / 650 MB |
| > 1 GB | 25 packs |
| Largest | `DP_Videos_AMD_DCH31_26054.7z` 3.49 GB, `DP_Videos_AMD-NT_26040` 3.26 GB, `DP_Video_nVIDIA_Server_26040` 2.70 GB |
| Smallest | `DP_Logicool_SDIO01_26105`, `DP_Multifunction_SDIO01_26105` (< 0.1 MB) |
| Graphics (`DP_Video*`) | 24 packs, 39.7 GB: over half the total |

### 2.3 Index-first and selective download

- **Index-first works (verified from metadata).** All 412 real files start
  on a piece boundary: each is followed by a pad file, the BEP-52 hybrid
  layout. With the pads, the torrent is 71,909,244,928 bytes in 68,578
  pieces, which is the magnet's `xl`. A client that downloads only `indexes/SDIO/*.bin` therefore
  fetches only those pieces and no bytes of neighbouring packs. That is
  24 MB of data. It rises to at most 110 pieces (110 MiB) if the client
  also transfers the zero padding instead of filling it in locally;
  libtorrent fills it in, and what librqbit does is unverified. The same holds for any single pack.
  BitTorrent selective download (file priority 0, or `only_files`) works
  cleanly here.
- **Indexes alone map hardware ids to packs (verified by S3).** Each `.bin`
  holds the INF list, manufacturers, descriptions, hardware ids and the
  `[Version]` data that the matcher ranks on. Detent's port already loads
  them and reproduces SDIO's pick. Two things still need the 7z: extracting
  the chosen folder and the final INF and catalog verification.
- **Detent change needed:** `detent_sdio::Collection::load` is driven by the
  `.7z` files on disk and reports a pack without an index. A server needs
  the reverse, an "index-only" collection keyed by the torrent's file list
  (`collection.rs`).
- **Verifying files fetched over HTTP:** in the hybrid torrent, a file's v1
  pieces are its bytes plus the zero bytes of its pad file. Each file also
  has its own v2 merkle root (`pieces root`, SHA-256 over 16 KiB blocks), so
  a file fetched from the web seed can be checked against the torrent. Both
  methods follow from BEP-47 and BEP-52 but were not run.

---

## 3. Update cadence and replacement

- **Cadence:** "SDIO is updating once a week at the moment, usually on the
  weekend"
  ([FAQ](https://www.glenn.delahoy.com/snappy-driver-installer-origin/sdio-faq/)).
  The torrent creation dates seen were 2026-10-23, 2026-10-30 and
  2026-12-18, all Fridays UTC (verified from the Wayback copies and the
  current file).
- **SamLab's cadence:** packs are "updated every week" (SamLab page, see
  §4). SDIO picks up SamLab releases with a lag. On 2026-12-21, 25 of the
  SamLab packs in SDIO's torrent were older than the same packs in SamLab's
  own channels.
- **Replacement means a new file name** (verified). A changed pack gets a new
  suffix (`DP_Net_SDIO01_26104` → `26105` → … → `26123`). Its index is
  renamed to match. An unchanged pack keeps its exact name and bytes across
  releases.
- **Churn observed (verified):** from 2026-10-30 to 2026-12-18, 48 packs
  were unchanged, 57 got a new version and 5 families were added. **11
  families disappeared**: `DP_Display-intel_SDIO01..04` and
  `DP_Display-nvidia_SDIO01..07` were merged into `DP_Display_SDIO01`. In
  the single week 2026-10-23 → 10-30, 15 SDIO packs changed and 6 were
  added.
- **What a mirror must handle:** version bumps, which is the same family
  with a higher suffix, **and** families that vanish. SDIO handles vanished
  families with a hard-coded list. A server can simply treat "not in the
  current torrent" as stale.

---

## 4. SamLab, SDI and DriverPack Solution; licence and terms

### 4.1 Relationships

- **SamLab** (<https://samlab.ws/>, <https://driveroff.net/>) builds the
  `DP_*` packs "for SamDrivers and SDI". Its page says: "Driver packs are
  updated every week; SamDrivers and SDI only come out every few months, so
  it is recommended to update the driver packs separately" (Russian,
  paraphrased, <http://samlab.ws/soft/driverpacks/>, verified 2026-12-21).
  - **Latest version** listed: 26.12.3.
  - **Download links:** 26.12.2 on Boosty (<https://boosty.to/samdrivers>),
    26.11.2 on Turbobit, and 26.11.2 by torrent
    (<https://DriverOff.net/Drivers.torrent>). Patreon posts are paywalled
    ([patreon.com/SamLab](https://www.patreon.com/SamLab)). Whether Boosty
    is paid is unverified.
- **SamLab's torrent (verified):** name `drivers`, created 2026-11-25. It
  holds 68 `DP_*.7z` (26.11.2 set, 56.3 GB), with **no indexes** and v1
  only. SDIO would have to index these packs itself, and so would Detent:
  its INF indexer port can, but that means decoding whole packs.
- **SDI** (Snappy Driver Installer, <https://sdi-tool.org/>) is the project
  SDIO forked from. Its torrent is <https://sdi-tool.org/SDI_Update.torrent>
  (verified):
  - name `SDI`, created 2026-11-17, v1 only, 4 MiB pieces;
  - `Drivers/` holds 68 SamLab packs (55.9 GB), `Index/SDI/` 68 indexes,
    plus `SDI_R2611.exe` and a `www.SamLab.ws.url`;
  - 43 of its 68 packs are byte-identical (same name and size) to the
    SamLab packs in SDIO's torrent. The other 25 are newer versions;
  - its indexes have the same names but **different sizes** from SDIO's.
    Whether Detent's loader (which reads `indexes\SDI\`) accepts SDI's
    current index format is **unverified**.
  - The download page calls SDI "open-source" in a review quote but states
    no licence ([download page](https://sdi-tool.org/download/)).
  - The DriverOff installer list names "Snappy Driver Installer 2.26.7 —
    BadPointer / SamLab" (<http://driveroff.net/dp/>).
- **SDI fork dispute:** the GitHub fork `gtumanyan/SDI` (GPL-3.0) says
  development is suspended "due to a violation of the project's licence by
  the driver-pack packer SamLab" (Russian banner in its
  [README](https://github.com/gtumanyan/SDI)). The details are
  **unverified**.
- **DriverPack Solution** (drp.su) is a separate, commercial product. The
  `DP_` prefix and the pack format come from the DriverPacks/DRP lineage.
  DriverOff still lists "DriverPack Solution Plus 16.20 — BadPointer/ArtX"
  as a shell that can install SamLab packs (<http://driveroff.net/dp/>).
  **The packs are not the same thing as DRP's current packs (unverified).**
- **SDIO's history:** SDIO forked from SDI at r541 in 2017, after adware
  concerns about SDI builds
  ([Chocolatey listing](https://community.chocolatey.org/packages/SDIO);
  ghacks 2019, not fetched: 403). Who BadPointer is relative to Glenn
  Delahoy is **contested and unverified**: secondary sources disagree.
- **SDIO's own packs:** SDIO started building its own driver collection
  ([FAQ](https://www.glenn.delahoy.com/snappy-driver-installer-origin/sdio-faq/)).
  The change log shows "SDIO Driver Packs" from 23.03 onward, next to "Sam
  Driver Packs".

### 4.2 Licence and terms statements found

| Source | Statement |
|---|---|
| SDIO code | GPL-3.0-or-later ([license.cpp](https://sourceforge.net/p/snappy-driver-installer-origin/code/HEAD/tree/trunk/source/license.cpp)). SourceForge lists "Creative Commons Attribution License, GPLv3" ([project page](https://sourceforge.net/projects/snappy-driver-installer-origin/)). |
| SDIO site, about packs | Only that packs are not in the app zip and come by torrent, plus a "share mode" so users "participate in driver pack distribution". No terms on redistribution, mirroring or automated downloading. |
| SDIO FAQ | Nothing on licensing or mirroring. |
| SDIO forum | Nothing on automation or mirroring found. One thread (Nov 2026) has the developer comparing SDIO's client with qBittorrent without objection to external clients ([thread](https://www.glenn.delahoy.com/community/snappy-driver-installer-origin/issues-with-integrated-torrent-update-client/)). |
| sdi-tool.org | No licence or redistribution terms on the download page. |
| SamLab | Page field "Лицензия" (licence) reads "Автоустановщик" (auto-installer), not a licence. The footer says programs are "offered for familiarisation only" (generic site disclaimer). No pack-specific terms found. |
| The drivers themselves | Vendor binaries under vendor licences. Detent's NOTICE already says so. |

**Not found anywhere:** any permission or prohibition on automated
downloading, or any upload/seeding policy. Use of the torrent through any
BitTorrent client is the documented path, so a self-hosted client using the
official torrent is ordinary use. **Seeding is distribution** in the plain
sense, and SDIO actively encourages it (share mode). PLAN §6's plan to write
to Glenn Delahoy and SamLab still stands. It matters for SamLab's packs
especially, because no SamLab redistribution statement was found.

---

## 5. Rust BitTorrent options

| Option | Version / activity | Licence | Torrent sources | Picking files | Upload cap | Gaps |
|---|---|---|---|---|---|---|
| **librqbit** (`rqbit`) | 9.1.0, 2026-10-29. 2.1k★, about 173k recent crate downloads | Apache-2.0 (GPL-3 compatible) | .torrent bytes, http(s) URL, magnet (BEP-9), DHT, PEX, UDP trackers | `AddTorrentOptions.only_files: Option<Vec<usize>>`, `only_files_regex`, `list_only`. At runtime: `Session::update_only_files(&handle, &HashSet<usize>)` | `LimitsConfig { upload_bps, download_bps }` per session and per torrent. `Limits::set_upload_bps()` exists in `limits.rs`, but whether it can be reached from the public `Session` API is unverified | **No web seeds** ([#500](https://github.com/ikatson/rqbit/issues/500), open). **No v2 hashes** ([#70](https://github.com/ikatson/rqbit/issues/70), open). No ratio or seeding-time stop. Sequential piece order only |
| cratetorrent | 0.1.0 (2020), last push 2022 | MIT/Apache-2.0 | .torrent; manual seeds or HTTP trackers | – | – | Alpha. No DHT or magnet. Not usable |
| bittorrent-rs (clockworkengineer) | 0.4.0, 2026-12, 161 downloads | MIT/Apache-2.0 | claims magnet, DHT, uTP | unverified | unverified | Too new to judge |
| libtorrent-sys | 1.0.0 (2022) | MIT (libtorrent is BSD) | via libtorrent | via libtorrent | via libtorrent | Stale bindings and a C++ build |
| transmission-daemon over RPC | `transmission-rpc` crate 0.5.0 (2025-02, MIT) | daemon GPL-2/3, separate process | add by URL, magnet or base64 metainfo | `files_wanted`/`files_unwanted` on `torrent_add`/`torrent_set` | `upload_limit`/`upload_limited` per torrent, `speed_limit_up` per session, `seed_ratio_limit`, `seed_idle_limit` | 4.1 moved to JSON-RPC 2.0 with snake_case names ([rpc-spec](https://github.com/transmission/transmission/blob/main/docs/rpc-spec.md)). Whether the crate follows that is unverified. Supports web seeds (`webseeds_ex`) |
| qBittorrent-nox over WebUI API | `qbit-rs` 0.6.0 (2026-07, MIT) | qBittorrent GPL-2+, separate process | `torrents/add` (URLs or files) | `torrents/filePrio` (0 = do not download) | `upLimit` on add, `torrents/setUploadLimit`, `torrents/setShareLimits` (ratio, seeding time, action Stop/Remove) | Heavier (Qt). The torrent was made with qBittorrent 5.3.1, so v2, hybrid and web seeds are native (libtorrent 2.x) ([API](https://github.com/qbittorrent/qBittorrent/wiki/WebUI-API-(qBittorrent-5.0))) |

Notes on librqbit, verified from the source on GitHub, not run:

- **Hybrid torrents:** the info hash is SHA-1 over the raw `info` bytes
  (`librqbit_core/src/torrent_metainfo.rs`). Pad files with BEP-47 `p` are
  recognised and never written to disk. A code comment exempts
  `.pad/<len>` names from the duplicate-path check "so hybrid v1+v2
  torrents … validate". The SDIO torrent should therefore load as a v1
  torrent. **Confirm with a test before relying on it.**
- **Re-adding a new torrent:** the info hash changes every week. With
  `overwrite: true`, librqbit resumes over existing files and re-checks
  them. Unchanged packs keep their names and bytes, so they verify without
  a new download.
- **Seeding:** there is no ratio or seeding-time stop, so the server must
  pause torrents itself.

---

## 6. Existing open-source tools that automate SDIO pack fetching

| Project | Licence | What it does |
|---|---|---|
| [IDisposable/sdio-go](https://github.com/IDisposable/sdio-go) (Marc Brooks, also sdigo docs cited in our NOTICE) | GPL-3.0 | Go rewrite of SDIO. Downloads selected files of `SDIO_Update.torrent` with `anacrolix/torrent` (`SelectFiles`), with upload and download rate limits. `-nogui` report mode and a `cleandrivers` command for superseded packs. Torrent source can be the embedded seed, a URL, a file or a magnet. Windows-only target. Active (push 2026-12-12). Closest GPL reference for an updater. |
| [RiDDiX/ulrmm](https://github.com/RiDDiX/ulrmm) (`api/ulrmm/software/sdio.py`) | **FSL-1.1-ALv2** (source-available, **not** GPL-compatible: read for ideas only) | Self-hosted RMM. Server fetches the torrent from `www.snappy-driver-installer.org` over HTTPS, then all indexes from the web seed, checked against the torrent's SHA-1 piece hashes. Agents fetch a pack only when a driver from it is approved. Closest prior art to a "driver server". |
| [batuhandemir96/driver-deep](https://github.com/batuhandemir96/driver-deep) (`src/Sources/SdioOnlineSource.cs`) | GPL-3.0 | C# updater. Torrent from glenn.delahoy.com, indexes from the web seed, parses indexes, probes pack URLs on the web seed. |
| [NapsterFO/DriverScout](https://github.com/NapsterFO/DriverScout) (`Sdi/SdiTorrent.cs`) | GPL-3.0 | C# with MonoTorrent. Sets every file except the wanted ones to `DoNotDownload`. |
| SDIO itself | GPL-3.0+ | Windows-only, but scriptable: `-checkupdates`, `-autoupdate`, script commands `checkupdates` / `get indexes` / `get driverpacks missing` (§1.3). |

No Linux daemon was found that keeps an SDIO pack folder current. This
comes from searching GitHub for `SDIO_Update.torrent` and related terms on
2026-12-21. Other code hits were Windows helper scripts.

---

## Recommended approach

1. **Discover releases with the `.torrent` URL, not the magnet.**
   - **What to poll:**
     `https://www.snappy-driver-installer.org/downloads/SDIO_Update.torrent`,
     the URL SDIO's own updater uses, with the glenn.delahoy.com URL as a
     fallback.
   - **How often:** at most once a day, ideally weekly, with
     `If-Modified-Since` and an honest user agent.
   - **Checks:** parse the file and check that `name == "SDIO_Update"`, that
     there is a sane file count, that it has `drivers/` and `indexes/SDIO/`,
     and that sizes stay within caps. Keep the previous torrent if a fetch
     fails.
2. **Build a catalog from the torrent alone.** For each file, record the
   family (the name before `_<digit>`), the `YYMMN` version, the file index,
   the length and the v1 piece range or v2 root. Diff it against the last
   catalog: same name means unchanged, a higher version in the same family
   means updated, a family gone means stale.
3. **Fetch all indexes eagerly** (about 24 MB, 110 files):
   - **Source:** the web seed over HTTPS, since all indexes are served
     there. Fall back to the torrent with only the index files selected.
   - **Check:** verify each against the torrent's piece hashes, then keep
     them as the server's matching database.
   - **Detent change:** an index-only `Collection` keyed by the torrent's
     file list instead of `.7z` files on disk.
4. **Fetch packs on demand.** Fetch a pack only when a subscribed client
   has a hardware id that the indexes resolve to it, and the user approves.
   - **Primary source:** BitTorrent with `only_files = [that pack]`, with
     the torrent's web seed as an extra source (see 6).
   - **Grain:** whole packs, because each pack is piece-aligned. The S3
     selective-block idea (range requests into a solid 7z) only works where
     the web seed has the pack. Keep it as a later optimisation.
   - **Before use:** verify the pieces, then hand the pack to the existing
     `extract` + `verify` path.
5. **Keep it current.**
   - **Each new release:** re-add the new torrent with `overwrite` and
     resume. Select the newest version of each family the server already
     holds, and only those.
   - **Cleanup:** after the new file verifies, delete the old version and
     its index. Delete families that are missing from the current torrent.
   - **Never mix:** do not pair a pack with an index from a different
     release.
   - **Optional pre-fetch:** pre-fetching of named families, such as `Net`
     and `LAN`, so offline installs work. That is the same idea as SDIO's
     welcome screen, which now fetches indexes with the network packs.
6. **Use librqbit and add a small web-seed fetcher.**
   - **Embedding:** embed `librqbit` (Apache-2.0) in the server, after a
     test that it loads the hybrid torrent.
   - **Web seed:** librqbit lacks BEP-19, so add a plain HTTP fetcher. Each
     file is piece-aligned, so it can fetch `…/webseed/SDIO_Update/<path>`
     with ranges and verify against the torrent's piece hashes. Use it when
     the web seed has the file (HEAD 200) and the swarm is slow.
   - **Load on Glenn's host:** keep web-seed use modest, because the host
     is Glenn's. Prefer peers for big packs, the way a normal client mixes
     sources.
   - **Alternative:** if embedding is unwanted, drive `qbittorrent-nox`
     over its WebUI API. It has v2, web seeds and ratio limits built in, at
     the cost of a second daemon.
7. **Limit uploads explicitly.**
   - **Default:** set a session `upload_bps` cap (about 1 MB/s, adjustable,
     and 0 to disable seeding by pausing torrents).
   - **Stopping:** stop seeding a file set when the server reaches a ratio
     of 1.0, or after N hours following completion. The server must enforce
     this itself, because librqbit has no ratio stop.
   - **Network:** turn on DHT. Make the listen port configurable. Turn LSD
     and UPnP off by default on a home server.
   - **Scope:** seed only what the server holds, the same idea as SDIO's
     share mode. Never seed or serve packs to anyone but the server's own
     clients over HTTP.
8. **Before shipping:** send the planned behaviour to Glenn Delahoy (PLAN
   §6): polling cadence, index fetch from the web seed, on-demand packs and
   an upload cap. Ask SamLab separately about its packs, because no
   redistribution terms for them were found. Show the pack origin (SamLab
   vs SDIO) per driver in the UI.
