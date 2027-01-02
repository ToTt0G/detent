# Where Detent finds drivers

Detent asks several **sources** for drivers and lets one policy (in
`detent-core`) decide what to offer. Every source implements the same seam,
`Source::{scan, download, verify}` (`crates/core/src/source.rs`), and every
driver is installed by the elevated helper with the same safeguards:
restore point, re-check of the request and policy, journal, rollback.
Windows Update drivers install through WUA; every other driver package is
staged in the helper's admin-only folder, checked again there (signature
with `WinVerifyTrust`, signer from the certificate, the INF's real
version) and installed as an INF on exactly the chosen device (see
`crates/helper/src/packages.rs` and THREAT_MODEL §5, *Driver packages*).

Detent never hosts or redistributes drivers. Each source points at the
vendor's or Microsoft's own downloads, and the files come straight from
there to the user's PC.

| Source | Crate | Covers | Files come from | Default |
|---|---|---|---|---|
| Windows Update | `detent-wu` | Everything Microsoft distributes to this PC | Windows Update (WUA) | on |
| Microsoft Update Catalog | `detent-catalog` (`mucat`) | Drivers Microsoft publishes but doesn't push to this PC (OEM-specific, optional, older-OS products, ...) | `*.download.windowsupdate.com` | on |
| NVIDIA | `detent-catalog` (`nvidia`) | GeForce/RTX/Quadro GPUs: NVIDIA's newest Game Ready (or Studio) DCH driver | `us.download.nvidia.com` | on (Game Ready) |
| Driver server | `detent-sources::depot` | Whatever the person's own depot found (docs/DEPOT.md) | the depot | when paired |
| AMD | `detent-depot` (`sources::amd`), run on the PC | Radeon GPUs: AMD's current Adrenalin driver | AMD's download server | on |
| Intel | `detent-depot` (`sources::intel`) | Intel graphics, Wi-Fi, Bluetooth, Ethernet, chipset: the Driver & Support Assistant catalog | `downloadmirror.intel.com` | on |
| Dell, HP, Lenovo, ASUS | `detent-depot` (`sources::{dell,hp,lenovo,asus}`) | That maker's driver list for this model (their PCs and boards only) | the maker's download servers | on |
| SDIO | `detent-depot` (`sources::sdio`) | Snappy Driver Installer Origin's packs, found through SDIO's torrent; one pack downloaded only to install from it | SDIO's web seed, else its torrent | on |
| Driver packs | `detent-sdio` | Snappy Driver Installer Origin packs **the user already has** | the user's disk | when folders are picked |

The defaults are the person's settings (`detent-sources`,
`%LOCALAPPDATA%\Detent\settings.json`). Driver-pack folders must also be on
the helper's own list (`%ProgramData%\Detent\pack-folders.json`, changed
only through `SetPackFolders` and the helper's confirmation window) before
the helper installs from them.

When two sources offer the same driver for a device, Detent keeps the one
Windows trusts most: **Windows Update, then the driver server, then the
catalog, then the vendors (NVIDIA, AMD, Intel, Dell, HP, Lenovo, ASUS),
then SDIO, then the person's own driver packs**
(`detent_catalog::dedupe::prefer_trusted`, run on the merged scan before
policy). Policy then picks at most one driver per device and never offers one
older than what is installed (see `crates/core/src/policy.rs`).

### Extension drivers

Some updates are **extension INFs** (setup class `Extension`): they add
settings or software components to a device on top of its driver, e.g.
"SteelSeries ApS Extension Driver Update" for a USB composite device. Detent
reads each device's installed extensions
(`DEVPKEY_Device_ExtendedConfigurationIds`), compares an extension offer
only with the installed extension from the same provider, offers it next to
(not instead of) a function-driver update for the same device, and undoes
it by removing the package it added.

### In the elevated helper

The helper never trusts what the app found. For an install request it asks
the sources again, by id where it can: a fresh WUA search; the catalog
update's details page (`CatalogSource::resolve_update`, one request); NVIDIA's
lookup on the requested channel; a scan of the folders on its own trusted
pack-folder list (`%ProgramData%\Detent\pack-folders.json`). Its web sources run **without a
cache** and download into `%ProgramData%\Detent\staging`. A driver's staged
files go once it is installed, the rest of staging when the batch ends, and
leftovers (staging, and intake files older than an hour) at the helper's
start-up (`detent_helper::housekeeping`).

## Without a driver server: the vendors and SDIO

A freshly installed PC needs no setup and no server: Detent itself asks
the upstreams a depot uses (docs/DEPOT.md) about this PC
(`detent_sources::upstreams`). The catalog and NVIDIA keep their own PC
sources above; AMD, Intel, Dell, HP, Lenovo, ASUS and SDIO run the depot's
code (`detent-depot` built with only its `upstreams` feature: no server, no
database).

- **Scan.** Detent builds the same inventory it would send a depot (ids,
  installed drivers, maker and model), asks every switched-on upstream at
  once and shows each one's drivers as soon as it answers. Offers are
  matched with the depot's own ranking (`detent_depot::plan`, which runs
  `detent_core::policy`): one best driver per device and upstream, never
  older than what is installed. A failing upstream is reported by name and
  the others go on.
- **Caches** are per user, under `%LOCALAPPDATA%\Detent\upstreams\<name>\`,
  with the depot's schedule: AMD's and Intel's feeds are read at most once
  a day (`feed.json`; an older copy is used if the vendor is down); Dell,
  HP, Lenovo and ASUS keep this model's list for a day; SDIO checks its
  torrent at most every 20 hours, conditionally, and keeps the pack
  indexes (about 28 MB) only while the release is unchanged. Packages are
  not cached. Before the first scan of a run, leftovers of an interrupted
  download (`tmp\`, SDIO's `packs\`) untouched for an hour are removed,
  and the whole cache is capped at 256 MB: above it, idle upstream folders
  go, largest first, and are read again next time.
- **SDIO on a PC** fetches and verifies pack indexes with retries, keeps
  every verified `.bin` index on disk across partial network failures so the
  next scan resumes only what is missing, and streams matching updates live
  as indexes arrive (matching in memory, one pack index at a time, against
  this PC's ids only). A pack (hundreds of MB) is downloaded only to install
  a driver from it: from SDIO's web seed over HTTPS when it has the pack,
  else from the torrent with only that pack selected. While downloading,
  Detent uploads at most 256 KiB/s, opens no listening port and uses no
  DHT (no firewall prompt); it **stops sharing as soon as the download is
  complete** and deletes the pack once the driver is cut out of it.
- **Name-only and software-wrapping packages.** Pure null INFs (such as
  `NO_DRV` or `AMDInterface.inf` chipset name stubs) are skipped for working
  devices and offered only when a device has no driver. Packages that wrap
  Windows' inbox driver purely to launch vendor software (such as
  `CorsairHIDCoInstaller.inf`) remain visible but are skipped by default
  (excluded from "Install all" unless explicitly included).
- **Installing.** Detent downloads the vendor's package itself, cuts the
  driver out into a bundle and puts it in the helper's intake folder
  (`%ProgramData%\Detent\intake\<sha256>.zip`) before asking the helper,
  so one confirmation window lists every driver. The helper takes the
  bundle by hash and builds the driver's facts from its INF alone
  (THREAT_MODEL §5, *Local upstreams*). Bundles are deleted after the batch.
- **Switches.** Each upstream has its own switch (Settings, or
  `detent sources enable|disable <name>`); all are on by default.
  **Pairing a depot turns them all off**, with the catalog, NVIDIA and
  driver packs, because the depot asks the same upstreams; unpairing puts
  every switch back as it was. Turning one back on while paired is allowed
  (dedupe keeps the depot's copy of the same driver).

## Windows Update (`detent-wu`)

- **Scan:** the Windows Update Agent (`IUpdateSearcher`, `Type='Driver' and
  IsInstalled=0`). Windows Update matches drivers to the PC itself.
- **Download / install:** through WUA by update id. Packages are signed by
  Microsoft; WUA checks them.
- **Trust:** the highest. Windows Update is Microsoft's own channel and the
  one Windows itself prefers.

## Microsoft Update Catalog (`detent-catalog::mucat`)

The catalog (catalog.update.microsoft.com) is the public web front end of
the packages Windows Update distributes. Windows Update only offers a PC the
drivers targeted at it; the catalog also has the rest (an OEM's package for
the same chip, a driver published for another Windows release, optional
drivers). There is no official API: Detent uses the same three requests the
catalog's own web page makes (as do the MSCatalog PowerShell module and
UpdateCatalogParser).

1. **Search** `Search.aspx?q=<hardware id>` (GET). The device's ids are tried
   most specific first (`PCI\VEN_&DEV_&SUBSYS_&REV_`, then shorter), at most
   three searches per device; class-code and generic ids are never searched.
   The first results page (25 updates, newest first) is used.
2. **Details** `ScopedViewInline.aspx?updateid=<guid>` (GET): architecture,
   products, the INF's `DriverVer` version and date, provider, and the exact
   hardware ids the update is published for. Search matches loosely (an
   NVIDIA device id finds hundreds of laptop-maker packages), so an update
   counts only if:
   - its hardware-id list contains one of the **device's own ids** (the match
     rank comes from where that id sits in the device's list);
   - its architecture is the PC's (x64);
   - one of its products is a Windows 10/11 client product that covers the
     PC's build (`Windows 11 Client, version 24H2 and later` covers 26100 and
     up; server, Windows 7/8 and unknown products never count). Among
     duplicates the most specific product wins.
   At most eight details pages per device; the newest version that matches
   becomes the device's one catalog candidate.
3. **Download links** `DownloadDialog.aspx` (POST `updateIDs=[...]`): the
   `.cab` URL and its SHA-256. Asked **fresh at download time** and never
   cached. A candidate carries only `CandidateSource::Catalog { update_id,
   hardware_id }`: the helper asks the catalog for the link itself and never
   uses a URL or path from the caller.

**Download:** HTTPS only, and only from `download.windowsupdate.com` and its
subdomains (or `*.dl.delivery.mp.microsoft.com`), redirects included (each
hop is checked); an `http://` link on those hosts is fetched over `https://`.
At most 4 GiB. Partial downloads resume (`Range` + `If-Range` on the
server's ETag). The file's SHA-256 must equal the one the catalog published.
The cab is extracted into the helper's staging folder with path and size
checks (no `..`, absolute paths, device names or alternate data streams).

**Verify:** the extracted package is re-read, not trusted:
- an INF in it must list the claimed hardware id on a model line for this OS
  and architecture;
- its `DriverVer` version must equal the catalog's, its date the catalog's
  ± 1 day (the catalog shows dates in its own time zone), its provider the
  catalog's (ignoring case);
- the INF must name a catalog (`.cat`) for x64 that is in the package and
  whose `OSAttr` covers this Windows version;
- the `.cat`'s certificate must carry a Microsoft driver usage (WHQL or
  attestation); `verify` classifies the catalog honestly (`Whql` or
  `Attestation`) and rejects catalogs carrying neither.
These checks reuse the driver-pack source's INF parser and verifier
(`detent_sdio::verify`). Then the helper runs `WinVerifyTrust` on the `.cat`
and checks that the INF's files hash into it: that is what proves the
signature.

**Signer:** claimed as WHQL during scan (the catalog's web pages do not
distinguish WHQL from attestation); `verify` classifies the `.cat` honestly
(matching core policy, where WHQL and attestation tie against an installed
driver), and the helper derives the final signer class from the verified
certificate EKUs.

**Etiquette:** a plain `Detent/<version> (+https://github.com/ToTt0G/detent)`
user agent, no cookies, nothing about the PC but the hardware id being
searched; at most two requests in flight with 250 ms between starts; at most
800 requests per scan. Searches are cached for a day and details for a month
in `cache\catalog` beside the settings file
(`%LOCALAPPDATA%\Detent\cache\catalog`, or next to the file
`DETENT_SETTINGS` names, like every other per-user file; NVIDIA's lookups
likewise in `cache\nvidia`). The catalog sends no ETag/Last-Modified, so
the cache uses fixed lifetimes. The elevated helper does not use this
cache: the user can write it.

**Failure:** if the catalog can't be reached or its pages stop parsing, the
scan reports **one** soft failure for this source and stops asking; other
sources carry on. Now and then, under load, the catalog answers a search
with its page frame and nothing else (no results, no "no results" line):
the scan asks again after 1.5 s, then counts that search as no result,
logged but not reported. Only a catalog that answers none of a scan's
searches (four, or all it has if fewer) is reported.

## NVIDIA (`detent-catalog::nvidia`)

For NVIDIA display adapters (`PCI\VEN_10DE`, setup class Display).

- **Lookup:** the service NVIDIA's own app uses,
  `gfwsl.geforce.com/.../GFEClientContent_NG.getDispDrvrByDevid`, asked with
  the GPU's PCI device id, the Windows build, 64-bit, DCH, and Game Ready or
  Studio (Game Ready by default; `NvidiaConfig::studio`). One request per
  GPU, cached for a day. TinyNvidiaUpdateChecker (MIT) and NVCleanstall use
  NVIDIA's website lookup (`lookupValueSearch.aspx` / `AjaxDriverService`),
  which works from the GPU's marketing name; asking by device id needs no
  name matching. An unknown device id is "no driver", not an error. Only
  WHQL, DCH, non-beta drivers become candidates.
- **Versions:** NVIDIA's display version `582.78` is the last five digits of
  the Windows driver version `32.0.15.8278`. Display → Windows borrows the
  leading parts from the installed NVIDIA driver (so the two compare like
  their display versions), or uses `32.0.15.x` for the 560–599 releases
  when no NVIDIA driver is installed; otherwise the version is left unknown
  (policy then can only replace a generic driver). Windows → display is
  exact.
- **Package:** NVIDIA's installer EXE from `us.download.nvidia.com` (the only
  allowed host). **Detent never runs it.** Before opening the embedded 7-Zip
  archive, Detent checks the EXE's Authenticode signature with
  `WinVerifyTrust` and requires the leaf signer to be `NVIDIA Corporation`
  (both CN and O). It then finds the 7-Zip archive inside (signature + header
  CRC), and extracts only the `Display.Driver` folder. The helper installs
  that folder's INF (`nv_dispi.inf` for GeForce desktops) through the same
  path as every other driver, so it is journaled and can be rolled back.
  NVIDIA's other components (HD Audio driver, PhysX, the NVIDIA app) are
  **not** installed or updated; the DCH driver's control panel comes from the
  Microsoft Store as usual.
- **Re-resolution:** a candidate carries only `CandidateSource::Nvidia {
  download_id, studio, hardware_id }`. At download time the source asks NVIDIA
  again for that device and requires the same download id; if NVIDIA has
  published a newer driver in between, the download fails with "scan again".
- **Verify:** an INF in `Display.Driver` must list `PCI\VEN_10DE&DEV_xxxx`
  for this system; its `DriverVer` version must spell the display version and
  be at least the version the candidate was offered with; its date must be no
  later than NVIDIA's release date and at most 120 days before it; provider
  `NVIDIA`; the `.cat` it names must be in the folder, cover this Windows, and
  carry the WHQL usage. NVIDIA publishes no hash for the EXE: integrity rests
  on the catalog signature the helper checks with `WinVerifyTrust`.
- **Notebooks:** `Target::laptop` asks for the notebook package; a desktop
  package for a notebook GPU fails `verify` (its INF doesn't list the GPU).

### Swapping a GPU driver

Replacing the display driver blanks the screen for a few seconds, can crash
programs that use the GPU (games, video players, browsers' GPU process, and
Detent's own window: PLAN S1, the window re-attaches to the helper), and
sometimes needs a restart. Batches install graphics drivers last (after
everything but firmware, `detent_core::batch::plan`), one at a time, and
the helper's confirmation window warns that the screen may go dark while
one installs. Rollback uses the journal like any other driver.

## Driver packs (`detent-sdio`)

Snappy Driver Installer Origin packs (`DP_*.7z` plus SDIO's indexes) that
the user already has on disk. Detent matches them with a port of SDIO's own
matcher, extracts only the chosen driver's folder, and verifies the INF and
catalog as above. This source only reads packs on disk (the SDIO upstream
above is the one that downloads), and pack drivers
are only offered for devices without a working driver unless the user opts
in, and never for storage controllers.

## Legal notes

- Detent only **points to** official downloads (Microsoft's Windows Update
  servers, NVIDIA's download server). It does not mirror, repackage or
  redistribute driver files; the user's PC downloads them directly.
- Detent uses the catalog's and NVIDIA's public web endpoints the way their
  own web pages and apps do, at a gentle rate, with an honest user agent. If
  either service asks clients like Detent to stop, or the endpoints go away,
  that source is turned off; nothing else depends on it.
- Driver licences are the vendor's and apply as they would to a manual
  download. Skipping NVIDIA's installer skips the screen where it shows its
  licence, so the helper's confirmation window names NVIDIA's licence and
  its address before an NVIDIA driver is installed.
- Hardware ids and the Windows build are the only facts about the PC sent to
  these services, and only as part of the lookup itself.

## Later: an index server

Scanning the catalog page by page is slow (tens of seconds for a PC) and
breaks if Microsoft changes the page layout. A later option is a small
**index**: hardware id → the official URL, size and SHA-256 of the best
package per Windows build, built from the same public sources on a server
and signed like the app's update feed (minisign). Clients would fetch one
signed file instead of crawling, still download from the vendor's own
servers, and still verify everything above locally; the index would only be
a faster way to find the URL, never a source of files or of trust.
