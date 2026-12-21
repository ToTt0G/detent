# Vendor driver catalogs for a self-hosted driver server

Research for the personal-use Detent "driver server": the server indexes many
driver sources, maps hardware IDs to the newest package, and caches packages
only for devices that subscribe. Only Microsoft-signed (WHQL or attestation)
INF packages are ever installed. Vendor EXEs may be indexed if they contain
such a package.

Research date: **2026-12-21**. Facts marked **(verified)** were checked against
the live endpoint from basement-server on that date: HEAD/GET requests,
catalogs downloaded and parsed, and installer headers inspected. Facts marked
**(unverified)** come from documentation, third-party code or memory and were
not reproduced here. Sizes are the compressed download, with the unpacked size
in brackets.

---

## 0. Summary

| # | Source | Machine-readable? | HWIDs in catalog | Hash | Download gate | Package extraction |
|---|---|---|---|---|---|---|
| 1 | NVIDIA | JSON (undocumented, 2 endpoints) | device ID → driver (by query) | none | none | 7z SFX (already done) |
| 2 | AMD Adrenalin | JSON (`version.json` → `DrvDldDetails_*.json`) | `DEV-REV` SKU list | none | **Referer header** | 7z SFX |
| 3 | Intel DSA | ZIP of JSON (`dsadata.intel.com`) | `VEN_8086&DEV_xxxx[&SUBSYS_]` | SHA-1 | none | ZIP / RAR5 SFX / WiX Burn |
| 4 | Realtek | none | – | – | **captcha** | – |
| 5a | Dell | CAB→XML (index + per-model) | PCI ven/dev/subsys + PnP | MD5/SHA-1/SHA-256 | none | trailing 7z in DUP |
| 5b | HP | CAB→XML (platform list + per-platform reference) | full PnP IDs per device | MD5/SHA-256 | none | embedded CAB in SoftPaq |
| 5c | Lenovo | XML (per machine type + per-package descriptor) | full PnP IDs | SHA-256 | none | Inno Setup |
| 5d | Surface | none official (HTML pages) | – | – | none | MSI |
| 6 | ASUS | JSON web API by model | laptops: yes; boards: no | SHA-256 | none | ZIP/EXE (varies) |
| 6 | MSI / Gigabyte / ASRock | Ajax/HTML only | no | – | **Akamai / Imperva** | varies |
| 7 | MS Update Catalog | HTML scraping, or WSUS server-server sync (SOAP) | yes | SHA-1/SHA-256 | none | CAB |

---

## 1. NVIDIA

**Catalog/API.** No published API. Two undocumented JSON services on
`gfwsl.geforce.com` **(verified)**:

- `…/nvidia_web_services/controller.gfeclientcontent.NG.php/com.nvidia.services.GFEClientContent_NG.getDispDrvrByDevid/`
  is what Detent uses now (`crates/catalog/src/nvidia/mod.rs`). It takes a
  device ID, OS build, DCH flag and the Game Ready or Studio channel.
- `https://gfwsl.geforce.com/services_toolkit/services/com/nvidia/services/AjaxDriverService.php?func=DriverManualLookup&psid=<series>&pfid=<product>&osID=57&languageCode=1033&isWHQL=1&dch=1&sort1=0&numberOfResults=N`
  returns a list of drivers with `Version`, `IsWHQL`, `IsBeta`, `IsDC`,
  `IsCRD` (Studio), `ReleaseDateTime`, `DownloadURL` and `DownloadURLFileSize`
  **(verified, e.g. 621.47 released 2026-12-01)**. This is the website's
  manual-lookup backend. Use it for branches the device-ID lookup doesn't
  cover:
  - **Studio**: `IsCRD`/`upCRD` filter.
  - **Data-centre / RTX Enterprise / Quadro**: different `psid`/`pfid` values.
  - **Legacy branches** (e.g. R470 for Kepler): the product's own `pfid`
    returns the last driver for that product.
- The product tree comes from `https://www.nvidia.com/Download/API/lookupValueSearch.aspx?TypeID=1|2|3`
  (XML: product types, series, products) **(verified, 93 KB for TypeID=3)**.
  This maps marketing names, not PCI IDs, so pfid ↔ device-ID mapping needs
  a table. The INF `nv_dispi.inf` from one driver gives every DEV ID it
  supports. That is the cleanest mapping.
- `https://docs.nvidia.com/datacenter/tesla/drivers/releases.json`
  **(verified)** lists data-centre branches (LTS/PB/NFB), but only **Linux**
  runfiles. Windows data-centre drivers come from the AjaxDriverService.

**Contents.** No hardware IDs in responses (the query supplies them), no
hashes, WHQL flag yes. **Size/updates:** a few KB per query. New drivers
roughly every 2–4 weeks.

**Downloads.** Direct from `us.download.nvidia.com` (Akamai NetStorage),
with no cookies or referer **(verified, 1.03 GB EXE, HTTP 200)**.

**Terms.** NVIDIA's site terms §3.2(f) bar using "automated tools, such as
bots or crawlers" to access or copy site content, and §3.1 allows downloading
"one copy" for private use on one computer
([terms](https://www.nvidia.com/en-us/about-nvidia/terms-of-service/)).
`gfwsl.geforce.com` is an app API, not the website, but expect the same
stance. Keep the request rate tiny (one query per GPU per day).

**Extraction.** Easy, and already implemented: the 7-Zip archive embedded in
the Authenticode-signed EXE, folder `Display.Driver`.

---

## 2. AMD (Radeon/Adrenalin, chipset, Ryzen Master)

**Catalog/API: yes, for Adrenalin.** The AMD Software updater reads
**`https://drivers.amd.com/drivers/installer/json/version.json`** **(verified)**:
a JSON map from channel to the newest internal version and a details URL:

| key | details file (on `www2.ati.com/drivers/installer/json/`, redirects to `drivers.amd.com`) |
|---|---|
| `Consumer_Whql_Win10` | `DrvDldDetails_Consumer_WHQL_Win11.json` |
| `Consumer_Whql_Win10_AllAsics` / `_productionASICs` | `…_WHQL_Win11_c.json` / `…_p.json` |
| `Consumer_Maintenance_Win10` (RDNA1/2) | `DrvDldDetails_Consumer_RDNA1_RDNA2_Win11.json` |
| `Consumer_Legacy_Win10` | `DrvDldDetails_Consumer_Legacy_Win10.json` |
| `Consumer_beta_*` | `…_Optional_*.json` |
| `Workstation_*` (PRO Edition) | `drvdlddetails_ws_*.json` |
| `Falcon_Whql_Win10` (Boot Camp) | `DrvDldDetails_BootCamp_WHQL_Win10.json` |

A details file (8.9 KB) **(verified)** has `externalbuildversion` (26.12.1),
`internalbuildversion`, `releasedate`, `fullbuild` and `minimalbuild` URLs,
`fullbuildfilesize`, a `releasenotes` URL, a `manifestfile`, and a
**`skus` array of `DEVICE-REVISION` pairs** (`"1114-C1"`, `"13C0-D4"`;
399 in the current WHQL file). Those map directly to
`PCI\VEN_1002&DEV_1114&REV_C1`. No hashes. The file says nothing about WHQL
apart from the channel name ("WHQL" vs "Optional"/beta).

The plain `http://` URL just redirects to HTTPS. Updates come with each
Adrenalin release (monthly, plus hotfixes).

**Downloads: Referer-gated.** `drivers.amd.com/drivers/*.exe` without a
`Referer: https://www.amd.com/` header returns **302 to
"Download-Incomplete.html"**. With the header you get 200 and the 1.04 GB file
**(verified)**. No login or captcha.

**Chipset / Ryzen Master.** No JSON feed found. The chipset driver is listed
only on HTML support pages (`amd.com/en/support/downloads/drivers.html/chipsets/...`),
and amd.com timed out for automated fetches in this session **(unverified
whether it's bot-protected)**. Most AMD chipset INF packages (GPIO, I2C, PSP,
PPM) are also on Windows Update and the MS Catalog, which is the better
source. Ryzen Master is a utility with a kernel driver installed by its own
MSI, not a PnP INF driver. **Out of scope.**

**Terms.** The amd.com terms allow "personal and/or informational purposes".
No explicit anti-bot clause was found
([terms](https://www.amd.com/en/legal/copyright.html)) **(partly
verified)**. The Referer check is anti-hotlinking. Sending a Referer to get
around it is technically trivial, but it goes against what AMD intends.
Medium legal risk.

**Extraction.** Easy. The full installer has a 7z archive at offset ~1.78 MB
(a 7-Zip SFX) **(verified header)**. The display INF is reported to be under
`Packages/Drivers/Display/WT6A_INF/` **(unverified path)**. The minimal setup
is a web installer, so use `fullbuild`.

---

## 3. Intel

**Catalog/API: yes, the DSA data feed.** Intel Driver & Support Assistant
downloads **`https://dsadata.intel.com/data/en/data.json`** **(verified)**.
Despite the name it is a **150 KB ZIP** containing `software-configurations.json`
(446 KB), `meta.json` (with build date and SHA-1 `PayloadHash`), `os.json`,
`oem-support.json`, `system-gather.xml` and three .NET rule DLLs
(`DSARules*.dll`, for custom logic such as RST and graphics ordering). It was
rebuilt 2026-12-14 and appears to be weekly **(unverified cadence)**.

Each of the 34 entries has `Id`, `Version`, `Name`, `DisplayReleaseDate`,
`IsBeta`, `Files[]` (`Url` on `downloadmirror.intel.com`, **SHA-1 `Hash`**,
`Size`, `OperatingSystems[]` such as `windows-11-24h2-64`), and `Components[]`
with `Category`, `DchDriver` and **`DetectionValues`**: PCI IDs such as
`VEN_8086&DEV_2725&SUBSYS_*8086`. There are 3,674 detection values in total.

Coverage is **Graphics (13), LAN (64 components), Wi-Fi (10), Bluetooth (10),
Killer, NPU, Arc**. Chipset INF, RST, ME/CSME, Serial IO and Thunderbolt are
**not** in the feed. RST is handled by rules in the DLLs, and the rest is now
left to OEMs and Windows Update.

**Download centre.** `www.intel.com` returns **403 from AkamaiGHost** to curl
**(verified)**. The download pages are bot-protected, and the search is a JS
app. There is no public JSON feed for the full download centre **(not
found)**. The files themselves on **`downloadmirror.intel.com` are direct**
(200, no referer) **(verified)**.

**Terms.** Intel's [terms of use](https://www.intel.com/content/www/us/en/legal/terms-of-use.html)
prohibit "automated searches against Intel's systems" without written
permission (§4.1.14), data mining or harvesting metadata (§4.1.16), and
downloading "in a systematic or regular manner" (§4.1.17). §9.3 forbids
"copying or reproduction of Intel software to any other server or location"
unless its licence allows it, **which matters for the server's package
cache**. Highest written legal risk of the sources here. For personal use,
mitigate by fetching only on subscription and keeping the cache private.

**Extraction** (verified by format sniffing):
- LAN: a **plain ZIP** (`Wired_driver_31.3_x64.zip`).
- Graphics: `gfx_win_101.9261.exe` is a **WinRAR SFX (RAR5 overlay at 590,848)**.
  7-Zip and libarchive read RAR5. `unrar` source is not GPL-compatible.
- Wi-Fi/BT EXEs are **WiX Burn bundles** with embedded CABs. OSD instead
  swaps `.exe` for `.zip` to get Intel's "IT admin" driver ZIP: that ZIP
  sometimes lives under download ID +1…+3, so OSD probes those.
- Chipset INF `SetupChipset.exe -extract <dir>` **(unverified, needs Windows)**.

---

## 4. Realtek

- **No machine-readable catalog.** realtek.com has HTML lists
  (`/Download/List?cate_id=…`). The download link goes through
  `/Download/ToDownload?...` → JS `ToCaptcha()` → `/Download/Captcha?token=…`.
  That is a **captcha gate (verified)**, so automated fetching isn't practical.
- Realtek's own downloads are mostly old generic packages. Current UAD audio
  (HDAUDIO\FUNC_01&VEN_10EC), LAN (PCI\VEN_10EC&DEV_8125/8168) and card
  reader (PCI\VEN_10EC&DEV_52xx, USB\VID_0BDA) drivers ship through **Windows
  Update / MS Update Catalog** (many OEM-specific submissions) and through
  OEM catalogs (Dell/HP/Lenovo/ASUS all list Realtek packages with HWIDs).
  **Use those. Skip realtek.com.**

---

## 5. OEM enterprise catalogs

These are the best-structured sources. They are published on purpose for
SCCM/Intune and third-party tools, are unauthenticated, small, and come with
hashes and (mostly) PnP IDs.

### 5a. Dell (Dell Command | Update)

| File | Size | Updated | Contents |
|---|---|---|---|
| `https://downloads.dell.com/catalog/CatalogIndexPC.cab` | 455 KB (4.5 MB UTF-16 XML) | 2026-12-18 | 1,779 `GroupManifest` entries: system ID (SMBIOS SKU, e.g. `07E8`) → per-model cab path + MD5/SHA-1/SHA-256 |
| per-model, e.g. `FOLDER15361626M/1/Latitude_0928.cab` | ~80–400 KB (≈5 MB XML) | per model | every DUP for the model: `SoftwareComponent` with `path`, `vendorVersion`, `releaseDate`, `ComponentType` (DRVR/BIOS/FRMW/APAC), **`PCIInfo vendorID/deviceID/subVendorID/subDeviceID`** and **`PnPInfo PNPID/PnPProductID`**, **SHA-256** |
| `https://downloads.dell.com/catalog/CatalogPC.cab` | 3.0 MB (57.6 MB XML) | **2026-06-23** | all client DUPs in one file: 4,109 components, 3,015 drivers, 2,293 with PCI IDs, 111,702 `PCIInfo` rows; **MD5 only** |
| `https://downloads.dell.com/catalog/DriverPackCatalog.cab` | 337 KB (3.3 MB) | 2026-12-09 | whole-model WinPE/OS driver packs (CAB/EXE) by system ID; no HWIDs; MD5 |

All verified. `CatalogPC.cab` is six months older than the index, so it may
be frozen or deprecated. **Prefer `CatalogIndexPC` + per-model cabs**, which
have SHA-256 and PnP IDs. They are what DCU 5.x reads, and the Rust project
the-updater-3d uses them too. Catalog cabs use **MSZIP**, per-model ones use
**LZX**. The `cab` crate (already in Detent's lockfile) handles both
**(verified)**.

- **Downloads:** direct HTTPS from `downloads.dell.com`, no auth **(verified)**.
- **Terms:** no automated-access clause found on the pages checked. The
  catalogs exist for third-party tooling **(unverified: Dell's site terms
  were not read in full)**. Low risk.
- **Extraction (verified on `Intel-Integrated-Sensor-Solution-Driver_025D7…EXE`):**
  a Dell Update Package is a signed PE with a **7z archive appended at the
  end**. The last `7z\xBC\xAF\x27\x1C` header whose next-header offset fits
  the file is the payload. It contains `<build>/Drivers/INF/.../x64/*.inf`
  plus `.cat` files. Earlier 7z signatures in the file are false positives
  inside the stub. Alternatively run `/s /e=<dir>` or `/drivers=<dir>` on
  Windows. Easy.

### 5b. HP (HP Image Assistant / SoftPaqs)

| File | Size | Contents |
|---|---|---|
| `https://hpia.hpcloud.hp.com/ref/platformList.cab` | 49 KB (2.6 MB) | every platform: product name, `SystemID` (4-hex baseboard product, e.g. `8870`), supported OS builds |
| `https://hpia.hpcloud.hp.com/ref/<id>/<id>_64_<os>.<rel>.cab`, e.g. `8870/8870_64_11.0.24h2.cab` | ~70 KB (3.1 MB) | HPIA reference: **4,320 `<Device>` entries (`DeviceId` PCI\…, USB\…, ACPI\…, HID\…), each with `Solutions/UpdateInfo IdRef=spNNNNNN`**, plus 164 SoftPaq records (`Version`, `Category`, `Url`, **SHA-256**, MD5, `SupportedOS`, `SilentInstall`, `CvaUrl`, file details) |
| `https://hpia.hpcloud.hp.com/downloads/driverpackcatalog/HPClientDriverPackCatalog.cab` (also on `ftp.hp.com/pub/caps-softpaq/cmit/`) | 192 KB (2.3 MB) | 788 whole-model driver-pack SoftPaqs, with SHA-256, mapped by `SystemId` + OS |
| `spNNNNNN.cva` per SoftPaq | ~7 KB | INI-style metadata; driver CVAs have a `[Devices]` section with PnP IDs **(unverified for driver CVAs; the driver-pack CVA checked had none)** |

All on direct HTTPS, updated daily or weekly (platformList 2026-12-16)
**(verified)**. All cabs are **LZX** (`cab` crate OK). Coverage is
**commercial** platforms (EliteBook/ProBook/ZBook/Elite/Pro/Z). Consumer
Pavilion/Envy/OMEN are mostly absent **(unverified)**. Reference file naming
differs: older platforms use `_64_10.0.2009.cab` style **(per the-updater-3d
notes, unverified here)**. Use `platformList.xml` to pick a file that exists.

- **Terms:** HP documents HPIA reference files for enterprise use. No
  anti-bot gate. Low risk **(terms not read in full)**.
- **Extraction (verified on `sp135756.exe`, Intel Serial IO):** the SoftPaq
  EXE contains an **embedded MSCF cabinet**. There were two MSCF signatures;
  the valid one is the one whose `cbCabinet` fits in the file. It holds
  `src/driver/x64/*.inf`, `.sys` and `.cat` files plus HP's
  `InstallCmdWrapper.exe`. Easy, no execution needed. Older SoftPaqs may use
  other wrappers; `spXXXX.exe /s /e /f <dir>` on Windows is the fallback
  **(unverified)**.

### 5c. Lenovo (System Update / Thin Installer / Update Retriever)

| File | Size | Contents |
|---|---|---|
| `https://download.lenovo.com/catalog/<MTM4>_Win11.xml` (also `_Win10`), e.g. `20XW_Win11.xml` | 14 KB | 46 packages: descriptor `location`, `category`, **SHA-256 of the descriptor** |
| package descriptor, e.g. `pccbbs/mobiles/n32li04w_2_.xml` | ~6 KB | name, version, release date; **`_PnPID` / `HardwareID` lists** in `DetectVersion`, `DetectInstall` and `Dependencies` (with OS/build/BIOS rules); `ExtractCommand` (`/VERYSILENT /DIR=… /EXTRACT="YES"`); installer filename with **SHA-256** (`<CRC>`) and size; **XML-DSig signature** |
| `https://download.lenovo.com/cdrt/td/catalogv2.xml` | 1.4 MB | 513 models → machine types, newest BIOS and SCCM driver-pack URLs + SHA-256/MD5 |

All verified, all direct HTTPS. The per-model XML had been modified the
same day. `<MTM4>` is the first four characters of SMBIOS Type 1 Product
(`20XWxxxxUS` → `20XW`). Coverage is **Think\*** (ThinkPad, ThinkCentre,
ThinkStation, some ThinkBook). IdeaPad/Legion use Lenovo Vantage instead
**(unverified)**. Package descriptors have rich dependency rules (`_Bios`,
`_OS`, `_WindowsBuildVersion`, `_Driver` with version comparison). jantari's
**LSUClient** (MIT) is a full evaluator for them.

- **Extraction:** installers are **Inno Setup** (`Inno Setup` marker
  **verified** on `n32li04w.exe`). Unpack them with `innoextract` (zlib
  licence, runs on Linux, no execution) or `/VERYSILENT /EXTRACT=YES` on
  Windows. Easy.
- **Terms:** published for Lenovo's own tools and Update Retriever.
  Low risk.

### 5d. Microsoft Surface

- **No machine-readable catalog.** Driver/firmware MSIs are per model on
  `download.microsoft.com` and are listed on Learn and Download Center HTML
  pages
  ([Surface driver/firmware](https://learn.microsoft.com/en-us/surface/manage-surface-driver-and-firmware-updates),
  [System SKU reference](https://learn.microsoft.com/en-us/surface/surface-system-sku-reference)
  for SMBIOS `SystemSKU` → model). OSD scrapes these into
  `core/driverpacks/surface.json` (`SystemId`, `Url`, `FileName`, no hash)
  **(verified in OSD repo)**.
- Surface drivers and firmware **are published to Windows Update / the MS
  Catalog**, which Detent already covers. The MSIs bundle the same INF
  packages (extract with `msiextract`/`msiexec /a`). **Low value for v1.**

### SMBIOS: identifying the PC or board

| Vendor | Key | WMI / SMBIOS field |
|---|---|---|
| Dell | system ID (`0A9D`) | Type 1 `SKU Number` (`Win32_ComputerSystem.SystemSKUNumber`, `MS_SystemInformation.SystemSKU`) |
| HP | platform ID (`8870`) | Type 2 baseboard `Product` (`Win32_BaseBoard.Product`) |
| Lenovo | machine type (`20XW`) | first 4 chars of Type 1 `Product Name` (`Win32_ComputerSystem.Model`) |
| Surface | `Surface_Laptop_5_1979` style | Type 1 `SKU Number` |
| ASUS laptops | `GA402RJ` | Type 1 `Product Name` |
| ASUS / MSI / Gigabyte / ASRock boards | `ROG STRIX B550-F GAMING`, `MAG B550 TOMAHAWK (MS-7C91)`, `B650M GAMING X AX` + `Version` rev | Type 2 `Manufacturer` / `Product` / `Version` |

The client can read these without WMI through
`GetSystemFirmwareTable('RSMB')` (raw SMBIOS) and send only the
vendor + key to the server. Board vendors' names need normalizing: ASUS's API
wants the marketing name. Gigabyte strings carry `(rev.1.x)`.

---

## 6. Motherboard vendors

| Vendor | API | Verified behaviour |
|---|---|---|
| **ASUS** | `https://rog.asus.com/support/webapi/product/GetPDDrivers?website=global&model=<model>&cpu=<model>&osid=52&systemCode=rog` (ROG); `https://www.asus.com/support/webapi/ProductV2` and `/support/api/product.asmx/GetPDOS` for non-ROG | JSON by category: `Version`, `Title`, `ReleaseDate`, `DownloadUrl.Global` (direct, `dlcdnets.asus.com`), **`sha256`**, `IsRelease`, `HardwareInfoList[]`. **Laptops (GA402RJ): `HardwareInfoList` has PnP IDs** (e.g. `PCI\VEN_14C3&DEV_0616&SUBSYS_…`). **Boards (ROG STRIX B550-F): empty.** Model must be the hyphenated slug (`ROG-STRIX-B550-F-GAMING`) on rog.asus.com. `osid=52` = Win11 x64. Undocumented. Used by G-Helper (GPL-3) and the-updater-3d (MIT). |
| **MSI** | `https://www.msi.com/api/v1/product/support/panel?product=<slug>&type=driver` | **403 Akamai "Access Denied"** to curl, and `www.msi.com/support/download` also 403 **(verified)**. Would need a real browser. |
| **Gigabyte** | `https://www.gigabyte.com/Ajax/SupportFunction/GetLevelInfo`, `/Ajax/Product/GetModelInfoByAjax` (per gigabte_scraper) | `www.gigabyte.com` support pages **403 (verified)**. Gigabyte Control Center's BIOS list `https://mb.download.gigabyte.com/FileList/Swhttp/DriverUpd/BIOS/ver2.ini` is open (UTF-16 INI, 118 KB) **(verified)**. No equivalent driver list was found at obvious paths. |
| **ASRock** | none; HTML per board | **Imperva/Incapsula challenge (verified)**. |

Board-vendor driver packages are almost always repackaged Intel/AMD/Realtek/
MediaTek/Killer drivers, which are also on Windows Update and the MS Catalog.
Board vendors add little except for odd devices (fan/RGB controllers,
which are often unsigned or not INF-based). **Only ASUS is practical
(laptops especially).** Skip MSI, Gigabyte and ASRock in v1.

ASUS terms: not reviewed. The API is undocumented. Medium-low risk at
1 query per model per day.

---

## 7. Others

### Microsoft Update Catalog in bulk

- **Scraping** (`Search.aspx`, `ScopedViewInline.aspx`, `DownloadDialog.aspx`)
  is what Detent does now, as do MSCatalog (MIT) and kbupdate (MIT). There is
  no official catalog API and no bulk export.
- **Better: the WSUS server-server sync protocol** ([MS-WSUSSS]). This is
  what a WSUS server uses to sync from Microsoft Update at
  `https://sws.update.microsoft.com`. Microsoft's own open-source
  implementation **[microsoft/update-server-server-sync](https://github.com/microsoft/update-server-server-sync)
  (MIT, C#, last push 2023-08)** syncs metadata for any category, **including
  Drivers**. Its `DriverMetadata` exposes `HardwareID`, `WhqlDriverID`,
  `Manufacturer`, `Company`, `Provider`, `Versioning` (date + version) and
  `Class` **(verified in source)**. It also has a client-sync endpoint for
  drivers. This gives real HWID → update mapping with SHA-1/SHA-256 file
  hashes and no HTML parsing. It works anonymously in practice: WSUS's
  `DssAuthWebService` is anonymous **(unverified, not run)**.
  Costs:
  - the driver category is **very large** (hundreds of thousands of updates,
    many GB of metadata) **(unverified figure)**;
  - the protocol is SOAP plus a cookie/auth dance;
  - a Rust port is work. A filtered sync (by classification or product) or
    running `upsync` as a sidecar is an option.
- Microsoft announced **WSUS driver sync deprecation** (June 2024, for
  2025-04-18), then **reversed it on 2025-04-07** pending a "revised
  timeline"
  ([announcement](https://techcommunity.microsoft.com/blog/windows-itpro-blog/deprecation-of-wsus-driver-synchronization/4177831),
  [The Register](https://www.theregister.com/2025/02/19/wsus_drive_sync_deprecated/)).
  **Risk: it can still go away.**

### wsusscn2.cab

705 MB, refreshed with security releases (Last-Modified 2026-12-15)
**(verified)**. Microsoft says it "contains info about security-related
updates" ([Learn](https://learn.microsoft.com/en-us/windows/win32/wua_sdk/using-wua-to-scan-for-updates-offline)).
**No drivers. Not useful.**

### Windows Update for Business / Autopatch driver management

The Graph API (`/beta/admin/windows/updates/...`, `driverUpdateCatalogEntry`,
`applicableCatalogs`) lists only drivers **applicable to devices enrolled in
an Entra tenant**. It needs Windows Autopatch / WUfB prerequisites and
licensing plus `WindowsUpdates.ReadWrite.All`, and it is a beta API
([Learn](https://learn.microsoft.com/en-us/windows/deployment/update/deployment-service-drivers)).
It is not a bulk catalog. Delivery is through Windows Update anyway.
**Not suitable for a personal server.**

### Logitech, Broadcom, MediaTek, Qualcomm, Killer, Synaptics/ELAN (not verified this session)

- **Logitech:** device drivers (Unifying/Bolt, webcams) come through Windows
  Update. The Logi Options+ / G HUB apps aren't INF drivers. No catalog.
- **Broadcom:** NIC/Wi-Fi/BT drivers come through Windows Update and OEMs.
  Broadcom's support portal moved behind a Broadcom account for many products
  **(unverified for Ethernet client drivers)**.
- **MediaTek:** Wi-Fi/BT drivers (PCI\VEN_14C3) are released only via
  OEMs and Windows Update. They appear in ASUS/Lenovo/HP/Dell catalogs with
  HWIDs **(ASUS laptop sample verified)**.
- **Qualcomm:** Atheros/FastConnect Wi-Fi and Snapdragon X drivers come
  through Windows Update and OEMs. No public catalog.
- **Killer:** now Intel. **Covered by the Intel DSA feed** (Killer
  Performance Suite, Killer AX1650 drivers) **(verified)**.
- **Synaptics / ELAN touchpads:** both vendors refer users to the OEM. Drivers
  are on Windows Update / MS Catalog (heavily OEM-specific via `SUBSYS` or
  ACPI IDs like `ACPI\SYN…`, `ACPI\ELAN…`) and in OEM catalogs.

All of these are best reached through the **MS Catalog + OEM catalogs**.

---

## 8. Existing open-source aggregators

| Project | Licence | What it uses | Useful for us | GPL-3 compatible? |
|---|---|---|---|---|
| [OSDeploy/OSD](https://github.com/OSDeploy/OSD) (PowerShell; OSDCloud) | **GPL-3.0** | Dell `DriverPackCatalog`/`CatalogPC`/DCU; HP `HPClientDriverPackCatalog` + HPIA reference; Lenovo `catalogv2`; **Intel DSA `data.json`** (Wi-Fi/Ethernet packs); Surface (scraped → JSON); snapshot catalogs in `core/driverpacks/{dell,hp,lenovo}.xml`, `surface.json` | URL list, field mapping, Intel `.exe→.zip` trick, Surface SKU table | **Yes**: port logic with attribution |
| [maurice-daly/DriverAutomationTool](https://github.com/maurice-daly/DriverAutomationTool) | **PolyForm Shield 1.0.0** (source-available, non-compete) | Dell/HP/Lenovo/Microsoft/Acer driver-pack catalogs; extracts by running vendor EXEs | Read for facts (URLs, switches) only | **No**: don't copy code |
| [MSEndpointMgr/ModernDriverManagement](https://github.com/MSEndpointMgr/ModernDriverManagement) | MIT | Same OEM driver-pack catalogs (ConfigMgr) | Model matching | Yes (MIT → GPL) |
| [jantari/LSUClient](https://github.com/jantari/LSUClient) | MIT | Lenovo per-model catalogs + package descriptors; evaluates `Dependencies`/`DetectInstall` rules | **Reference implementation of the Lenovo rule language** | Yes |
| [CIoudGuy/the-updater-3d](https://github.com/CIoudGuy/the-updater-3d) (Rust/Tauri, very new, 3★) | MIT | Dell `CatalogIndexPC` + per-model, HP HPIA reference, Lenovo per-MTM, ASUS web API, Gigabyte BIOS INI. Notes MSI/ASRock as blocked. | **Rust code for the same OEM parsers** (BIOS-focused but parses drivers + HWIDs) | Yes |
| [seerge/g-helper](https://github.com/seerge/g-helper) | GPL-3.0 | ASUS `GetPDDrivers`/`GetPDBIOS` | ASUS URL parameters | Yes |
| [microsoft/update-server-server-sync](https://github.com/microsoft/update-server-server-sync) | MIT | MS Update server-server sync, incl. drivers | Protocol reference for bulk MS metadata | Yes |
| [ryan-jan/MSCatalog](https://github.com/ryan-jan/MSCatalog), [potatoqualitee/kbupdate](https://github.com/potatoqualitee/kbupdate) | MIT | MS Catalog scraping | Already covered by `mucat` | Yes |
| Snappy Driver Installer Origin | GPL-3.0 **(unverified)** | Its own driver packs | Already used (`detent-sdio`) | Yes |
| HP CMSL, Dell Command Update, Lenovo Update Retriever | proprietary | – | Behaviour reference only | – |

MIT, BSD and GPL-3.0 code can be incorporated into Detent (GPL-3.0-or-later)
with the notices kept. PolyForm Shield cannot. Facts such as URLs, field
names and command-line switches aren't copyrightable, so reading DAT for those
is fine.

---

## 9. Implementation notes for the server

- **CAB:** Dell catalogs use MSZIP. HP refs, Dell per-model and HP SoftPaq
  payloads use LZX. Detent's `cab_extract.rs` and the `cab` crate cover both.
- **Archive formats to support**, all extractable without running vendor
  code:
  - 7z: NVIDIA, AMD, Dell DUP trailer;
  - CAB: HP SoftPaq, MS Catalog;
  - ZIP: Intel LAN, ASUS;
  - Inno Setup: Lenovo (innoextract-style parser);
  - RAR5: Intel graphics (read-only decoder, e.g. libarchive);
  - WiX Burn: Intel Wi-Fi/BT (attached container = CABs);
  - MSI: Surface (`msiextract`, or OLE + CAB).
  Anything else goes to a Windows sandbox with the vendor's extract switch.
- **Trust:** on top of WinVerifyTrust on the `.cat` (already in Detent),
  check the vendor's **Authenticode leaf** on the outer EXE (NVIDIA already
  does), and the catalog hash where one exists (Dell/HP/Lenovo/ASUS SHA-256,
  Intel SHA-1). AMD and NVIDIA give no hash.
- **OEM-specific packages:** OEM catalogs target SMBIOS models. An OEM INF
  usually lists `SUBSYS_xxxxyyyy` IDs, so HWID matching should rank by
  specificity, as `mucat` already does. Don't install a Dell package on an HP
  machine just because the generic `VEN&DEV` matches unless the user allows
  it.
- **Caching and licences:** NVIDIA's "one copy", Intel §9.3 "no copying to
  another server" and the AMD EULA mean the server's cache should stay
  private to the owner's own machines. Fetch on subscription, not
  speculatively. This keeps it within personal use and consistent with
  Detent's "never redistribute" rule.

---

## 10. Recommended sources for v1 of the server

Ranked by value ÷ (effort × risk).

| Rank | Source | Coverage | Effort | Reliability | Legal risk |
|---|---|---|---|---|---|
| 1 | **Windows Update + MS Update Catalog** (existing `detent-wu`, `mucat`) | Broadest: every vendor's WHQL submissions, incl. Realtek, Synaptics, ELAN, MediaTek, Qualcomm, Broadcom, Surface | Done (port to server) | Medium (HTML scraping, no API) | Low–medium (undocumented use) |
| 2 | **Lenovo per-MTM catalogs + package XML** | ThinkPad/ThinkCentre/ThinkStation: full PnP IDs, SHA-256, signed XML | Low (XML + Inno unpacker) | High (stable for years, used by LSU/Thin Installer) | Low |
| 3 | **Dell `CatalogIndexPC` + per-model cabs** | Latitude/Precision/OptiPlex/XPS/Inspiron/Vostro: PCI + PnP IDs, SHA-256 | Low (CAB/XML + 7z trailer) | High (DCU depends on it) | Low |
| 4 | **HP HPIA reference files** | Commercial HP: per-device PnP → SoftPaq, SHA-256 | Low–medium (pick ref file via platformList; CAB payload) | High (HPIA depends on it) | Low |
| 5 | **Intel DSA `data.json`** | Intel Graphics/Arc, Wi-Fi, BT, LAN, Killer, NPU (retail): PCI IDs, SHA-1 | Low (ZIP/JSON); medium for RAR5/Burn extraction | High (DSA depends on it) | **Medium–high** (ToS §4.1.14/§9.3) |
| 6 | **NVIDIA** (existing + AjaxDriverService for Studio, RTX Enterprise/data-centre, legacy) | All NVIDIA GPUs | Low (extend existing) | Medium–high (undocumented but long-lived) | Medium (ToS bans bots) |
| 7 | **AMD `version.json` → `DrvDldDetails`** | Radeon consumer/PRO/legacy: `DEV-REV` list | Low (JSON + 7z) | Medium (undocumented; Referer gate) | Medium (Referer workaround) |
| 8 | **ASUS web API** | ASUS laptops (PnP IDs) and boards (no IDs, by model) | Medium (model-name normalization) | Medium (undocumented) | Medium-low |
| later | **WSUS server-server sync** (`sws.update.microsoft.com`) | Same as MS Catalog but in bulk, structured HWIDs | High (SOAP protocol port, large data) | Medium (driver sync deprecation reversed but pending) | Low |
| skip | Realtek site, MSI, Gigabyte, ASRock | – | Very high (captcha / Akamai / Imperva) | Low | Medium–high (bypassing bot protection) |
| skip | wsusscn2.cab, WUfB/Autopatch Graph, Surface pages | No drivers / tenant-only / already on WU | – | – | – |
