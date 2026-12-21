# Driver coverage

How many common Windows 10/11 devices a Detent depot can find a driver for,
which upstream supplies it, and what is still missing and why.

## How it is measured

- **The matrix.** `crates/depot/tests/coverage/devices.toml` lists 315
  devices sold in desktops and laptops since 2018, in 16 categories: AMD and
  Intel platform devices, Ethernet, Wi-Fi, Bluetooth, HD Audio codecs and
  controllers, USB audio, NVIDIA, AMD and Intel graphics, storage
  controllers, touchpads, card readers, cameras and fingerprint readers.
  - Ids come from pci.ids, usb.ids and the hardware ids that vendor INFs list
    (SDIO packs, Intel and AMD packages, the Microsoft Update Catalog). None
    is made up.
  - PCI devices are listed with a real subsystem, as a PC reports them.
    Vendor INFs for Realtek, MediaTek and Qualcomm Wi-Fi, laptop GPUs and
    card readers list only subsystem-specific ids (or a class form, such as
    `PCI\VEN_10EC&DEV_5249&CC_FF00`). Windows matches ids exactly, so a bare
    `VEN&DEV` in the matrix would report gaps no real PC has.
  - `inbox = true` marks the 32 devices Windows normally runs on its own
    driver (USB audio class, UVC cameras, AHCI, NVMe, HD Audio for HDMI).
- **The tool.** `crates/depot/tests/coverage.rs` expands each id into the
  hardware and compatible ids Windows derives for it, builds an inventory of
  all 315 devices (driverless, Windows 11 24H2 x64) and runs the depot's own
  plan against a data folder's index files, opened read-only.
  - A device is **covered** when the plan picks an offer that matches one of
    the device's own ids, not a class or bare-vendor id.
  - The per-upstream columns count devices for which that upstream has a
    Windows 11 x64 offer, whether or not the plan chose it.

```sh
# Inventory, to POST to a depot so its on-demand upstreams look the devices up:
DETENT_COVERAGE_INVENTORY=inventory.json \
  cargo test -p detent-depot --test coverage -- --ignored inventory
# Report from a depot's data folder:
DETENT_COVERAGE_DATA=<data dir> DETENT_COVERAGE_OUT=report.md \
  cargo test -p detent-depot --test coverage -- --ignored report
```

## Results

Measured in December 2026, for a driverless Windows 11 24H2 x64 PC holding
every device in the matrix.

| | Covered | Of the 283 that need a vendor driver |
|---|---|---|
| Before: the live depot's index, first matrix | 248 of 315 | 240 |
| The same index, matrix corrected | 275 of 315 | 267 |
| After: SDIO plus catalog, NVIDIA, AMD and Intel lookups, with the fixes below | 278 of 315 | 270 |

- **Before.** The live depot's index (read-only) held SDIO, AMD and Intel
  offers. No PC had sent it an inventory yet, so the catalog and NVIDIA,
  which look devices up on demand, had nothing.
- **Matrix corrected.** Most of the first gap list was the matrix:
  - Wi-Fi and laptop GPUs listed without a subsystem;
  - card readers without their class (Realtek's INFs list `&CC_FF00`);
  - composite USB devices without their interface (`&MI_00`: ALC4080 USB
    audio, Creative G6, Goodix 5385). This fix came last, so the "Matrix
    fixed" column still lacks it; the "After" column has it.
- **After.** The same SDIO index, plus a local depot built with the fixes below,
  whose catalog, NVIDIA, AMD and Intel upstreams indexed the matrix's
  inventory, sent once as a desktop and once as a laptop (NVIDIA answers
  per form factor).
  - The catalog now indexes 640 offers for the matrix, against 162 before
    the query fix.
  - NVIDIA offers drivers for all 29 GeForce GPUs, against 1 before the 206
    fix.
  - SDIO alone already covers every device the catalog and NVIDIA cover:
    the gain from "Matrix fixed" to "After" is the `&MI_00` fix. The
    catalog, NVIDIA, AMD and Intel give second sources and newer drivers
    (the plan picks NVIDIA's own driver for the GeForce cards: 582.78,
    32.0.15.8278, for the GTX 1060 against SDIO's 32.0.15.8266; 621.47 of
    December 2026 for the RTX 3090 and 4090, against SDIO's July build).
  - Storage drivers the catalog offers (AMD SATA and RAID, Intel VMD, the
    O2 Micro reader's SCSIAdapter driver) are now refused, as policy
    intends. Before the class fix, the depot planned them.

| Category | Before | Matrix fixed | After |
|---|---|---|---|
| chipset-amd | 14/26 | 14/26 | 14/26 |
| chipset-intel | 48/53 | 48/53 | 48/53 |
| lan | 19/20 | 19/20 | 19/20 |
| wifi | 24/40 | 40/40 | 40/40 |
| bluetooth | 19/19 | 19/19 | 19/19 |
| audio-codec | 35/35 | 35/35 | 35/35 |
| audio-controller | 8/15 | 8/15 | 8/15 |
| audio-usb | 3/6 | 4/6 | 6/6 |
| gpu-nvidia | 25/29 | 29/29 | 29/29 |
| gpu-amd | 18/18 | 18/18 | 18/18 |
| gpu-intel | 18/18 | 18/18 | 18/18 |
| storage | 1/8 | 1/8 | 1/8 |
| input | 5/7 | 5/7 | 5/7 |
| card-reader | 3/10 | 9/10 | 9/10 |
| camera | 3/5 | 3/5 | 3/5 |
| fingerprint | 5/6 | 5/6 | 6/6 |

Per upstream, after (devices with a Windows 11 x64 offer for one of their
own ids, whether or not the plan chose it):

| Category | Covered | Inbox gaps | sdio | catalog | nvidia | amd | intel |
|---|---|---|---|---|---|---|---|
| chipset-amd | 14/26 | 7 | 18 | 15 | · | · | · |
| chipset-intel | 48/53 | 0 | 53 | 53 | · | · | 3 |
| lan | 19/20 | 0 | 17 | 6 | · | · | 6 |
| wifi | 40/40 | 0 | 40 | · | · | · | 19 |
| bluetooth | 19/19 | 0 | 19 | 6 | · | · | 7 |
| audio-codec | 35/35 | 0 | 35 | 27 | · | · | · |
| audio-controller | 8/15 | 7 | 8 | 7 | · | · | · |
| audio-usb | 6/6 | 0 | 6 | 3 | · | · | · |
| gpu-nvidia | 29/29 | 0 | 29 | 4 | 29 | · | · |
| gpu-amd | 18/18 | 0 | 17 | 13 | · | 18 | · |
| gpu-intel | 18/18 | 0 | 18 | 4 | · | · | 18 |
| storage | 1/8 | 6 | 4 | · | · | · | · |
| input | 5/7 | 2 | 5 | 2 | · | · | · |
| card-reader | 9/10 | 0 | 10 | 4 | · | · | · |
| camera | 3/5 | 2 | 3 | 3 | · | · | · |
| fingerprint | 6/6 | 0 | 6 | 5 | · | · | · |

**What changed in Detent**

- **Catalog queries** (`mucat::queries`, used by the depot and the PC): PCI
  and HD Audio ids are searched without `&REV_`.
  - The catalog finds nothing for an id with a revision. The same id without
    it finds every update that lists it, because the search matches the
    start of an id.
  - Each device gets three searches, and two of them went to revision forms.
    A 315-device inventory used up the depot's page budget before it
    reached the Marvell, Goodix and Creative devices.
- **Catalog offers carry their class:** the depot's catalog offers had no
  class GUID, so policy could not see that AMD's RAID and SATA drivers and
  Intel's VMD driver are storage drivers. For driverless controllers the
  depot planned them, against the rule that keeps storage drivers to
  Windows Update.
  - The details page's "Driver Class" is the catalog's own grouping:
    Intel's VMD driver, a SCSIAdapter driver, is filed as `OtherHardware`.
  - The INF class is now read from the update's title
    (`Intel Corporation - SCSIAdapter - 20.2.4.1019`).
- **NVIDIA lookup:** NVIDIA's CDN sometimes answers a lookup with `206` and
  the whole body. Before, that failed NVIDIA's lookup for every GPU of the
  inventory. A 206 is now accepted when its JSON parses, which it does only
  when complete.
- **Policy** (`detent-core`, used by the depot's plan and by the PC's own
  sources):
  - Never an older driver, inbox drivers included.
  - A match on a generic id (`*PNP0103`, `HID_DEVICE_UP:…`, class ids)
    never replaces a working driver.
  - "Better signature" only when the source states the signature.
  - A working storage controller on Windows' own driver keeps it unless the
    vendor's version is higher. A real PC had been offered AMD's 2015 AHCI
    driver 1.3.1.276 over the inbox 10.0.26100 one.
  - An undated candidate from the installed driver's vendor is compared by
    version. Intel's feed has no `DriverVer` dates, so its offers never
    replaced a working Intel driver before.
  - This doesn't change coverage, which is measured on driverless devices.
    It removes bad offers for working ones.

## Remaining gaps and why

- **Boot-critical storage** (AMD SATA AHCI and RAID, Intel VMD/RST, Intel
  RST SATA RAID, and the O2 Micro card reader, whose BayHub driver is a
  SCSIAdapter miniport): SDIO, Intel and the catalog have offers, but policy never takes a
  storage controller driver from a repackaged source (a pack or a depot).
  These come from Windows Update only. This is by design: a wrong storage
  driver leaves a PC unable to boot.
  - The same rule covers the AMD RAID bottom device (`1022:B000`). The
    catalog lists AMD's RAID driver for it by class (`&CC_0108`), but it is
    a SCSIAdapter driver.
- **AMD 600-series SATA (`1022:43F6`):** no vendor driver exists. The
  catalog has nothing, no SDIO pack or AMD package lists it, and it runs on
  Windows' own AHCI driver.
- **Marvell AQtion AQC107:** the catalog's drivers list only one OEM's
  subsystem (`SUBSYS_08731028&REV_02`, Dell). Windows matches ids exactly,
  so they are right not to be offered to other cards, and no SDIO pack
  lists the chip.
- **Inbox gaps** (`inbox = true`): USB Audio class devices, UVC cameras,
  AHCI and NVMe controllers, and HD Audio controllers for HDMI audio. They
  work without a vendor driver; an offer would be a bonus.
- **Old drivers:** the report's "Old" list (newest offer before 2022) is
  mostly hardware whose vendor stopped updating: Broadcom BCM4352/4360,
  Conexant codecs, VIA VT2021, early Synaptics and ELAN touchpads.
- **Not deliverable:** two Killer Ethernet adapters (E2600, E3000) are
  covered by an Intel offer the depot cannot store. The PC is offered the
  driver and downloads it from Intel.

## Upstreams that stay out

- **MSI, Gigabyte, ASRock.** Re-checked in December 2026 with a plain HTTPS
  client:
  - MSI's support API (`www.msi.com/api/v1/product/support/...`) and
    Gigabyte's support pages answer 403 with an Akamai "Access Denied" page.
  - ASRock's board and download pages answer with an Imperva (Incapsula)
    challenge.

  None of them offers a public machine-readable feed. Detent does not get
  around bot protection, so their boards are covered through the chip
  vendors' drivers (Realtek, Intel, AMD, MediaTek) from SDIO, Intel, AMD and
  the catalog.
