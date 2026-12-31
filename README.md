<p align="center">
  <img src="assets/icon/detent.svg" width="104" height="104" alt="Detent icon: a bone-coloured dial with a jade ring and a charcoal knob">
</p>

<h1 align="center">Detent</h1>

<p align="center">
  <strong>A free, open-source driver updater for Windows.</strong><br>
  Scan, one click, done. With Undo.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL--3.0--or--later-1E7A57" alt="Licence: GPL-3.0-or-later"></a>
  <img src="https://img.shields.io/badge/Windows-10%2022H2%2B%20%C2%B7%2011%20%C2%B7%20x64-1E2320" alt="Platform: Windows 10 22H2 or later and Windows 11, x64">
  <a href="https://github.com/ToTt0G/detent/actions/workflows/ci.yml"><img src="https://github.com/ToTt0G/detent/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/hero-dark.png">
    <img src="docs/media/hero-light.png" width="900" alt="The Detent window on Windows 11: one dial with the number of driver updates found in its centre, the device names beside it, and Install all underneath">
  </picture>
</p>

<p align="center"><sub>The real app on Windows 11. The light screenshot is a real PC's scan; the dark one shows sample data.</sub></p>

Detent is a free, open-source driver updater for Windows 10 and 11. It looks
for newer drivers in Windows Update, the Microsoft Update Catalog and NVIDIA's
official lookup, installs only drivers that carry a Microsoft signature, and
changes nothing until you click. Every change is written to a journal so it
can be rolled back. No ads, no paid tier, no telemetry.

> **Status: pre-release.** Detent already scans real PCs, and its first real
> installs are being tested now. [Download the 0.2.5 preview](https://github.com/ToTt0G/detent/releases/tag/v0.2.5)
> (`Detent-win.msi`). It is not code-signed yet, so Windows SmartScreen asks
> first: **More info → Run anyway**. See [Status](#status) for exactly what works.

## Why Detent

Updating drivers should be boring. You should see what will change, click
once, and be able to take it back.

- **One dial.** The number in the middle is how many updates were found.
  Click it and they install. That is the whole app.
- **Nothing happens without your click.** No background installs, no
  schedule, no "fix now" pop-ups. A scan only reads.
- **Only Microsoft-signed drivers.** Each package is checked again, in a
  folder only administrators can write to, right before it is installed.
- **Undo.** Detent records the driver each device had before and after, and
  rolls back with Windows' own driver rollback. It also makes a restore point
  for each batch when Windows allows it, and tells you when it could not.
- **You choose.** Skip any driver, install one category, or install a single
  driver. Firmware is never part of "Install all".
- **Free, all of it.** There is one version. No ads, no upsells, no account,
  no telemetry.

## See it work

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/dial-flow-dark.gif">
    <img src="docs/media/dial-flow-light.gif" width="860" alt="Animation of Detent's dial: the scan finds five drivers, hovering the centre shows their names and Install all, one click downloads and installs them as the ring fills with jade, the ring closes, and an Undo button appears">
  </picture>
</p>

<p align="center"><sub>Recorded from the interactive design prototype with sample data (<a href="docs/design/one-dial-v4.html">one-dial-v4.html</a>). The app follows it closely; the stills on this page are the app itself.</sub></p>

## How it works: scan, one click, undo

**1. Scan.** Detent scans when it opens. Your devices are listed at once,
then each source answers in its own time. A Windows Update search can take up
to a minute, and the first Update Catalog search several. Results join the
ring as they arrive.

**2. One click.** Hover the centre to see every driver by name, and hover one
to see its old and new version. Click to install them all, or open the list
to pick.
Downloads run in parallel. Installs run one at a time: network drivers wait
until every download has finished, and graphics drivers go last, because the
screen can go dark for a few seconds while one is replaced.

**3. Undo.** When the ring closes, an Undo button appears. History keeps
every change with its before and after versions, and any entry can be rolled
back later. A rollback is an entry too, so you can undo the undo.

<table>
  <tr>
    <td width="50%"><img src="docs/media/shot-list.png" alt="Detent's list view on a real PC: an NVIDIA GeForce GTX 1060 driver going from 32.0.15.8266 to 32.0.15.8278, 913 MB, and a USB device extension from 1.0.18 to 1.0.19"></td>
    <td width="50%"><img src="docs/media/shot-installing.png" alt="Detent installing five drivers: the ring fills with jade arcs, the centre shows about 4 minutes left, and the driver being installed is named below"></td>
  </tr>
  <tr>
    <td align="center"><sub>The list: old → new version and size. Real scan.</sub></td>
    <td align="center"><sub>Installing, with time left. Sample data.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/media/shot-done.png" alt="Detent when everything is installed: a closed jade ring, a check mark, and the Undo button at the lower left of the dial"></td>
    <td><img src="docs/media/shot-history.png" alt="Detent's History panel: today's five drivers with old and new versions and a Roll back button, earlier entries, and a full backup"></td>
  </tr>
  <tr>
    <td align="center"><sub>Done. The small button is Undo. Sample data.</sub></td>
    <td align="center"><sub>History, with Roll back. Sample data.</sub></td>
  </tr>
</table>

## Is it safe? What Detent never does

A driver runs inside the Windows kernel, so a driver tool has to earn trust.
These are rules of the project, not settings:

- **Never installs or changes a driver without your click.** No automatic or
  scheduled installs, ever.
- **Never installs a driver without a valid Microsoft signature.** Unsigned
  drivers, and drivers signed only by a third party, are never offered.
- **Never offers an older driver** than the one you have, or one that
  Windows' own ranking would not prefer.
- **Never includes firmware in "Install all".** Firmware is shown separately,
  needs its own explicit choice, and says that it cannot be undone.
- **Never runs a vendor's installer.** For NVIDIA it takes the display driver
  out of the official package and installs only that.
- **Never hosts or repackages drivers.** Files go straight from Microsoft or
  NVIDIA to your PC.
- **Never phones home.** There is no telemetry. The only things sent are the
  lookups themselves: hardware IDs and your Windows build, to Microsoft and
  NVIDIA. The app also checks GitHub for its own updates, at most once a day,
  and you can turn that off.
- **Never changes your Windows Update driver settings.**

### How an install is verified

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/verify-dark.svg">
    <img src="docs/media/verify-light.svg" width="900" alt="Diagram of how Detent installs a driver in six steps. The app, without admin rights, finds drivers from four sources by hardware ID. The elevated helper then shows the exact list in its own window for you to confirm, fetches the files straight from the source into an admin-only folder, verifies that every file matches a Microsoft-signed catalog, installs one driver at a time on exactly the device you chose, and journals before and after so Undo can roll back">
  </picture>
</p>

The app you see runs without administrator rights. Installing is the job of
a small separate program, the **helper**, and it is the only part that runs
elevated.

- **It takes short requests, by id.** No file paths, no hashes and no
  commands are accepted from the app. For every request the helper asks the
  sources again itself and applies the rules itself.
- **It asks you in its own window.** Before anything installs, the helper
  lists the exact drivers: device, old → new version, source. Windows does
  not let ordinary programs click an elevated window, so a script, an AI
  agent or malware running as you cannot press Install. Cancel is the default.
- **It verifies in an admin-only folder.** Files are downloaded or extracted
  into a folder only administrators can touch. There the driver's INF is read
  again, every file it names must match the package's signed catalog, the
  catalog must pass Windows' own signature check, and the signer is read from
  the certificate. Then the rules run once more.
- **It installs on one device, and reads back.** The driver goes on exactly
  the device you chose. Afterwards Detent reads what Windows actually bound,
  and says so if Windows kept the old driver.
- **It writes everything down.** The journal records before and after for
  every install and every rollback.

Windows Update drivers take a shorter path: Windows' own update agent
downloads, checks and installs them, and Detent journals the result.

Limits, stated plainly: UAC is not a security boundary, and someone who is
already an administrator can install drivers without Detent. The helper's
window protects you from unelevated programs and agents, not from your own
admin account. Detent's own signed blocklist of known-bad drivers is designed
but not shipped yet.

Read more: the [threat model](docs/THREAT_MODEL.md), the
[security policy](SECURITY.md), and the [review reports](docs/reviews/). The
code has been through two rounds of security review so far. Each report lists
every finding, its severity, and whether and where it was fixed. These are
the project's own reviews. Detent has not had a third-party audit.

## Where the drivers come from

| Source | What it covers | Files come from | By default |
|---|---|---|---|
| **Windows Update** | Everything Microsoft distributes to your PC | Windows Update | On |
| **Microsoft Update Catalog** | Drivers Microsoft publishes but does not push to your PC, found by hardware ID | Microsoft's download servers | On |
| **NVIDIA** | The newest Game Ready or Studio driver for GeForce, RTX and Quadro cards | NVIDIA's download server | On (Game Ready) |
| **Driver packs** | [Snappy Driver Installer Origin](https://www.glenn.delahoy.com/snappy-driver-installer-origin/) packs you already have on disk | Your disk | Off until you pick a folder |

When two sources offer the same driver, Detent keeps the one Windows trusts
most: Windows Update, then the catalog, then NVIDIA, then driver packs. Pack
drivers are offered only for devices that have no working driver, and never
for storage controllers. Detent does not download packs.

There is no AMD or Intel source yet. Their drivers are found when Microsoft
carries them. The details are in [docs/SOURCES.md](docs/SOURCES.md).

## How Detent compares

**Windows Update alone.** Windows Update is safe, and Detent asks it first.
But it only offers the drivers Microsoft targets at your PC. Detent also
searches the Update Catalog by hardware ID and asks NVIDIA directly, shows
old → new for each driver, lets you skip, and keeps a journal you can undo.

**Snappy Driver Installer Origin.** SDIO is the open-source tool Detent
learned from, and Detent's pack matcher is a port of SDIO's. SDIO works from
large driver packs, which makes it the better tool for a fresh PC with no
network driver, or for offline work. Detent goes to Microsoft and NVIDIA
first, installs only Microsoft-signed drivers, and can read SDIO packs you
already have.

**Paid driver updaters.** If you are looking for a free alternative to
Driver Easy, Driver Booster or similar tools: Detent has no paid tier, so
nothing is held back. It is also a younger project with fewer sources. It
may find fewer drivers than a tool with its own driver database, and it
checks every one it finds.

## For scripts and AI agents: the CLI and MCP server

`detent.exe` is the same engine without the window.

```powershell
detent scan --problems-only        # devices that need attention, offline
detent updates                     # search every source for updates
detent install --all --dry-run     # what would be installed; changes nothing
detent install --all --skip display
detent undo                        # roll back the last change
detent history
```

Add `--json` to any command for machine-readable output with a versioned
schema and stable exit codes. Installs and rollbacks still wait for a person
to confirm in the helper's window.

`detent mcp` is a [Model Context Protocol](https://modelcontextprotocol.io)
server, so an AI assistant can check your drivers for you. In Claude Code:

```sh
claude mcp add detent -- detent mcp
```

In Claude Desktop or Cursor:

```json
{
  "mcpServers": {
    "detent": { "command": "detent", "args": ["mcp"] }
  }
}
```

- **Read-only by default:** `scan`, `list_updates`, `get_device`,
  `list_history`, `plan_install`, `list_sources`, `depot_status`.
- **`--allow-install`** adds `install_updates` and `undo_last`. The agent can
  ask. Only you can approve, in a window it cannot click, and that window says
  that an AI agent asked.
- Device names and driver titles come from vendors, so the output marks them
  as untrusted text for the agent.
- Add `--fake` to try it all with made-up data. Nothing on the PC changes.

The full contract, with setup for Claude Desktop, Cursor and VS Code, is in
[docs/CLI.md](docs/CLI.md).

## Download and install

| Channel | Status |
|---|---|
| GitHub Releases (installer) | Coming with the first public beta |
| winget | Planned, after the first release |
| Build from source | Works today, see [below](#build-from-source) |

**Requirements:** Windows 10 22H2 or later, or Windows 11, on x64. Scanning
needs no administrator rights. Installing and undoing ask for them once per
session.

**About SmartScreen.** Detent's releases are not code-signed yet, and signing
is being set up. Even a signed app starts with no reputation, so expect
"Windows protected your PC" on early releases. Each release will ship SHA-256
sums and GitHub build provenance, so you can check that a download was built
from this repository.

## FAQ

### Is Detent safe to use?

It is built to be: only Microsoft-signed drivers, never an older one, nothing
without your click, and a journal to roll back with. It is also pre-release
software that changes drivers. Until the first beta has been through real
hardware, treat it as a test build. See [Status](#status).

### Is Detent really free?

Yes. It is GPL-3.0-or-later open-source software. There is no paid version,
no trial, no ads, no account and no telemetry.

### Why not just use Windows Update?

For many PCs, Windows Update is enough, and Detent uses it first. Detent adds
the drivers Windows Update does not push to your PC but Microsoft still
publishes, NVIDIA's current driver, a clear old → new view, the choice to
skip, and Undo.

### Does Detent update drivers automatically?

No, and it never will. It scans when you open it, because scanning only
reads. Installing always takes your click.

### How do I undo a driver update?

Click Undo after an install, or open History and roll back any entry. From
the command line: `detent undo`. Detent uses Windows' own "Roll Back Driver"
for each device, and a restore point is there as a second line when Windows
allowed one. Two honest limits: firmware cannot be undone, and a device that
had no driver before has nothing to roll back to. Detent tells you how to
remove that driver instead.

### What about NVIDIA, AMD and Intel graphics drivers?

NVIDIA: Detent asks NVIDIA's own lookup for your card, downloads the official
package, and installs only the display driver from it. NVIDIA's installer
never runs, and the NVIDIA app, PhysX and the audio driver are left alone.
AMD and Intel: no dedicated source yet. Detent finds their drivers when they
are in Windows Update or the Update Catalog.

### Does it work offline?

Partly. Listing your devices and drivers works offline. Finding updates needs
the internet, unless you already have Snappy Driver Installer Origin packs on
disk and point Detent at them. Detent does not download packs or build
offline kits.

### Will it update my BIOS or firmware?

Only if you pick it yourself. Firmware is never part of "Install all", and
Detent says before you confirm that firmware cannot be undone.

### Why does my antivirus or SmartScreen warn about it?

New, unsigned programs that ask for administrator rights get flagged, and
some antivirus products flag every driver updater. Detent is open source, so
you can read what it does, build it yourself, or wait for signed releases.

### What does the name mean?

A detent is the small click that holds a dial in place.

## Detent at a glance

| | |
|---|---|
| **What it is** | A driver updater for Windows with a one-dial interface |
| **Price** | Free. No paid tier, ads or account |
| **Licence** | GPL-3.0-or-later |
| **Runs on** | Windows 10 22H2+ and Windows 11, x64 |
| **Driver sources** | Windows Update, Microsoft Update Catalog, NVIDIA, your own SDIO driver packs |
| **What it installs** | Only drivers with a valid Microsoft signature, never older than yours |
| **Undo** | Per-device rollback, a journal of every change, a restore point per batch |
| **Automatic installs** | None, by design |
| **Telemetry** | None |
| **Automation** | `detent` CLI with `--json`, and an MCP server that is read-only by default |
| **Built with** | Rust, with a native GPU-drawn interface (no browser engine). The app is one 13 MB file |
| **Status** | Pre-release |

## Status

Detent is pre-release software. 0.2.5 is a preview for testing.

- **Works today:** scanning a real Windows 11 PC and finding updates (the
  light screenshots on this page are from one), the app, the CLI and MCP
  server, and the helper with its confirmation window in test mode.
- **New in 0.2.0:** with no setup, Detent searches Windows Update, the
  Microsoft Update Catalog, NVIDIA, AMD, Intel, Dell, HP, Lenovo, ASUS and
  the SDIO driver packs. A self-hosted [driver server](crates/depot/README.md) is
  optional.
- **Fixed in 0.2.1:** in 0.1.0 and 0.2.0, installing stopped at an Install /
  Cancel window that Windows kept hidden.
- **Being tested now:** the first real installs and rollbacks through the
  elevated helper, one driver at a time, on real hardware.
- **New in 0.2.2:** Detent updates itself from its GitHub releases when you
  click "Update to …", after checking the download against GitHub's own
  record of the file. There is no signing key yet, so the project's GitHub
  account is what vouches for an update ([threat model](docs/THREAT_MODEL.md), T5).
- **Fixed in 0.2.3:** NVIDIA's driver for older GeForce cards (582.78) was
  refused over files in its package that those cards never use.
- **Fixed in 0.2.4:** an NVIDIA driver that is already installed is no longer
  offered again.
- **New in 0.2.5:** pair a [driver server](crates/depot/README.md) by typing its
  address and a short code.
- **New in 0.3.0:** preview an install with `detent install --dry-run`, change
  ignored devices and sources from the command line, and an MCP server that
  reports progress and can filter and preview.
- **Not there yet:** code signing, winget, the signed
  blocklist, and ARM64.

If you try a build before the first beta, make sure System Protection is on
so that a restore point can be made.

## Build from source

Detent is written in Rust. The usual path is a cross-build from Linux to
Windows:

```sh
cargo install --locked cargo-xwin   # plus clang, lld, llvm, wine64, msitools
scripts/build-windows.sh            # -> dist/windows/*.exe
cargo test --workspace --exclude detent-app
```

On Windows, with the Visual Studio Build Tools and a Windows 11 SDK:

```powershell
cargo build --release -p detent-app -p detent-cli -p detent-helper
```

| File | What it is |
|---|---|
| `detent-app.exe` | The desktop app |
| `detent.exe` | The command line and MCP server |
| `detent-helper.exe` | The elevated helper, started through UAC |

Everything else is in [docs/BUILDING.md](docs/BUILDING.md). The architecture
is in [docs/PLAN.md](docs/PLAN.md), and the interface is specified in
[docs/design/SPEC.md](docs/design/SPEC.md).

## Contributing and security

Contributions are welcome. Commits are signed off under the
[DCO](https://developercertificate.org/), and a few rules are not up for
debate: no automatic installs, no telemetry, no upsells, and every safety
rule is enforced in the helper. Start with [CONTRIBUTING.md](CONTRIBUTING.md).

Found a vulnerability? Please report it privately, as described in
[SECURITY.md](SECURITY.md), and not in a public issue.

## Credits

- [Snappy Driver Installer Origin](https://www.glenn.delahoy.com/snappy-driver-installer-origin/)
  by Glenn Delahoy and contributors (GPL-3.0-or-later). Detent's driver-pack
  index reader and matcher are Rust ports of SDIO's. [crates/sdio/NOTICE](crates/sdio/NOTICE)
  lists what was ported.
- [GPUI](https://www.gpui.rs), the UI framework from the makers of Zed.
- [windows-rs](https://github.com/microsoft/windows-rs), Microsoft's Rust
  bindings for the Windows API.
- [Velopack](https://velopack.io) for packaging and app updates.
- The official [Rust SDK for the Model Context Protocol](https://github.com/modelcontextprotocol/rust-sdk).
- [Instrument Sans](https://github.com/Instrument/instrument-sans) and
  [Bricolage Grotesque](https://github.com/ateliertriay/bricolage), under the
  SIL Open Font License.

Detent is not affiliated with Microsoft or NVIDIA. See [NOTICE](NOTICE).

## Licence

[GPL-3.0-or-later](LICENSE). Drivers belong to their vendors and are not
covered by this licence.
