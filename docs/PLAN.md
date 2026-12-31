# Detent: plan v2 (after architecture review)

*The product is **Detent** (codename during planning: "Steady"). v2 includes every critical and important finding from [REVIEW.md](REVIEW.md); "→ R:C1" marks which finding drove a change.*

A free, open-source Windows driver updater: scan, one click, done, with Undo. Advanced options are hidden. **Drivers never change unless the user clicks.** The app keeps itself updated.

## 1. Decisions at a glance

| Topic | Decision | Why |
|---|---|---|
| Platform | Windows 10 22H2+ / 11, x64. ARM64 is built in CI but not supported until tested. **No Linux.** | SDIO and its packs are Windows-only. On Linux, drivers ship with the kernel and firmware comes from `fwupd`. |
| Language | **Rust** everywhere | Native speed, one toolchain, Microsoft's `windows-rs` for every Windows API. Go was weighed (sdigo is the best argument for it), but Rust's Windows interop and UI options win. |
| UI | **GPUI 0.3** (custom-drawn; gpui-kit/gpui-component 1.0 cross-builds but isn't used yet). **Fallback: Slint** (not Tauri). | Cross-build from Linux proven (shaders compiled with Microsoft's fxc.exe under Wine; see BUILDING.md). GPUI is fast and native, and falls back to software rendering on PCs with no GPU driver (checked in the source). Slint replaces Tauri as the fallback because Tauri needs WebView2, which can be missing and can't be downloaded without a network driver → R:I2 |
| UI independence | All state and logic live in a UI-agnostic `core` crate; the UI only renders | Swapping the UI costs days, not weeks → R:I2 |
| Licence | GPL-3.0-or-later (GPL-3.0-only if SDIO's headers say "v3 only"). DCO for contributions. | Lets us port SDIO's logic; all dependencies are compatible → R:minor |
| App updates | Velopack, **plus our own authenticity check**: a minisign signature over the release feed (key held outside GitHub) **and** the Authenticode publisher identity pinned before anything is applied | Velopack alone only checks a checksum from the same feed → R:C5 |
| Install location | **Per-machine, Program Files** (Velopack MSI `PerMachine`) | Never elevate code from a user-writable folder → R:C3 |
| Signing | Check Artifact Signing eligibility **now**. Fallbacks: SignPath Foundation (free for OSS), an OV certificate, or the Microsoft Store. | Microsoft lists individual eligibility for the USA and Canada only, and signing does **not** remove SmartScreen warnings at first: reputation builds over weeks → R:I1 |
| Agents | `detent` CLI with `--json` + `detent mcp` (official `rmcp` SDK) | Read-only by default; every install is confirmed in a window the helper draws itself → R:I7 |

## 2. Reuse: well-made code by experienced human developers first

| Use directly | Reference only | Avoid |
|---|---|---|
| `windows-rs` (Microsoft), `gpui`, `velopack`, `minisign-verify`, `rmcp`, `clap`, `tokio`, `reqwest`, `serde`, `sevenz-rust2`, `tracing` | SDIO C++ (Glenn Delahoy): index format, ranking, pack layout; the matcher port is the biggest work item. UniGetUI Drivers (MIT): Windows Update edge cases. DriverStore Explorer (GPL-2.0): no code copied. | SDI Modern; sdigo's code (its format docs are a cross-check only) |

## 3. Architecture

```
crates/core      detent-core: domain, policy, batch + skip set, pipeline scheduler, ETA,
                 journal, Source/Installer/BatchRunner seams, fakes     (no UI, no admin, no Windows APIs)
crates/wu        detent-wu: Windows Update source (WUA COM), inventory (SetupAPI/CfgMgr), rollback
crates/sdio      detent-sdio: SDIO index reader + matcher for packs on disk
crates/ipc       detent-ipc: helper protocol (requests below), handshake, framing
crates/helper    detent-helper.exe: the ONLY elevated code; enforces policy
crates/cli       detent.exe (scan | updates | install | undo | history | mcp)
crates/app       detent-app.exe, GPUI  (not Detent.exe: NTFS is case-insensitive)
xtask            cargo xtask build-windows | dist | icons
```
Who works on what: [WORKPLAN.md](WORKPLAN.md).

### Elevated helper: where policy is enforced, not the UI → R:C3, R:I7
- Lives in Program Files and starts through UAC once per session (one prompt per session, prompted **before** downloads, because WUA downloads need admin too).
- **Its request list is short:**
  - install Windows Update item by ID (it queries WUA again itself);
  - install pack driver X, from a manifest *it* verified;
  - roll back device Y;
  - create a restore point.
- No paths, no hashes from the caller, no shell commands.
- **Files:** it copies them into an admin-only staging folder, verifies them there, and installs from there. `%ProgramData%\Detent` ACLs are locked down.
- **Its own confirmation window** lists the exact drivers before any install. A non-elevated process can't click it, and that's what makes the CLI and MCP safe.
- **Installs run inside the helper**, so a UI crash (e.g. while the GPU driver swaps under the renderer) can't interrupt them. The UI re-attaches to the journal on restart.
- **Before anything else** (helper code, request list, staging rules): write the threat model first. UAC is not a security boundary; standard user to admin is.

### Sources
1. **Windows Update** (default). Installed through WUA's own installer. Respects WSUS/Intune.
2. **SDIO driver packs:** by default for **missing / problem devices only**. Selective download only if spike S3 proves packs aren't solid 7z; otherwise whole packs → R:I4
   - The index is treated as untrusted: version, date and hardware IDs are re-read from the real INF + catalog after download.
3. **GPU vendors:** later. Unofficial endpoints, vendor EXE: fragile, budget maintenance → R:minor

### Policy: what makes "Update all" safe
| Tier | Rule |
|---|---|
| **Firmware** (class `Firmware`, UEFI) | **Never in "Update all".** Shown separately, needs AC power, says it can't be undone → R:C1 |
| **Boot-critical storage** | Windows Update only, installed last, restore point required → R:C1 |
| **Network** | Installed last; warns if running over Remote Desktop |
| **Everything else** | Offered only if the candidate would **outrank the installed driver under Windows' own ranking** (signature → match quality → date → version). Sentinel dates (2006-06-21 inbox, 1968/1970 Intel) are special-cased; titles that can't be parsed never count as newer → R:C4 |

Further rules:
- Among candidates, WHQL ranks above attestation-signed drivers. Against the installed driver they count as equal, because Windows cannot tell them apart once installed.
- Candidates are checked against Microsoft's vulnerable-driver blocklist (against the package's files, in the helper) **and our own signed, remotely updated blocklist** of bad driver/device pairs (off until its signing key exists) → R:I4, R:I9; docs/BLOCKLIST.md
- **After install:** read back what Windows actually bound. On the next scan, if Windows Update put the old driver back, say so, and offer (per item, never silently) to hide that one update (`IUpdate::IsHidden`). The global Windows Update driver policy is never changed → R:C4

### Batch pipeline: parallel downloads, one install at a time
The scheduler (`detent_core::pipeline`) is a pure state machine; the helper runs it with real sources (`LocalRunner`), the app runs the same code over fakes.
- **Downloads run in parallel** (default 4, capped at 6). **Installs run strictly one at a time.** Install #1 starts as soon as its download is verified while the others keep downloading.
- Normal drivers install in plan order among those that are ready (a 2 MB driver doesn't wait for a 900 MB one). **Network drivers install only after every download has finished**, then boot-critical storage, last.
- A restore point is created alongside the downloads; installs wait for it.
- **Failures don't stop the run.** A failed item waits for the user's Retry; after a second failure the offer becomes Skip (an ordinary skip). The CLI can retry once automatically.
- Work can change while running: "Add n" enqueues, skipping dequeues (aborting its download) until its install starts. Cancel aborts downloads and lets the running install finish.
- **ETA:** remaining bytes over measured throughput, pipelined with typical install seconds per category; coarse text (`<1 min`, `~N min`, `~N h`); **never rises unless work was added**.

### Skip set
One set of skipped drivers, shared by the dial and the list (SPEC §6). "Update all" = offered **minus the skip set** (by driver or by whole category), and never firmware. An explicit pick includes a skipped driver. Cleared by a new scan, never persisted; separate from the permanent "Ignored" list in Settings.

### Preflight (every batch)
Pending reboot, battery/AC, BitLocker status (warn before firmware or storage), disk space, metered connection, Remote Desktop session, single instance, Windows Update service state → R:minor

### Undo, done honestly → R:C2
1. **Per device: `DiRollbackDriver`** first (Windows' own "Roll Back Driver").
2. Otherwise, a **per-device snapshot** of every INF bound to the device, *including OEM extension INFs and software components*, with a size cap (no 2 GB GPU exports by default).
3. The journal records what was bound before and after (read back, never assumed).
4. **One restore point per batch.** The UI says truthfully whether one exists; Windows skips it silently within 24 hours, and System Protection is often off.
5. **Undo is not a headline feature until it has passed on real hardware.**

### Scanning speed: honest → R:I3
The local device list appears **instantly**; results **stream in** per source, and the last result is cached. A Windows Update search really takes tens of seconds, sometimes minutes, so the UI must feel alive during that. *(The design prototypes simulate 2–3 s; the real app must handle longer.)*

## 4. Features (v1)
- **Visible:** scan, results, Update all, per-item progress, done/restart, Undo (once proven), up-to-date state, calm failure + retry, subtle app-update dot.
- **Hidden:** restore point on/off, include driver packs on/off, ignored devices, back up / restore drivers, hardware IDs, app auto-update on/off, firmware updates (separate, explicit).
- **Cut from v1** (later): offline USB kit, driver-store cleanup (it would delete what Undo needs), beta channel, GPU vendor source, Chocolatey/Scoop (winget first) → R:minor
- **Never:** automatic or scheduled driver installs, scare counts, upsells, telemetry. Only an opt-in "send report" button on failure.

## 5. CLI and MCP
```
detent scan --json | detent updates --json | detent install <id>... | detent undo | detent history | detent mcp [--allow-install]
```
- **The JSON is a public contract:** versioned schema, golden-file tests.
- **MCP tools:**
  - read-only by default: `scan`, `list_updates`, `get_device`, `list_history`,
    `plan_install`, `list_sources`, `depot_status`;
  - with `--allow-install`: `install_updates`, `undo_last`. Each install still shows the helper's own window listing the drivers, which an agent can't click.
- **Non-interactive installs** need a short-lived approval created in the GUI → R:I7
- **Device names and driver titles** in MCP output are marked as untrusted third-party text.
- **The docs say honestly** that an administrator can still script installs.
- **The CLI is the lightweight version.**

## 6. Driver servers and a mirror → R:I5, R:I6
- **Before M0 ends:** write to Glenn Delahoy (SDIO) and SamLab. Their answer decides whether the packs feature exists. If it's no, the product is Windows Update (+ vendors later), and the README says so.
- **Mirror (Phase 3):** only with **written permission and legal advice.** Verbatim packs, signed manifest, Cloudflare R2. If selective download works, we don't need a mirror for speed.
- **Per-package CDN: deleted.** Redistributing vendor binaries under a verified identity is a takedown target and a company-sized pipeline.

## 7. Trust and repo quality
- **M2 build pipeline:** CI on GitHub Actions (Windows) from tagged commits, pinned action SHAs, `cargo-deny`, build-provenance attestations, OIDC signing (no stored secrets), a protected release environment.
- **Added later:** SBOM, CodeQL. "Bit-for-bit reproducible" is dropped: signed binaries carry timestamps → R:minor
- **Docs:** SECURITY.md, THREAT_MODEL.md (first), and a README that leads with what it never does.
- **Antivirus:** budget for false positives (a new binary that elevates and installs drivers will get flagged). Submit to the major AV vendors before each release → R:I1
- **Testing:**
  - unit tests for policy/ranking;
  - SDIO parity tests on recorded device snapshots;
  - GPUI headless UI tests;
  - **a fleet of 5–6 physical PCs** (old laptop, AMD, Intel, NVIDIA, an OEM laptop with hybrid graphics). VMs are only for UI and CLI tests, since their virtual hardware has nothing to update → R:I8

## 8. Roadmap (realistic) → R:I8

| Milestone | Scope | Pass criteria |
|---|---|---|
| **M0: spikes (2 wk)** | **S1 GPUI**, **S2 Windows Update**, **S3 SDIO packs**, **S4 updater + signing**, plus emails to Glenn/SamLab | **S1:** opens on a Basic Display Adapter VM, survives **20 real GPU-driver installs while open**, works over Remote Desktop, Narrator reads the main flow, idle CPU ≈ 0 on WARP. **S2:** WUA search/download/install from Rust, timed on 5 real PCs. **S3:** read an SDIO index, match it against SDIO's output, inspect the 7z block layout of 5 packs (selective-download go/no-go). **S4:** Velopack per-machine + feed signature + Authenticode pin, end to end. |
| **M1: core + CLI (5–6 wk)** | Inventory, Windows Update source, policy tiers, preflight, journal, helper + threat model, `--json` CLI | Policy unit tests; installs on the physical fleet |
| **M2: first beta (5–6 wk)** | The chosen design in GPUI, **missing-device flow** (whole-pack download is fine), Velopack, signing, winget | The beta must beat what Windows Settings already does, so missing drivers are in from the start |
| **M3** | Undo hardening (headline once proven), selective pack download, signed blocklist, opt-in reports | Undo passes on the fleet |
| **M4** | MCP server, GPU vendor source, offline USB kit, mirror (only with permission) | |
