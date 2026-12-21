# Detent work plan: parallel engineers

The foundation is in place: a compiling workspace, `detent-core` (domain,
policy, batch, scheduler, ETA, journal, seams, fakes), `detent-ipc` (protocol
and framing), stubs for everything else, and a working Linux → Windows cross-build.
Six areas can now move in parallel, **each owning separate files**.

Read first: [PLAN.md](PLAN.md) (architecture), [THREAT_MODEL.md](THREAT_MODEL.md),
[BUILDING.md](BUILDING.md), [design/SPEC.md](design/SPEC.md) (UI, final).

## Ground rules for parallel work

- **Own your files.** Edit only the paths listed for your area. Need a change in
  `detent-core` or `detent-ipc`? Keep it additive (new items, new optional
  fields) and small, put it in its own commit, run `cargo test -p detent-core
  -p detent-ipc`, and tell the others in the commit message. Breaking changes to
  `source.rs`, `runner.rs` or the ipc messages need agreement first (the ipc
  golden test will fail on purpose).
- **Own target dir:** `export CARGO_TARGET_DIR=/srv/t3/repos/detent/target-<area>`
  (see BUILDING.md); remove it when you finish.
- **Small commits on `main`**, no AI attribution, no pushes (no remote yet).
- `Cargo.lock` is shared: if you add a dependency, commit the lock change on its
  own right away to keep merges trivial. Licences must pass `cargo deny check`.
- `unsafe` only in `detent-wu`, `detent-helper`, `detent-app`, each block with
  a `// SAFETY:` comment (`clippy::undocumented_unsafe_blocks` is `deny`).

## The seams (in `crates/core/src/source.rs` and `runner.rs`)

| Trait / type | Meaning | Implemented by | Consumed by |
|---|---|---|---|
| `Inventory::devices()` | Present devices + bound drivers, fast, no network | wu (`DeviceInventory`), fake | app, cli, helper |
| `Source::{scan, download, verify}` | Candidates stream in; download is cancel-safe; verify re-reads INF/catalog | wu (`WindowsUpdateSource`), sdio (`PackSource`), fake | helper (via `LocalRunner`), app/cli for scanning |
| `Installer::{create_restore_point, install, rollback}` | Privileged work, one install at a time | helper (in-process), fake | `LocalRunner` |
| `BatchRunner::run(plan) -> (future, BatchHandle)` | Run a plan; `BatchEvent`s out, `Control`s in | `LocalRunner` (helper; fakes), ipc client (app/cli, to write) | app, cli |
| `policy::evaluate_all` | Candidates → offers (one per device) + rejections | core | app, cli, **and the helper again** |
| `batch::plan(offers, Selection, SkipSet)` | Order + firmware/skip rules | core | app, cli, helper |
| `journal::Journal` | Before/after records, undo targets | written by helper | app (History, Undo bead), cli |

`BatchEvent` (`Started`, `RestorePoint`, `Item`, `Progress{eta,…}`, `Rejected`,
`Idle`, `Finished`) is the one event stream the UI renders, whether it comes
from `LocalRunner` over fakes or from the helper over the pipe
(`HelperEvent::Batch`).

Runtime: core only uses `futures`. The runner is a future you spawn on your
executor: GPUI's `cx.background_executor().spawn(...)` in the app; tokio (or a
thread + `futures::executor::block_on`) in helper/cli. Fake timers use
`futures-timer` and work anywhere.

---

## 1. wu: Windows Update source, inventory, rollback

**Owns:** `crates/wu/**`.

**Implements:** `Inventory` (`DeviceInventory`), `Source` (`WindowsUpdateSource`),
plus helper-side functions the helper calls: install a WUA update by id,
`DiRollbackDriver`, read back the bound driver for a device.

**Notes:**
- Add `windows = "0.101"` under `[target.'cfg(windows)'.dependencies]` with only
  the features you need (Win32_Devices_DeviceAndDriverInstallation,
  Win32_System_UpdateAgent, Win32_System_Com, ...). Keep the crate compiling on
  Linux (`cfg(windows)` modules, stubs elsewhere) so `cargo test --workspace` stays green.
- WUA search: `Type='Driver' and IsInstalled=0`; map `IWindowsDriverUpdate`
  (`DriverHardwareID`, `DriverVerDate`, `DriverProvider`, `DriverClass`) to
  `Candidate`. Version isn't exposed: parse it from the title, `None` if that
  fails (policy then never treats it as newer). Signer: WU drivers are
  Microsoft-signed; use `Whql` unless you can tell attestation.
- WUA searches take tens of seconds: stream results; handle the service being
  disabled, busy or blocked by policy (`FailureKind::ServiceUnavailable`).
- Inventory: SetupAPI `SetupDiGetClassDevs(DIGCF_PRESENT|DIGCF_ALLCLASSES)` +
  CfgMgr for problem codes; installed driver from `DEVPKEY_Device_Driver*`.
  `MatchRank` from `DEVPKEY_Device_MatchingDeviceId`'s position in the id lists.
- Pure parsing (title → version, property decoding) goes in plain functions
  with Linux unit tests.

**Test on Windows:** `detent.exe scan --json` once the cli switches to the real
inventory; until then a `#[cfg(windows)]` example (`cargo xwin build --example`)
copied over with the other binaries.

## 2. helper + ipc server

**Owns:** `crates/helper/**`. Adds to `crates/ipc` only server/client helpers
(e.g. `ipc/src/pipe.rs` for named-pipe transport) without changing the messages.

**Builds:** the elevated process: per-session named pipe with the ACL in
THREAT_MODEL T1, handshake (`accept_hello`), request dispatch, **its own
confirmation window** listing the exact drivers, admin-only staging
(`%ProgramData%\Detent\staging`), `Installer` implementation, `LocalRunner`
over wu + sdio sources, journal writing (`Journal::record_batch`, fill
`before` from inventory before installing and `after` from `InstallOutcome`).

**Also owns the ipc client** that implements `BatchRunner` for app/cli
(`crates/ipc/src/client.rs`): translate `Control::Enqueue/Retry` to
`Request::Install` and `Control::Dequeue/Cancel` to `Request::Cancel`.

**Notes:** re-run `policy::evaluate` on every item; the request ids are all
the caller gives you. Embed a manifest with `requireAdministrator`. Verify
your own signature at start (later, with packaging). Exit on idle.

**Test on Windows:** run `detent-helper.exe` elevated, connect with a test
client binary or the cli. Fakes: build the helper with an internal
`--fake` mode using `FakeInstaller` to test the pipe and dialog without touching drivers.

## 3. app UI (GPUI)

**Owns:** `crates/app/**`.

**Consumes:** `Inventory`, `Source::scan`, `policy::evaluate_all`, `batch::plan`,
`SkipSet`, `BatchRunner` + `BatchEvent`/`Control`, `eta::EtaText`, `Journal`.
Develop entirely against `detent_core::fake` (`FakeScenario::prototype()`,
`generated(30)`, `generated(300)`, `FakeConfig::demo()`), then swap in the ipc client.

**SPEC mapping already in core:** category order (`Category::ALL`); one skip set
shared by dial and list (`SkipSet`, cleared on a new scan, never persisted);
"Add n" = `Control::Enqueue`; skip/dequeue = `Control::Dequeue` + add to
`SkipSet`; failure knob = `ItemView::failure_action` (`Retry`, then `Skip`
after the 2nd failure; Skip is a normal skip); up to 6 parallel downloads;
network installs last; ETA text and "never rises" (`Eta::text()`); 650 ms
hide and 350 ms hold are yours. Group threshold and layout math are UI-only.

**Notes:** the window must survive the GPU driver being replaced under it
(PLAN S1): installs run in the helper, so re-attach to its status/journal after a
device-lost restart. Fonts: bundle Bricolage/Instrument (SPEC §2) as assets.

**Test on Windows:** `scripts/build-windows.sh` (release; debug builds can't
render) → copy `detent-app.exe`. Check Basic Display Adapter VM, Remote
Desktop, Narrator, idle CPU.

## 4. cli + mcp

**Owns:** `crates/cli/**`.

**Builds:** `detent scan | updates | install <id>… | undo | history | mcp
[--allow-install]` with `--json` as a **versioned public contract** (golden
files under `crates/cli/tests/golden/`), `untrusted_fields` marking vendor
text. MCP via the official `rmcp` SDK: read-only tools by default; install
tools only with `--allow-install`, still confirmed in the helper's window.
Uses fakes now (`--fake-set prototype|30|300`), wu inventory and the ipc
client when they land (keep a `--fake` switch for tests).

**Test:** Linux for everything with fakes; on Windows `detent.exe updates`.

## 5. sdio: driver packs on disk

**Owns:** `crates/sdio/**`.

**Implements:** `Source` (`PackSource`) for packs **already on the user's
disk**: read SDIO indexes, port the matcher, produce `CandidateSource::Pack`
candidates with `MatchRank`. Pure Rust; parity tests against SDIO's output on
recorded device snapshots (`crates/sdio/tests/fixtures/`). `verify` must
re-read the INF and catalog from the extracted files (index is untrusted).
Spike S3 (7z block layout of real packs) lives here too. No downloading packs
until the permission question (PLAN §6) is answered.

## 6. packaging + updater

**Owns:** `packaging/**` (new), `xtask/**`, `scripts/**`, `.github/workflows/**`.

**Builds:** Velopack per-machine MSI (Program Files), feed signing (minisign,
offline key) and Authenticode publisher pinning (PLAN C5), the
`requireAdministrator` manifest wiring with the helper owner, `cargo xtask
dist` producing the installer, version resources (FileDescription "Detent"
for `detent-app.exe`), icon regeneration from `assets/icon/detent.svg`, CI
signing and provenance. Check Artifact Signing eligibility / SignPath first.

---

## Testing on the Windows PC

The PC has no Visual Studio; it only runs binaries.

```sh
# on basement-server
scripts/build-windows.sh            # -> dist/windows/
```

```powershell
# on the Windows PC (PowerShell)
mkdir C:\detent-test; cd C:\detent-test
scp t3dev@basement-server:/srv/t3/repos/detent/dist/windows/* .
Get-FileHash *.exe -Algorithm SHA256   # compare with SHA256SUMS
.\detent.exe updates
.\detent-app.exe
```

`dist/windows/` is shared: if two people build at once the last one wins. When
that matters, copy your own binaries under a personal name
(`dist/windows/<area>/`) and pull those instead.

Rules for the test PC: no real driver installs until the helper's confirmation
window and journal work; take a restore point first; note what you tested in
the commit message.
