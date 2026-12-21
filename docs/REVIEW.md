# Review of PLAN.md (Steady v1)

## Verdict

The stack is defensible and the instincts are right: a non-admin UI, Windows Update first, driver packs only for missing devices. But the plan is not safe to build as written. The three things that decide whether this tool breaks PCs (what "Update all" may touch, how Undo really works, and what the elevated helper trusts) get a few bullets each, and each is wrong or incomplete. The trust story rests on two claims that don't hold: Artifact Signing does not remove SmartScreen warnings, and Velopack does not check who published an update. The first public beta is a Windows-Update-only updater, which Settings and UniGetUI already are. The GPUI risk is smaller than the plan fears, but the spike tests the easy half. Fix the five critical items before writing code, and expect the timeline to be two to three times longer.

**Checked against sources:** GPUI source (`zed-industries/gpui` @ a923622), Velopack source (@ 7f8fb62), Microsoft's signing docs, 2026 reporting on Windows Update driver downgrades, gpui-kit 1.0.0 on crates.io.
**Not checked:** the 7z layout of real SDIO packs, SamLab's terms, SDIO's licence headers. Each is flagged below.

---

## Critical

### C1. "Update all" will flash firmware
Windows Update delivers UEFI and device firmware as driver updates (device class `Firmware`). A firmware flash cannot be undone, can brick a PC on power loss, and can trigger a BitLocker recovery prompt. The policy engine has no device-class rules at all.

**Change:** add class tiers to the policy.
- Firmware: never in "Update all". Shown separately, needs AC power, and says plainly that it can't be undone.
- Boot-critical storage controllers: never from driver packs; from Windows Update only, installed last, restore point required.
- Everything else: as planned.

### C2. Undo, as designed, will not undo
"Export the current package, reinstall it later" fails in the common cases:
- A modern (DCH) device is a base INF plus OEM extension INFs plus software components. Exporting "the driver package" misses the OEM tuning, which is exactly what breaks laptop audio and touchpads.
- Inbox Microsoft drivers are not exportable packages. Undo there means removing the new one and letting Windows pick again.
- One package often serves several devices. "Remove the new one" changes all of them.
- If the PC boots to a black screen or not at all, in-app Undo is unreachable. The restore point is then the only safety net, and Windows skips it silently if one was made in the last 24 hours. System Protection is also switched off on many PCs.
- Windows already has a tested per-device rollback, `DiRollbackDriver` (Device Manager's "Roll Back Driver"). The plan doesn't use it.
- A GPU package is 1–2 GB. Exporting one before every update is slow and fills the disk.

**Change:**
- Undo order: `DiRollbackDriver` first, then a per-device snapshot covering every INF bound to the device and its child components.
- Journal what Windows actually bound before and after (read it back; don't assume).
- One restore point per batch, and the UI says truthfully whether one exists.
- Cap backup size.
- Don't ship Undo as a headline feature until it has passed on real hardware.

### C3. The elevated helper is a confused deputy
- `InstallPackage { path_in_cache, sha256 }`: a hash supplied by the caller proves nothing. The pipe ACL admits any process running as the user, so any such process can ask the helper to install its own package.
- "Re-checks every signature" doesn't say against what. Any Microsoft-signed driver passes, including old ones with known kernel vulnerabilities.
- If the cache is user-writable, a file can be swapped between the check and the install.
- Velopack's default install is per-user under `%LocalAppData%` (confirmed in its docs). An exe that elevates from a user-writable folder can be replaced, or have a DLL planted beside it, and the UAC prompt still shows our verified publisher.
- `%ProgramData%` lets ordinary users create files by default, and `steady restore <dir>` installs from any folder with admin rights.
- For a standard user (an admin types a password) and under Windows 11 Administrator Protection, the helper runs as a different account. "The launching user's SID" and per-user cache paths then point at the wrong user.

**Change:**
- Make the helper the place where policy is enforced, not the UI.
- It accepts only: install Windows Update item by ID (it queries WUA again itself), install pack driver X from a manifest it verified itself, roll back device Y.
- It copies files into an admin-only staging folder, verifies there, installs from there.
- Install per-machine in Program Files (Velopack's MSI supports `PerMachine`), or at least keep the helper out of user-writable paths.
- Lock down the `%ProgramData%\Steady` ACLs.
- Write the threat model before the code. State whether same-user malware is in scope. Microsoft says UAC is not a security boundary; standard user to admin is one.

### C4. Windows Update will revert our updates, and the downgrade rule compares the wrong things
- Windows ranks drivers by signature, then match quality, then **date**, then version. Its automatic driver delivery later reinstalls whatever it ranks best. Microsoft confirmed in May 2026 that Windows 11 downgrades GPU drivers on OEM PCs this way. Anything we install from a vendor or a pack can be silently replaced overnight, and the user will blame us.
- Dates lie on purpose: Microsoft's inbox drivers are dated 2006-06-21 and Intel chipset INFs 1968/1970. Version numbers on OEM and generic branches are not comparable.
- WUA exposes no version, so comparisons depend on parsing titles.

**Change:**
- Offer by default only candidates that would outrank the installed driver under Windows' own ranking.
- Special-case the sentinel dates.
- After install, read back what is bound.
- On the next scan, detect "Windows put the old one back" and say so.
- Offer, per item and never silently, to hide that one Windows Update entry (`IUpdate::IsHidden`). Never change the global Windows Update driver policy.

### C5. App updates are not authenticated
Velopack's client checks the package against a checksum from the same feed (SHA1 required, SHA256 optional). I found no check of who published the package. Anyone who can publish a GitHub release (stolen token, compromised action) ships code to every user, into an app with an elevation path and auto-update on by default.

**Change:**
- Before applying an update, verify one of:
  - the Authenticode signer, pinned to our publisher identity (Artifact Signing certificates rotate every few days, so pin the identity, not the certificate);
  - a minisign/ed25519 signature over the release feed, with the key held outside GitHub.
- The helper runs the same check on itself at start.
- Add this to spike S4.

---

## Important

### I1. The signing claims are wrong, and signing may not be available at all
- "No SmartScreen warnings" is false. Microsoft's docs say Artifact Signing gives no instant reputation; warnings typically last weeks and hundreds of installs. EV certificates no longer bypass it either.
- Microsoft lists Public Trust for individuals in the USA and Canada only, and for organisations in the US, Canada, EU and UK. Some 2026 forum reports say individual onboarding is paused.

**Change:** check eligibility today, before M0. Fallbacks: SignPath Foundation (free for open source; check its terms), an OV certificate, or a Microsoft Store listing. Also budget for antivirus false positives: a new binary that elevates and installs drivers gets flagged, and some vendors class all driver updaters as unwanted software.

### I2. GPUI: the spike tests the easy half
**What the source says:**
- GPUI takes the first DXGI adapter that gives Direct3D 11 at feature level 10.1 or higher with compute-shader support. A code comment says machines without a GPU get WARP. A window on Microsoft Basic Display Adapter will very likely open.
- On device loss it waits 350 ms, retries device creation up to five times about 100 ms apart, and the window handler **panics** if recovery fails.

**What S1 doesn't test:** this app replaces the GPU driver under its own renderer. That blanks the display for seconds and swaps the adapter (WARP to hardware). A crash in the middle of an install batch is the worst possible moment.

**On the user's criteria:** GPUI wins on speed and looks. It is the weakest option for "easy to develop and build": the README says pre-1.0 with breaking changes, there is no hot reload, and gpui-kit 1.0 is six days old. WinUI 3 would look Fluent, which the brief forbids. Go/Wails gains nothing over Tauri. Rust is the right language.

**Change:**
- S1 pass criteria:
  1. Launches on a Basic Display Adapter VM.
  2. Survives a real GPU driver install while open, on real hardware, 20 runs, no crash.
  3. Works over Remote Desktop.
  4. Narrator reads the main flow.
  5. Idle CPU on WARP is near zero.
- Whatever the result, run installs in the helper so a UI crash can't interrupt them, and have the UI re-attach to the journal on restart.
- Keep all state in a UI-agnostic crate so swapping the UI costs days.
- Reconsider the fallback. Tauri needs WebView2, which is missing on some Windows 10 installs and can't be downloaded on a PC with no network driver (the offline-kit case). Slint (stable 1.x, built-in software renderer, GPLv3 option) fits that case better.

### I3. A scan cannot take 2–3 seconds
A WUA online search usually takes tens of seconds, sometimes minutes. Windows Update downloads and installs also run at Windows' pace. Neither Rust nor parallel downloads changes that. The design brief promises 2–3 s.

**Change:** show the local device list at once, stream results per source, cache the last result. Measure in S2 on five real PCs and design the scanning state from that data. Handle the Windows Update service being disabled, busy or blocked by policy.

### I4. Selective pack download is unproven
Packs are 7z files of hundreds of MB to several GB; the full set is tens of GB. Fetching one driver by range request works only if the pack is not one solid block. I did not verify the layout. If packs are solid, one fingerprint driver costs a multi-GB download.

**Change:**
- Extend S3: inspect the block layout of five real packs, prototype a range-backed reader for `sevenz-rust2`, and make it go/no-go for M3.
- Treat the index as untrusted. After download, re-read version, date and hardware IDs from the real INF and its catalog. Otherwise a poisoned index can present an old, vulnerable signed driver as newer.
- Check candidates against Microsoft's vulnerable-driver blocklist.

### I5. The plan uses Glenn's server and SamLab's packs without asking
Permission is asked only in Phase 3, but M3 already points every user at one hobbyist's webseed. I could not confirm SamLab's terms, and the original SDI stalled over exactly this.

**Change:** write to both before M0 ends. The answer decides whether M3 exists. If it is no, the product is Windows Update plus vendor sources, and the README should say so.

### I6. A mirror makes you the distributor
Vendor EULAs generally forbid redistribution. The pack ecosystem survives on torrents and anonymity; a mirror on Cloudflare R2 under an identity verified for code signing is an easy takedown target. Phase 3 already redistributes verbatim, yet legal review is deferred to Phase 4. The signed manifest proves only "same bytes we fetched", because upstream signs nothing. An offline-key signing ceremony on every pack refresh is not sustainable for one person.

**Change:** delete Phase 4 (a per-package CDN is a company-sized pipeline). Make Phase 3 conditional on written permission and legal advice. If I4 works, a mirror isn't needed for speed.

### I7. "A human is always present" is false
- UAC does not prompt when the agent's shell is already elevated, or when UAC is off or set to auto-approve.
- When it does prompt, it says "Steady Helper", not which drivers.
- `steady install --all --yes` in an elevated scheduled task is an automatic driver updater, the one thing the user ruled out.

**Change:**
- The helper shows its own confirmation listing the exact drivers. A non-elevated process cannot click an elevated window.
- For non-interactive use, require a short-lived approval created in the GUI.
- Say honestly in the docs that an administrator can still script it.
- Mark device names and driver titles in MCP output as untrusted third-party text.

### I8. The roadmap
- The M2 public beta is Windows-Update-only. People use SDIO for missing drivers and offline installs, which arrive in M3 with no estimate.
- M0 in one week is not realistic: four spikes, including signing identity validation (days to weeks) and ARM64.
- M1 in 2–3 weeks is not realistic: Undo alone is that.
- "Real-install matrix in Hyper-V / Windows Sandbox" won't test much. VMs have synthetic devices with nothing to update, and Sandbox can't reboot.
- Porting SDIO's matcher is a rewrite of ten years of quirks, not reuse. Parity tests are the right mitigation, but it is the largest item and it has no estimate.

**Change:** M0 is two weeks with written pass/fail criteria. The first beta includes the missing-device flow, even if packs download whole. Get five or six physical test PCs (an old laptop, AMD, Intel, NVIDIA, an OEM hybrid-graphics laptop). Build ARM64 in CI but don't support it until tested.

### I9. There is no way to stop a bad driver
With no telemetry and no hardware lab, the first sign of a bad update is a GitHub issue, after it has reached everyone.

**Change:** a signed, remotely updated blocklist of driver/device pairs, fetched at scan time. Add an opt-in "send report" button on failure.

---

## Minor

- **Licence.** GPL-3.0-or-later is right, and every listed dependency (Apache-2.0, MIT) is compatible. Confirm SDIO's file headers say "or later"; if they say v3 only, use GPL-3.0-only. If DriverStore Explorer is GPL-2.0-only, don't port code from it. Decide DCO or CLA now. The driver packs are not GPL; don't imply they are.
- **Reproducible builds.** Signed Windows binaries carry timestamps and won't be bit-identical. Drop "must be reproducible" and keep attestations. For M2, start with `cargo-deny`, pinned actions, attestation and OIDC signing (no stored secret); add the rest later.
- **Cut from v1:** driver-store cleanup (it deletes the packages Undo needs), offline USB kit, beta channel, ARM64 support, Chocolatey and Scoop (winget first).
- **Windows Update installs** go through WUA's own installer, not newdev; the install section describes only newdev. WUA downloads also need admin, so the UAC prompt comes before download, not at install. Keep the helper alive for the session so there is one prompt.
- **Missing preflight checks:** pending reboot, battery, BitLocker, disk space, metered connection, Remote Desktop session (a network driver update drops it), single instance.
- **Attestation-signed drivers** are not HLK-tested. Rank them below WHQL instead of treating them as equal.
- **Vendor GPU source** depends on unofficial endpoints and runs a vendor EXE elevated. It is far more fragile than an INF install; budget ongoing maintenance.
- **Restore points** take tens of seconds and need COM security initialised first. One per batch, not one per driver.
- **Go.** The existing Go engine (sdigo) is the best argument for Go, and the plan doesn't weigh it. Rust is still the better call.

---

## Sources

- GPUI source: https://github.com/zed-industries/gpui (`crates/gpui_renderer_d3d11/src/directx_devices.rs`, `gpui_renderer_d3d11.rs`, `crates/gpui_platform_windows/src/window/events.rs`)
- Velopack source and docs: https://github.com/velopack/velopack (`src/lib-rust/src/manager.rs`), https://docs.velopack.io/packaging/installer
- SmartScreen and Artifact Signing: https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation, https://learn.microsoft.com/windows/apps/package-and-deploy/code-signing-options
- Windows Update GPU driver downgrades: https://www.windowslatest.com/2026/05/13/microsoft-admits-windows-11-has-been-downgrading-graphics-drivers-reveals-when-a-fix-is-coming/, https://www.tomshardware.com/software/windows/microsoft-is-working-on-a-fix-to-downgraded-gpu-drivers-in-windows-update-new-system-uses-multiple-ids
- Zed on Windows requirements: https://zed.dev/docs/windows
