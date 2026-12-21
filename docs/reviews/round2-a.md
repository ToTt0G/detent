# Round 2 review: helper, ipc, update, core (reviewer A)

Scope: `crates/helper`, `crates/ipc`, `crates/update`, `crates/core`, and
`docs/THREAT_MODEL.md`, starting at `3dd1eac`. This was a fresh review. It
also re-checked every round-1 fix in these crates (reviewer B: `4c68b5e`,
`36d85ff`, `c46df5b`, `a7366d8`, `ffa902d`) and closed the open round-1 items
M15, M16, L18 and M17.

Neither the journal item shape (`BatchItem`, `RollbackRecord`,
`InstalledDriver`) nor the type of `Candidate.provider` changed. `crates/app`
builds the same as before.

## Summary

| Severity | Found | Fixed | Left for the lead |
| --- | ---: | ---: | ---: |
| High | 1 | 1 | 0 |
| Medium | 5 | 5 | 0 |
| Low | 17 | 5 | 12 |

Of these, 3 are regressions from round-1 fixes (R1–R3). Reviewer B's other round-1
fixes in these crates hold up, both on reading the code and in the Windows
test runs below.

Commits:

- `36f666b`: core policy ties WHQL and attestation against the installed driver (M17)
- `9bd5339`: core blocklist fails closed; iterative journal undo chain; LocalRunner refusal text
- `832bb75`: helper undo reverses only its own change (M16, L18); WU "Windows kept X" (M15); fake helper reads back installs
- `186f4b8`: update attempt folder is admin-only; COM is always uninitialised; `update-selftest input` and new `pkg.ps1` checks
- `9423ff9`: update download checks the offer's own feed timestamp
- `040fb89`: threat model text

## Findings

### High

**H1. Attestation-signed drivers refused as `WeakerSignature` (round-1 M17, wider than reported).** Fixed in `36f666b`.
- **Where:** `crates/core/src/policy.rs` (`rank`), `crates/core/src/device.rs:39`.
- **Cause:** SetupAPI scores an installed attestation-signed driver as `Whql` (`wu/src/parse.rs:268`). Candidates are classed from their certificate's EKUs (`wu/src/parse.rs:526`, `sdio`, `catalog`), so an attested candidate (trust 2) lost to every installed `Whql`/`Inbox` driver (trust 3).
- **Effect:**
  - A vendor's newer attested driver was refused against its own older one.
  - Every SDIO pack offer for a working device was refused, and so was every existing extension (packs always claim `Attestation`).
  - The helper refused an attested catalog or pack package after re-reading its EKUs, even when the UI had offered it.
- **Fix:** `rank` compares signatures the way Windows does: Attestation = WHQL = Inbox, all above Authenticode. Between two candidates (`compare_candidates`) WHQL still beats attestation. Tests cover newer attested over installed WHQL, a tie that is not "better signed", older still refused, Attestation over Authenticode, and WHQL beating attestation between candidates.
- **Not fixed (catalog crate, not my scope):** `crates/catalog/src/package.rs:313` refuses a package whose EKUs give `Attestation` when the catalog claimed `Whql` (`catalog/src/dedupe.rs:98`). Attested catalog packages therefore still fail before policy runs. See "For the lead".

### Medium

**M1. WU install not checked against what Windows bound (round-1 M15).** Fixed in `832bb75`.
- **Where:** `crates/helper/src/checked.rs` (`kept_driver`).
- **Scenario:** WUA returns `orcSucceeded` once the package is installed, even if the device keeps a better-ranked driver. The journal then said "installed", and Undo would have rolled back a driver Detent never changed.
- **Fix:** after any function-driver install the helper compares the read-back with the driver before.
  - **Unchanged, no restart pending:** the item fails with "Windows added the driver but kept *Provider Version* on this device (Windows ranks it higher). Nothing on this device changed." It is journaled as failed, so it is not offered for undo.
  - **Unchanged, restart pending:** the item stays `Installed { reboot_required: true }` with `after: None` (nothing is bound yet), rather than recording the old driver as what Detent left.
  - **Changed** (to the candidate, or whatever Windows chose): success, and `after` records what is really bound.
  - A version mismatch alone does not fail the install. WU versions come from the update title.

**M2. Rollback did not check that it undoes the journal's change (round-1 M16); R1, a regression in round-1 H9.** Fixed in `832bb75`.
- **Where:** `crates/helper/src/server.rs` (`undo_kind`, `run_undo`).
- **Scenario:** `DiRollbackDriver` goes back from whatever is bound now. Round 1's check accepted a device whose current driver matched the entry's `before` or its `after`.
  - When the device was already back on its old driver (`before`), Undo rolled back further, to a driver Detent never had anything to do with.
  - The check also compared only the `oemNN.inf` name, which Windows reuses.
  - The device was read once, before a confirmation window that can stay open for minutes.
- **Fix:** the device must still use exactly what the entry left: same published INF, provider, version and date (`checked::same_driver`). Otherwise Detent refuses and says what it found ("already uses the driver it had before …", "Windows has changed this device's driver since (it now uses …)").
  - An entry never read back (after a restart) is refused only while the device plainly still uses its `before` driver.
  - Undoing a rollback checks the rollback's own `after`.
  - `run_undo` reads the device again after the window closes and acts only if the plan still holds.
  - Six unit tests cover these cases.

**M3. The update helper copied caller-named files where Users could read them.** Fixed in `186f4b8`.
- **Where:** `crates/update/src/apply.rs` (`run_elevated`, `ATTEMPT_SDDL`).
- **Scenario:**
  - The unelevated app names `--feed/--signature/--package`, and the elevated helper copies them before verifying anything.
  - The copies landed in `<install>\update-staging\<id>`, which inherited `BU: read`. This applied both before round 1 (Program Files ACL) and after it (`STAGING_BASE_SDDL`).
  - A standard user who gets an admin to approve the UAC prompt could therefore read any admin-only file. They name it as the feed and read the copy while a slow package copy is still running.
- **Fix:** each attempt folder is created atomically with its own protected DACL: SYSTEM and Administrators only. Only `last-error.txt` and `feed-timestamp.txt` stay readable in the base folder.

**M4. Blocklist entries failed open on missing data.** Fixed in `9bd5339`.
- **Where:** `crates/core/src/policy.rs` (`Blocklist::find`).
- **Scenario:** a candidate without `Provider=` or with an unparseable `DriverVer` escaped every provider- or version-scoped entry, and could still be offered as `MissingDriver`, `AddsExtension` or `Newer` by date.
- **Fix:** a missing provider or version can't prove the candidate is outside the entry, so it now matches. Tests added.

**M5. Undo could remove the wrong package when Windows reused `oemNN.inf` (round-1 L18, raised to Medium: `DiUninstallDriverW` removes the package from every device that uses it).** Fixed in `832bb75`.
- **Where:** `crates/helper/src/server.rs` (`undo_kind`), `crates/helper/src/services.rs` (`SystemInstaller::remove_extension`), `crates/core/src/source.rs`.
- **Fix:**
  - The journal's `after` already holds the published name, provider, version and date, so no new journal field was needed.
  - `undo_kind` refuses when the device's extension with that name is a different package.
  - `Installer::remove_extension` now takes the expected `InstalledDriver` instead of a bare name. Immediately before `DiUninstallDriverW`, the system installer reads the device again and refuses unless that `oemNN.inf` is still the same package.
- **Why not `driver_store_inf` + `version_info`:** I did not re-parse the driver-store INF. The device's extension list comes from the same package, read through SetupAPI at that moment, so it is the fresher check. The trait change affects only the helper and core: no `Installer` implementation or `remove_extension` caller exists in app or cli.

### Low, fixed

| # | Finding | Where | Status |
| --- | --- | --- | --- |
| L1 (R2) | `start_unelevated`: an early `?` inside the `unsafe` block returned from the function and skipped `CoUninitialize`. Round-1 H3 claimed the calls were balanced. | `crates/update/src/apply.rs` | `186f4b8`: the COM calls moved into their own function |
| L2 (R3) | A valid download failed as a replay (`StaleFeed`) when a background check had recorded a newer feed after the offer was made. Introduced by round-1 H4. | `crates/update/src/lib.rs` (`download`) | `9423ff9`: the check uses the offer's own verified timestamp |
| L3 | The journal cycle guard (round-1 M11) still recursed down a long, corrupt chain, could overflow the stack, and made the walk O(n²) per level | `crates/core/src/journal.rs` (`is_undone`) | `9bd5339`: a rollback may only undo an earlier entry (no cycles possible), and the walk is iterative. Tested with a 100 000-link chain |
| L4 | `LocalRunner` said a restore point "could not be created" when none had been requested (round-1 M10 text) | `crates/core/src/runner.rs` | `9bd5339`: now says the batch started without one |
| L5 | Undo had no fake-mode test coverage: the fake helper's device reader never showed installs or rollbacks | `crates/helper/src/services.rs` (`FakeDeviceReader`) | `832bb75`: read-backs now go through the fake installer's state, as they do on Windows |

### Low, not fixed (for the lead)

| # | Finding | Where | Notes |
| --- | --- | --- | --- |
| L6 | `RejectReason::FirmwareFromPack` (round-1 L2) | `core/src/policy.rs` | Not cheap: `RejectReason` is matched exhaustively in `crates/cli/src/views.rs` and the app. Still shown as `Blocklisted("firmware updates cannot come from driver packs")` |
| L7 | `compare_candidates` is not transitive (match rank compared only when both are known), so the winner depends on input order | `core/src/policy.rs` | Treat a missing match rank as the worst rank |
| L8 | One extension offer per device: extensions from different providers compete; `installed_extension` keys on provider, not ExtensionId | `core/src/policy.rs` (`evaluate_all`) | Key on (device, provider/ExtensionId) |
| L9 | Duplicate candidate ids are dropped silently by the scheduler (round-1 M10 replaced a hang with this) | `core/src/pipeline.rs:333` | Report the dropped item. The FNV-32 `for_device` hash could collide |
| L10 | `next_id` saturates, so `EntryId(u64::MAX)` can repeat | `core/src/journal.rs` | Only with a corrupt journal |
| L11 | Pack-folder names with U+200C/U+200D (Persian, Indic) are refused; folders trusted before round 1 are dropped silently | `ipc/src/files.rs` | Kept refusing invisible characters in a trust window on purpose; log what is dropped |
| L12 | "Local folder" is a text check: a mapped drive, SUBST or symlink to UNC passes | `ipc/src/files.rs` | Packages are re-verified in staging. Add `GetDriveTypeW`/final-path checks in the helper |
| L13 | Non-PE nupkg entries count only their 2 sniffed bytes toward the size cap | `update/src/package.rs` | No exploit: Velopack extracts it. Round-1 H1 overstated the cap |
| L14 | Dequeueing one of two devices that share an `InstallItem` cancels nothing; the shared package still installs on both | `ipc/src/client.rs:748` | Refuse that dequeue, or say so |
| L15 | `is_elevated` also accepts a High integrity level read by server PID (theoretical PID reuse) | `ipc/src/pipe.rs:83` | Require an Administrators/SYSTEM pipe owner |
| L16 | `FrameDecoder` keeps returning the same error on an oversized frame | `ipc/src/lib.rs:337` | Used only in tests |
| L17 | "no newer release" is reported as "the update feed is malformed" (seen in `pkg.ps1`) | `update/src/apply.rs` (`BadFeed`) | Cosmetic. Changing `UpdateError` touches app matching |

Round-1 M6 nit: the facility mask is `0x1FFF` rather than `0x7FF`. That is harmless for `0x8007xxxx` codes.

## Round-1 fixes re-checked

| Area | Verdict |
| --- | --- |
| `apply.rs` input opening (path shape, symlink, `SECURITY_IDENTIFICATION`, `FILE_TYPE_DISK`) | Correct. Now exercised on Windows by `update-selftest input` (see the Windows results) |
| `apply.rs` `ensure_staging_base`, `install_root`, `staged_root`, `run_staged` re-verification, watermark | Correct on reading. These need elevation, so the non-admin suites can't run them |
| `apply.rs` COM | L1 (fixed) |
| `paths.rs` `secure_dir` (atomic `CreateDirectoryW`; handle-based owner, reparse and DACL checks; move aside) | Correct. Exercised by every helper start in the runs below |
| `pipe_server.rs` `vet` fail-closed; `pipe.rs` `integrity_rid`, owner, `win32_error`; `client.rs` launch probe | Correct. "A client from another directory is disconnected" and `identity elevated=false` pass on Windows |
| `sys/mod.rs` `NamedBatchLock`, `log.rs` reparse refusal, `facts.rs` size guard | Correct |
| `backup.rs`, `server/backups.rs` (lock, order, restore point, journaling, signer, staging cleanup) | Correct |
| `server.rs` concurrency and add-to-batch | Correct. Undo check: R1 (fixed as M2) |
| `packages.rs` staging confinement and recomputed match rank | Correct (hardware ids are upper-cased on both sides) |
| core scheduler rank gating (H13) | No deadlock or starvation found across dequeue, retry, failure and late `Enqueue` |
| core `rank`/`compare_versions`/`effective_tier`/`UntrustedText`/`ids` | Correct. Old journals still load. `UntrustedText` now strips ZWJ/ZWNJ (cosmetic) |
| update `package.rs` zip checks, `feed.rs`, `schedule.rs`, `authenticode.rs` | Correct. The real Velopack nupkg passes (`pkg.ps1`) |

## Windows test results (user's Windows 11 PC, non-elevated, no installs)

Binaries were built from committed HEAD in a clean worktree (`dist/windows/review2-a`). Logs are in `dist/windows/review2-a/results-early/` and `results-final/`.

| Suite | Early run (round-1 code, `3dd1eac`) | Final run (`040fb89`) |
| --- | --- | --- |
| `helper.ps1` | 21 pass, 0 fail | 20 pass, 1 fail (see notes); rerun from a foreground window: **21 pass, 0 fail** |
| `integ-a.ps1` | 35 pass, 0 fail | 35 pass, 0 fail |
| `integ-a2.ps1` (fake batch, whole-batch undo, then `integ-a` again) | 12 + 35 pass, 0 fail | 12 + 35 pass, 0 fail |
| `pkg.ps1` (incl. `update-selftest`) | 51 pass, 0 fail | **58** pass, 0 fail (51 + 7 new `input:` checks) |

Notes:

- **One failure in the final run, `helper.ps1`:** "Cancel is the default (has keyboard focus) focused: ''". It is environmental.
  - `confirm.rs`, `sys/` and `helper.ps1` are unchanged since the early run, where this check passed.
  - The screenshot shows Cancel with the focus ring.
  - A rerun from a background shell failed the same way; a rerun from a foreground PowerShell window passed 21/21. With no foreground window, UI Automation reports no focused element.
- **Undo in `integ-a2` (the M2/M5 code and the new fake read-back):** one confirmation window, then four devices rolled back to the exact `before` drivers (`oem0`–`oem3`). The fifth, a device that had no driver before, was explained instead of undone.
- **New `input:` checks (`update-selftest input`, the elevated helper's input opening):**
  - A local file opens.
  - A pipe, a UNC path, `..`, an alternate stream and a folder are refused by the path or type checks.
  - `NUL` is refused when the file is opened ("Incorrect function").
- **Early run:** the only FAIL line came from `pipe_probe identity` started with no helper running (expected). `detent-app.exe --veloapp-install` exits by itself with code 2 in both runs.
- **Not run on Windows:** elevated-only code paths (`ensure_staging_base`, the admin-only attempt folder, `run_staged`, `start_unelevated`, `DiRollbackDriver`, `DiUninstallDriverW`, the real WU install read-back). The brief rules out admin rights and real installs.

## For the lead

1. **Catalog (other reviewer or lead):** `crates/catalog/src/package.rs:313` still refuses attested catalog packages that were claimed as `Whql`. Compare at the Windows level (Attestation = WHQL), as core now does.
2. **App follow-up (UI engineer):**
   - An `Installed { reboot_required: true }` item may now have `after: None`, meaning nothing is bound until the restart. Show it as "after restart", not "no driver".
   - "Windows kept X" arrives as an ordinary `ItemOutcome::Failed` message.
   - Undo refusals arrive as `Policy` errors with a sentence saying what Windows has now.
   - No struct shape changed.
3. `docs/PLAN.md:70` still says "WHQL ranks above attestation-signed drivers". It should say "among candidates" (THREAT_MODEL is updated).
4. The low items left in the table above.
