# Round 1 Security & Correctness Review

Scope audited and fixed: `crates/helper`, `crates/ipc`, `crates/update`, `crates/core` (starting from commit `e0b3f26`). Out-of-scope findings in `crates/wu`, `crates/catalog`, and `crates/sdio` were inspected read-only at cross-crate seams and reported below without edits.

## Summary Counts

| Severity | Total | Fixed in Scope | Out of Scope | Deferred |
| --- | ---: | ---: | ---: | ---: |
| Critical | 5 | 5 | 0 | 0 |
| High | 18 | 16 | 2 | 0 |
| Medium | 15 | 13 | 2 | 0 |
| Low | 2 | 0 | 1 | 1 |
| **Total** | **40** | **34** | **5** | **1** |

Commits in scope:
- `4c68b5e` — `review: harden detent-update staging, re-verification, zip checks, and Authenticode safety`
- `36d85ff` — `review: harden helper pipe vetting, ProgramData ACL creation, DLL search order, and Win32 calls`
- `c46df5b` — `review: fix helper concurrency, restore-point checks, staging confinement, and backup/undo safety`
- `a7366d8` — `review: fix ipc unsafe soundness, server identity probe, and path/manifest validation`
- `ffa902d` — `review: fix core policy ranking, scheduler display ordering, journal cycle guard, and input sanitization`

---

## Critical Findings

### C1. Unauthenticated confused-deputy execution via `--apply-update-staged`
- **Severity:** Critical
- **Location:** `crates/update/src/apply.rs:1117` (`run_staged`)
- **Failure scenario:** Any standard user could invoke `detent-helper.exe --apply-update-staged <dir> --wait-pid <pid>` pointing at any writable directory under `Program Files` (or any attacker-controlled directory when launched outside `Program Files`). `run_staged` did not verify elevation, trusted Program Files ownership/DACL, or reparse points, and executed `<dir>\Update.exe` without re-verifying Authenticode publisher pinning or re-verifying the staged `package.nupkg`, `releases.json`, and `.minisig`. An unprivileged local process could abuse the elevated helper as an arbitrary-binary launcher as Administrator.
- **Status:** Fixed in `4c68b5e` — `run_staged` now calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, requires elevation, enforces that the staging directory resides inside a trusted, admin-owned, non-reparse Program Files `update-staging` root (protected DACL `O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`), and re-verifies `Update.exe` Authenticode pinning alongside the minisign feed, package SHA-256, and PE payloads before execution.

### C2. Caller-supplied update input path coercion (UNC/pipe/reparse) and staging race
- **Severity:** Critical
- **Location:** `crates/update/src/apply.rs:151, 1022` (`is_safe_windows_input_path`, `run_elevated`)
- **Failure scenario:** The unelevated caller passes `--package`, `--feed`, and `--signature` paths to the elevated helper. Without strict path-shape validation, reparse-point rejection, `SECURITY_IDENTIFICATION` QoS, and `GetFileType == FILE_TYPE_DISK`, a local attacker could supply a UNC path (`\\attacker\share\pkg`) to coerce elevated NTLMv2 authentication, a named pipe (`\\.\pipe\evil`) to trigger `ImpersonateNamedPipeClient` or stream tampering, or a symlink/junction to read privileged files or race staging writes.
- **Status:** Fixed in `4c68b5e` — Added `is_safe_windows_input_path` (rejecting UNC, `\\.\`, `\\?\`, relative paths, `..`, ADS `:`, and control chars), symlink/reparse checks, `SECURITY_IDENTIFICATION` QoS + `FILE_TYPE_DISK` enforcement on opened handles, exclusive `create_dir` staging directory creation, and `create_new(true)` staging writes.

### C3. Arbitrary file overwrite as Administrator in `record_failure` fallback
- **Severity:** Critical
- **Location:** `crates/update/src/apply.rs:941` (`record_failure`)
- **Failure scenario:** If `detent-helper.exe` was invoked from outside `Program Files` and failed update verification, `record_failure` fell back to `current_exe().ancestors().nth(3).join("update-failed.txt")` and wrote to it as Administrator without verifying ownership or rejecting symlinks/junctions. A standard user placing a symlink or mount point at that path could overwrite arbitrary privileged files.
- **Status:** Fixed in `4c68b5e` — Removed the `ancestors().nth(3)` fallback; `record_failure` now writes only inside a verified trusted `install_root()` or `staged_root()`, rejecting reparse points and writing atomically with `create_new` + rename.

### C4. TOCTOU symlink/junction DACL-overwrite race on `%ProgramData%\Detent`
- **Severity:** Critical
- **Location:** `crates/helper/src/sys/paths.rs:201` (`secure_dir`)
- **Failure scenario:** Because `%ProgramData%` allows standard users to create subdirectories, a local attacker could pre-create `%ProgramData%\Detent` (or `staging`/`backups`) as a junction/mount point or race a junction swap between `symlink_metadata`, `create_dir_all`, and path-based `SetNamedSecurityInfoW`. That could redirect ACL modification onto an arbitrary target directory or allow planting files into `staging` or `backups` before the protected DACL took effect.
- **Status:** Fixed in `36d85ff` — Creates new directories atomically with `CreateDirectoryW` + `SECURITY_ATTRIBUTES`; for existing paths opens a handle with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`, verifies `FILE_ATTRIBUTE_DIRECTORY`, `!FILE_ATTRIBUTE_REPARSE_POINT`, and admin/SYSTEM owner via `GetFileInformationByHandle` / `GetSecurityInfo` on the open handle, and applies the DACL via `SetSecurityInfo` on that same handle. Untrusted objects are moved aside with unique `ts-pid-attempt` names and retried; `%ProgramData%\Detent\backups` is secured as well.

### C5. Fail-open client executable verification on named pipe connections
- **Severity:** Critical
- **Location:** `crates/helper/src/sys/pipe_server.rs:201` (`vet`)
- **Failure scenario:** When `client_image(pid)` returned `None` (for example, if a malicious same-session process connected, handed off the pipe handle, or exited/raced `OpenProcess`), `vet()` skipped the `client_dir` check and admitted the client. Any same-session process outside Detent's Program Files install directory could reach the elevated helper's IPC surface.
- **Status:** Fixed in `36d85ff` — `vet()` now fails closed whenever `client_dir` is set and `client_image(pid)` returns `None`, and validates `user_sid` syntax before interpolating into the pipe SDDL string.

---

## High Findings

### H1. Zip symlink/traversal, duplicate-entry shadowing, unverified scripts, and decompression-bomb gaps in `.nupkg` verification
- **Severity:** High
- **Location:** `crates/update/src/package.rs:137` (`verify_executables`)
- **Failure scenario:** `.nupkg` inspection did not reject zip symlinks, case-insensitive duplicate archive entries (allowing a signed PE to pass while Velopack extracted a second unsigned entry with different casing), or dangerous non-PE script/redirection payloads (`.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.wsf`, `.hta`, `.msi`, `.lnk`, `.local`, `.reg`, `.inf`, etc.). It also relied on untrusted zip header `entry.size()` rather than actual decompressed byte counts and did not confirm EOF so `zip` CRC-32 validation was guaranteed.
- **Status:** Fixed in `4c68b5e` — Rejects zip symlinks, unsafe/traversal/reserved paths, case-insensitive duplicates, and forbidden script/redirection extensions; checks actual decompressed length against header size with an aggregate cap; confirms EOF to force CRC-32 checks; extracts PEs with `create_new(true)`.

### H2. Potential null-pointer UB in Authenticode certificate thumbprint calculation
- **Severity:** High
- **Location:** `crates/update/src/authenticode.rs:194` (`thumbprint`)
- **Failure scenario:** `slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize)` was called without checking `c.pbCertEncoded.is_null() || c.cbCertEncoded == 0`. Passing a null pointer to `slice::from_raw_parts` is immediate UB in Rust regardless of length.
- **Status:** Fixed in `4c68b5e` — Guards `c.pbCertEncoded.is_null() || c.cbCertEncoded == 0` before creating the slice.

### H3. Verbatim `\\?\` prefix breakage, case-sensitive path containment, and unmatched COM init in update apply
- **Severity:** High
- **Location:** `crates/update/src/apply.rs:174, 1117, 1184` (`strip_verbatim_drive`, `run_staged`, `start_unelevated`)
- **Failure scenario:** `canonicalize()` produces `\\?\C:\...` verbatim paths that can break Velopack `Update.exe` and Explorer `IShellDispatch2::ShellExecute`; `Path::starts_with` is case-sensitive on Windows across differing drive/folder casings; `start_unelevated` called `CoInitializeEx` without matching `CoUninitialize` after dropping COM objects.
- **Status:** Fixed in `4c68b5e` — Strips `\\?\` drive prefixes via `strip_verbatim_drive`, compares containment component-wise case-insensitively, and scopes COM interface lifetimes before `CoUninitialize`.

### H4. Missing persisted admin-side anti-rollback feed timestamp watermark
- **Severity:** High
- **Location:** `crates/update/src/apply.rs:1022, 1117`, `crates/update/src/lib.rs:212`
- **Failure scenario:** `Updater::download` did not pass `state.newest_feed` into `verify_bundle_with_keys`, and the elevated helper neither persisted nor enforced an admin-owned feed timestamp watermark. A MITM or local process editing the unelevated schedule state could replay an older validly signed feed/release to downgrade Detent to a vulnerable build.
- **Status:** Fixed in `4c68b5e` — `Updater::download` enforces `state.newest_feed`, and `run_elevated`/`run_staged` enforce and update an admin-only watermark at `<root>\update-staging\feed-timestamp.txt`.

### H5. DLL search order not restricted before `detent_update::helper_entry`
- **Severity:** High
- **Location:** `crates/helper/src/main.rs:25`
- **Failure scenario:** `main()` dispatched to `detent_update::helper_entry` before calling `restrict_dll_search()` and `log_panics()`. Launching the elevated helper in update mode with an untrusted working directory or co-located DLL could allow DLL planting for delay-loaded system DLLs (`wintrust.dll`, `crypt32.dll`, `ole32.dll`).
- **Status:** Fixed in `36d85ff` — Calls `restrict_dll_search()` (`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`) and `log_panics()` before `helper_entry`.

### H6. `HSTRING::drop` clobbering `GetLastError()` on batch mutex lock and elevated `--fake` using `%TEMP%`
- **Severity:** High
- **Location:** `crates/helper/src/sys/mod.rs:57` (`NamedBatchLock::try_acquire`)
- **Failure scenario:** Passing a temporary `HSTRING::from(...)` directly into `CreateMutexW` allowed `HSTRING::drop` to run before `GetLastError()` checked `ERROR_ALREADY_EXISTS`, potentially masking mutex contention and permitting concurrent batches. Separately, elevated `--fake` wrote to caller-controlled `%TEMP%` rather than `%ProgramData%\Detent\fake`.
- **Status:** Fixed in `36d85ff` — Binds `let name = HSTRING::from(...)` across `CreateMutexW` + `GetLastError()`; puts elevated `--fake` data under `%ProgramData%\Detent\fake` (preserving `%TEMP%` only for `--test-unelevated`); canonicalizes `client_dir`.

### H7. Symlink follow in `log::open`, unchecked `QUERY_SERVICE_CONFIGW` size, and unvalidated WQL drive interpolation
- **Severity:** High
- **Location:** `crates/helper/src/log.rs:21`, `crates/helper/src/sys/facts.rs:151, 190`
- **Failure scenario:** `log::open` followed symlinks/reparse points when opening the elevated log file for append; `wu_disabled` dereferenced `(*cfg).dwStartType` without checking `need >= size_of::<QUERY_SERVICE_CONFIGW>()` (or an upper cap); `system_drive()` interpolated the `SystemDrive` environment variable directly into a WQL query without verifying `[A-Za-z]:`.
- **Status:** Fixed in `36d85ff` — Rejects symlinks/Windows reparse points in `log::open` (with unit test); checks `size_of::<QUERY_SERVICE_CONFIGW>() <= need <= 65_536`; validates `system_drive()` strictly as `[A-Za-z]:`.

### H8. Missing staging-directory confinement and spoofable `match_rank`/`provider`/`class_guid` in `PackageInstaller`
- **Severity:** High
- **Location:** `crates/helper/src/packages.rs:193`, `crates/helper/src/services.rs:163`
- **Failure scenario:** `PackageInstaller` did not confirm that `pkg.inf`, `members.catalog`, and every member in `members.members` resolved inside the helper's admin-owned staging directory. Additionally, `checked_candidate` kept the source's `c.match_rank` instead of recomputing it from the verified INF's actual hardware IDs, and fell back to untrusted `c.provider`/`c.class_guid` when omitted from the INF, allowing a tampered source to spoof policy ranking inputs.
- **Status:** Fixed in `c46df5b` — Enforces staging confinement in `Services::real`, recomputes `real.match_rank` from the INF's `pkg.hardware_ids` against the live device, and stops falling back to untrusted `c.provider`/`c.class_guid` (with unit tests).

### H9. Helper concurrency, restore-point bypass on `add_to_batch`, premature retries, and removed-extension undo bug
- **Severity:** High
- **Location:** `crates/helper/src/server.rs:89, 294, 510, 627, 1084`
- **Failure scenario:**
  1. Unbounded `Subscribe` connections spawned unlimited OS threads (DoS).
  2. `add_to_batch` allowed appending `BootCriticalStorage`/`Firmware` items to a running batch that had no created restore point.
  3. `add_to_batch` issued `Control::Retry` before validating/confirming `new` items (so cancelling confirmation still triggered retries) and retried only the first matching failed device when identical devices shared an `InstallItem`.
  4. Failing to spawn the batch event thread left the runner uncancelled.
  5. In `undo_kind`, if an installed extension had been removed externally (`current.installed` matched neither `after` nor `before`), execution fell through to `DiRollbackDriver`, rolling back the device's *function driver*; failed `Undo::RemoveExtension` also recorded `RollbackMethod::DiRollbackDriver` instead of `RemoveAndRescan`.
- **Status:** Fixed in `c46df5b` — Caps subscribers at `MAX_SUBSCRIBERS = 16` (`Busy` when full), tracks `restore_point_created` and blocks storage/firmware `add_to_batch` without one, validates/confirms `new` items before retrying all matching failed devices, cancels on event-thread spawn failure, and fixes `undo_kind` and failed extension-removal journaling (with unit tests).

### H10. Missing batch lock on pack-folder/backup ops, unsafe `restore_backup`, and symlink/unbounded copy in `backup.rs`
- **Severity:** High
- **Location:** `crates/helper/src/server/backups.rs:40, 126, 151`, `crates/helper/src/backup.rs:163`
- **Failure scenario:** `set_pack_folders` and `backup` did not acquire `batch_lock`; `restore_backup` skipped preflight checks, installed backups in arbitrary order instead of tier/Display-last order, omitted graphics-flicker warnings, did not journal restores or gate storage/firmware restores on a created restore point, leaked `staging/restore-...` directories on failure/decline, and accepted third-party `SignerClass::Authenticode` backups rather than Microsoft-signed drivers. `backup::copy_tree` followed Windows junctions/reparse points, overwrote existing files, had no per-package byte cap, and could overflow the backup rate-limit interval check.
- **Status:** Fixed in `c46df5b` — Acquires `batch_lock`; adds preflight, safe install ordering, Display warning, restore-point gate, journaling (with read-back on failure), RAII staging cleanup, and strict Microsoft-signer checks (`Inbox | Whql | Attestation`); hardens `backup.rs` with `saturating_add`, reparse-point skipping, `create_dir`/`create_new(true)`, and a 4 GiB per-package cap (with unit tests).

### H11. Alignment UB and missing pointer/length validation in `pipe.rs` (`integrity_rid`, `pipe_owner`)
- **Severity:** High
- **Location:** `crates/ipc/src/pipe.rs:239, 269`
- **Failure scenario:** `integrity_rid` cast a 1-byte-aligned `vec![0u8; 256]` pointer to `&TOKEN_MANDATORY_LABEL` (pointer-aligned: 8 bytes on x64), causing immediate alignment UB in Rust; it also omitted `len >= size_of::<TOKEN_MANDATORY_LABEL>()`, `!sid.is_invalid()`, and null checks on `GetSidSubAuthorityCount`/`GetSidSubAuthority`. `pipe_owner` passed `owner` to `sid_string` without checking `!owner.is_invalid()`.
- **Status:** Fixed in `a7366d8` — Uses `[0u64; 32]`, validates buffer length and all SID pointers, and guards `owner.is_invalid()`.

### H12. `PipeConnector::launch` did not verify server elevation on the initial launch probe
- **Severity:** High
- **Location:** `crates/ipc/src/client.rs:1021`
- **Failure scenario:** During the 30 s wait loop after spawning the elevated helper, `PipeConnector::launch` returned `Ok(())` as soon as `pipe::connect` succeeded without checking `server_identity(&file).is_elevated()`. An unelevated process squatting the pipe name during launch was not caught immediately.
- **Status:** Fixed in `a7366d8` — Verifies `server_identity(&file).is_elevated()` on the probe handle when `!test`.

### H13. `Scheduler` broke `batch::plan`'s Display-last install order
- **Severity:** High
- **Location:** `crates/core/src/pipeline.rs:35, 333, 590`, `crates/core/src/runner.rs:328`, `crates/core/src/fake.rs:992`
- **Failure scenario:** `batch::plan` and the helper's confirmation dialog promise that graphics drivers (`Category::Display`) install *last* (after normal, network, and boot-critical storage, before firmware) because GPU driver installs blank/flicker the display and can take minutes. However, `Scheduler::new` passed items through `Scheduler::push(id, tier, size)`, which re-sorted strictly by `Tier` — and `Display` has `Tier::Normal`. `Scheduler` therefore moved GPU drivers ahead of Network and BootCriticalStorage and started installing them immediately while downloads and other installs were still active (confirmed by the existing `fake.rs` test showing RTX 4070 installing before Intel Wi-Fi).
- **Status:** Fixed in `ffa902d` — Added internal `ranks: Vec<u8>` in `Scheduler` (`0` Normal, `1` Network, `2` BootCriticalStorage, `3` Display, `4` Firmware) without altering `ItemView` or IPC wire format; added `Scheduler::enqueue_for_category` used by `LocalRunner`; gated `pump()` on rank; updated `fake.rs` and added `display_installs_after_network_and_storage_and_before_firmware`.

### H14. `evaluate_all` picked best candidate per device by `(date, version)` alone
- **Severity:** High
- **Location:** `crates/core/src/policy.rs:373, 400` (`compare_candidates`, `evaluate_all`)
- **Failure scenario:** When multiple valid candidates competed for the same `(device, is_extension)`, `evaluate_all` compared only `(date, version)`, ignoring `signer.trust()`, `match_rank`, and sentinel dates. A newer Attestation-signed or CompatibleId driver therefore beat a WHQL HardwareId(0) driver, contradicting Windows' and Detent's `signature → match quality → date → version` policy.
- **Status:** Fixed in `ffa902d` — Compares competing offers via `compare_candidates` (`signer.trust() → match_rank when both known → real non-sentinel date → version`) and records `WeakerSignature` / `WorseMatch` / `NotNewer` on dropped offers (with unit tests).

### H15. `rank()` offered version downgrades on `BetterSignature`/`BetterMatch`
- **Severity:** High
- **Location:** `crates/core/src/policy.rs:238` (`rank`)
- **Failure scenario:** On equal real dates, matching sentinel dates (e.g. Intel 1968 over 1968), or same-provider installed drivers without meaningful dates, `rank()` fell through to `strictly_better()` even when `candidate.version < installed.version` (or `candidate.version == None`), offering a version downgrade whenever signature trust or match rank was higher.
- **Status:** Fixed in `ffa902d` — Unified version checks in `compare_versions` so `BetterSignature`/`BetterMatch` is offered only when `cv == iv`, rejecting `cv < iv` and unknown candidate versions with `RejectReason::NotNewer` (with unit tests).

### H16. `Tier::Firmware` allowed from third-party driver packs, and candidate `class_guid` did not raise effective tier
- **Severity:** High
- **Location:** `crates/core/src/policy.rs:172, 180` (`effective_tier`, `evaluate`, `evaluate_all`)
- **Failure scenario:** `evaluate()` rejected `SourceKind::Pack` only for `Tier::BootCriticalStorage`, not `Tier::Firmware`, allowing a third-party driver pack to offer a UEFI/device firmware update. In addition, if a device had no `class_guid`/`class_name` yet (unconfigured device), a candidate INF with `Class=Firmware` or `Class=SCSIAdapter` was assigned `Tier::Normal`, allowing firmware into "Update all" (`Selection::All`) and bypassing storage/firmware safeguards.
- **Status:** Fixed in `ffa902d` — Computes `effective_tier(device, candidate) = device.tier().max(tier_for(candidate.class_guid, None))` in `evaluate` and `evaluate_all`, and rejects `SourceKind::Pack` for `Tier::Firmware` (with unit tests).

### H17. Driver catalog `WinVerifyTrust` disables revocation checks and `ekus()` lacks buffer-length/null guards
- **Severity:** High
- **Location:** `crates/wu/src/package.rs:176-197, 255-266`
- **Failure scenario:** `verify_member` sets `fdwRevocationChecks: WTD_REVOKE_NONE`, so revoked or leaked driver-signing certificates (used in BYOVD attacks) pass signature checks even when revoked in Windows' CTL/CRL. In `ekus()`, `len == 0` is checked instead of `(len as usize) < size_of::<CTL_USAGE>()`, and `usage.rgpszUsageIdentifier.add(i)` is dereferenced without checking `!usage.rgpszUsageIdentifier.is_null()`. `WinVerifyTrust` also passes `HWND::default()` instead of `INVALID_HANDLE_VALUE` for headless `WTD_UI_NONE` calls.
- **Status:** Out of scope → `crates/wu`.

### H18. `source_files` misses `[SourceDisksFiles.ntamd64]` / OS-decorated sections, and `package_members` follows symlinks for INF and catalog
- **Severity:** High
- **Location:** `crates/wu/src/inf.rs:351, 405-419`
- **Failure scenario:** `source_files` scans only `[SourceDisksFiles]` and `[SourceDisksFiles.amd64]`, missing `[SourceDisksFiles.ntamd64]` and OS-decorated sections (e.g. `[SourceDisksFiles.amd64.10.0]` / `[SourceDisksFiles.ntamd64.10.0...17763]`), so files declared there are skipped during Detent's pre-install catalog hash check. In `package_members`, `fs::metadata(inf_path)` and `catalog.is_file()` follow symlinks instead of using `symlink_metadata`.
- **Status:** Out of scope → `crates/wu`.

---

## Medium Findings

### M1. Loose prefix boundary and duplicate token handling in minisign trusted comments
- **Severity:** Medium
- **Location:** `crates/update/src/feed.rs:42` (`parse_trusted_comment`)
- **Failure scenario:** Accepted trusted comments starting with `TRUSTED_COMMENT_PREFIX` without a whitespace delimiter, and silently accepted duplicate or malformed `channel=` / `timestamp=` tokens.
- **Status:** Fixed in `4c68b5e`.

### M2. Unbounded read in `State::load` and non-atomic `State::save`
- **Severity:** Medium
- **Location:** `crates/update/src/schedule.rs:30, 46`
- **Failure scenario:** `State::load` read arbitrary-sized state files into memory without a cap; `State::save` used a fixed temp filename without `create_new`, `sync_all`, or cleanup on failure.
- **Status:** Fixed in `4c68b5e` — Caps load at 64 KiB and writes atomically with unique `create_new` temp file + `sync_all` + cleanup.

### M3. Fixed-size SID buffer in `session_user_sid`
- **Severity:** Medium
- **Location:** `crates/helper/src/sys/security.rs:139`
- **Failure scenario:** Fixed-size buffers passed to `LookupAccountNameW` could fail with `ERROR_INSUFFICIENT_BUFFER` for long domain/account names, preventing pipe startup.
- **Status:** Fixed in `36d85ff` — Two-pass dynamic sizing via `LookupAccountNameW`.

### M4. Predictable temp files in atomic writers and unbounded `journal.json` read
- **Severity:** Medium
- **Location:** `crates/helper/src/pack_folders.rs:69`, `crates/helper/src/journal_store.rs:65, 124`
- **Failure scenario:** `pack_folders::write_atomically` and `journal_store::save_atomically` overwrote fixed temp filenames without `create_new` or `sync_all`; `JournalStore::open` read `journal.json` without a size limit (memory DoS on a huge/corrupt journal).
- **Status:** Fixed in `c46df5b` — Uses monotonic-sequence `create_new(true)` temp files with `sync_all`, and caps `JournalStore::open` at 16 MiB.

### M5. Unchecked byte sum overflow in `preflight::evaluate`
- **Severity:** Medium
- **Location:** `crates/helper/src/preflight.rs:114`
- **Failure scenario:** Summing candidate `size_bytes` without saturation could panic in debug or wrap in release builds, bypassing low-disk-space preflight warnings/blocks.
- **Status:** Fixed in `c46df5b` — Uses `saturating_add` and `saturating_mul`.

### M6. Non-Win32 HRESULTs mangled by `& 0xFFFF` in `pipe.rs`
- **Severity:** Medium
- **Location:** `crates/ipc/src/pipe.rs:316` (`win32_error`)
- **Failure scenario:** Masking non-`FACILITY_WIN32` HRESULTs from `ShellExecuteExW` / `CreateProcessW` with `& 0xFFFF` turned unrelated COM/Shell failures into false Win32 error codes (such as `ERROR_CANCELLED`).
- **Status:** Fixed in `a7366d8` — Extracts the low 16 bits only when facility is `FACILITY_WIN32` (`7`).

### M7. Incomplete path/filename/version validation and unchecked sum in `ipc/src/files.rs`
- **Severity:** Medium
- **Location:** `crates/ipc/src/files.rs:83, 153, 296, 324, 348`
- **Failure scenario:** `local_folder_ok` accepted `.` components, ADS `:`, wildcards/invalid chars `:*?"<>|`, and control/bidi characters; `same_folder` did not normalize repeated separators; `plain_name` accepted Windows reserved device names (`CON`, `NUL.inf`, `COM1`), trailing dots/spaces, and control/bidi characters; `parse_pack_folders` and `read_backup` ignored unsupported `version != 1`; `BackupManifest::info()` summed `bytes` without saturation.
- **Status:** Fixed in `a7366d8` (with unit tests).

### M8. `Session::wait_locally` dropped shared `InstallItem` on single-device dequeue
- **Severity:** Medium
- **Location:** `crates/ipc/src/client.rs:679`
- **Failure scenario:** When two identical devices shared one `InstallItem` (device-qualified `CandidateId`s) and the user dequeued one while waiting for the helper, `wanted.retain(|w| *w != item)` removed the `InstallItem` for the still-queued second device as well.
- **Status:** Fixed in `a7366d8`.

### M9. `Blocklist::find` ignored `device.compatible_ids`
- **Severity:** Medium
- **Location:** `crates/core/src/policy.rs:145`
- **Failure scenario:** Blocklist rules keyed on a compatible class/hardware ID prefix failed to match devices whose matching ID appeared only in `compatible_ids`.
- **Status:** Fixed in `ffa902d` (with unit test).

### M10. `LocalRunner` enqueue restore-point bypass, silent `StartDownload`/`StartVerify` hangs, stale dequeue state, and duplicate-ID scheduler hang
- **Severity:** Medium
- **Location:** `crates/core/src/runner.rs:328, 459`, `crates/core/src/pipeline.rs:333`
- **Failure scenario:** Enqueueing `BootCriticalStorage`/`Firmware` directly via `Control::Enqueue` bypassed the restore-point requirement when none was created; missing offer/staged/source state in `StartDownload`/`StartVerify` executed `continue` without emitting a `TaskResult`, hanging the item forever; `Control::Dequeue` left stale `emitted`/`staged` entries; duplicate `CandidateId`s in `Scheduler::from_items` left the duplicate permanently `Queued`.
- **Status:** Fixed in `ffa902d` (with unit tests).

### M11. Stack-overflow DoS in `Journal::is_undone` on cyclic rollback entries and `next_id` overflow
- **Severity:** Medium
- **Location:** `crates/core/src/journal.rs:193, 243`
- **Failure scenario:** A malformed or corrupted `journal.json` with a self-referencing or cyclic rollback entry caused unbounded recursion and a stack-overflow crash in `Journal::is_undone`; `m + 1` in `next_id` could overflow on `EntryId(u64::MAX)`.
- **Status:** Fixed in `ffa902d` — Adds visited-set cycle guard in `is_undone_inner` and `saturating_add(1)` in `next_id` (with unit test).

### M12. `UntrustedText` deserialization bypassed sanitization; loose ID validation in `ids.rs`
- **Severity:** Medium
- **Location:** `crates/core/src/device.rs:298`, `crates/core/src/ids.rs:98, 120, 141`
- **Failure scenario:** `UntrustedText` used `#[serde(transparent)]`, allowing raw strings containing control chars, bidi overrides (`\u{202e}`), and unbounded lengths through JSON deserialization without running `UntrustedText::new`. In `ids.rs`, `validate_update_id` accepted unbalanced/multiple braces (`{{{guid`), `validate_token` accepted embedded `..` (`a..b`), and `validate_instance_id` accepted leading `\` (UNC/device paths `\\server\share`, `\\.\pipe\...`).
- **Status:** Fixed in `ffa902d` (with unit tests).

### M13. Integer overflow panics in `BatchPlan::total_bytes`, `pipeline::summarize`, and `Eta::text` + non-finite ETA
- **Severity:** Medium
- **Location:** `crates/core/src/batch.rs:107`, `crates/core/src/pipeline.rs:676`, `crates/core/src/eta.rs:77, 199`
- **Failure scenario:** Unchecked additions in `total_bytes`, `summarize`, and `Eta::text` (`(s + 1800) / 3600` when `s > u64::MAX - 1800`) could panic on extreme byte counts or non-finite throughput estimates.
- **Status:** Fixed in `ffa902d` — Uses `saturating_add` and returns `Eta::Measuring` when `!raw.is_finite()` (with unit tests).

### M14. Missing INF `Provider=` silently passes catalog provider check
- **Severity:** Medium
- **Location:** `crates/catalog/src/package.rs:278-285`
- **Failure scenario:** `if let (Some(want), Some(real)) = (&expect.provider, &provider)` checks equality only when the downloaded INF specifies `Provider`. If the catalog claimed `Some(want)` and the INF omitted `Provider=` (`None`), the check silently passed.
- **Status:** Out of scope → `crates/catalog`.

### M15. `sdio::verify::resolve` checks `symlink_metadata` only on the leaf file
- **Severity:** Medium
- **Location:** `crates/sdio/src/verify.rs:185-204`
- **Failure scenario:** `resolve()` walks path components via `read_dir` and calls `symlink_metadata` only on the final file, not on intermediate directories. A directory symlink/junction inside an extracted archive would be traversed prior to the leaf check.
- **Status:** Out of scope → `crates/sdio`.

---

## Low Findings

### L1. `create_restore_point` treats WMI query failure as `RestorePointStatus::Created`
- **Severity:** Low
- **Location:** `crates/wu/src/privileged.rs:219-231`
- **Failure scenario:** If Windows silently reused a <24 h restore point and WMI queries errored for both `newest_restore_point_wmi` and `restore_point_description_wmi`, `create_restore_point` reports `RestorePointStatus::Created { sequence: seq }`, overstating that a new restore point was created (which also satisfies storage/firmware pre-checks).
- **Status:** Out of scope → `crates/wu`.

### L2. Dedicated `RejectReason::FirmwareFromPack` enum variant
- **Severity:** Low
- **Location:** `crates/core/src/policy.rs:95, 194`
- **Failure scenario:** Because `RejectReason` is matched exhaustively in out-of-scope `crates/cli/src/views.rs:398`, blocking `Tier::Firmware` from `SourceKind::Pack` in `ffa902d` currently returns `RejectReason::Blocklisted("firmware updates cannot come from driver packs".into())`.
- **Status:** Not fixed (deferred to lead) — Enforcement is live in `ffa902d`, but introducing a dedicated `RejectReason::FirmwareFromPack` variant requires a coordinated edit across `crates/core`, `crates/helper/src/resolve.rs`, and `crates/cli/src/views.rs`.

---

## Verification & Unverified Windows Runtime Behavior

### Verified on Linux (host + cross-target lint)
- `cargo test -p detent-core -p detent-ipc -p detent-helper -p detent-update`: **212 passed, 0 failed** (91 `detent-core`, 64 `detent-helper`, 25 `detent-ipc`, 29 `detent-update`, 3 doctests).
- `cargo clippy -p detent-core -p detent-ipc -p detent-helper -p detent-update --all-targets -- -D warnings`: passed.
- `cargo xwin clippy -p detent-helper -p detent-ipc -p detent-update --target x86_64-pc-windows-msvc -- -D warnings`: passed (all Win32/COM FFI type-checked against MSVC Windows headers).
- `cargo deny check`: passed (`advisories ok, bans ok, licenses ok, sources ok`).
- `cargo check -p detent-cli`: passed (read-only cross-crate compatibility check).

### Windows-Only Behavior Unverified at Runtime
The following changes were reasoned from Microsoft Win32/COM documentation and compile-checked via `cargo xwin clippy`, but could not be executed on a live Windows host here and should be exercised in the Windows test suite (`scripts/win-tests/`):
1. **`crates/update/src/apply.rs`:** `ensure_staging_base` protected DACL creation and handle-level ownership/reparse verification under `C:\Program Files\Detent\update-staging`; `SECURITY_IDENTIFICATION` QoS + `FILE_TYPE_DISK` input opening on real local files vs. UNC/pipe rejection; `run_staged` re-verification + `Update.exe` handoff after `strip_verbatim_drive`; `start_unelevated` COM `IShellDispatch2::ShellExecute` + `CoUninitialize` lifecycle; admin-side `feed-timestamp.txt` watermark read/write.
2. **`crates/helper/src/sys/paths.rs`:** `secure_dir` atomic `CreateDirectoryW` with `SECURITY_ATTRIBUTES`, handle-level `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` + `GetSecurityInfo` + `SetSecurityInfo`, and moving aside a pre-created standard-user directory or junction under `%ProgramData%\Detent`.
3. **`crates/helper/src/sys/pipe_server.rs` & `crates/ipc/src/pipe.rs`:** `vet()` fail-closed behavior with real `QueryFullProcessImageNameW` + canonicalized `client_dir`; `integrity_rid` with `[0u64; 32]` buffer and `GetTokenInformation(TokenIntegrityLevel)`; `PipeConnector::launch` elevation probe against a real helper and an unelevated squat pipe; `win32_error` HRESULT facility decoding.
4. **`crates/helper/src/sys/mod.rs`, `facts.rs`, `security.rs`, `log.rs`:** `NamedBatchLock::try_acquire` mutex contention (`ERROR_ALREADY_EXISTS`) with live `HSTRING`; `wu_disabled` `QueryServiceConfigW` size guard; `session_user_sid` two-pass `LookupAccountNameW`; `log::open` Windows `FILE_ATTRIBUTE_REPARSE_POINT` rejection.
5. **`crates/helper/src/backup.rs` & `server/backups.rs`:** Windows junction/reparse-point skipping in `copy_tree` and end-to-end `RestoreBackup` preflight, staging verification, restore-point creation, and journal read-back.
