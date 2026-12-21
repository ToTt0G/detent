# Review round 1: wu, sdio, catalog, sources, cli, xtask, scripts, CI

Scope: `crates/wu`, `crates/sdio`, `crates/catalog`, `crates/sources`,
`crates/cli` (CLI and MCP server), `xtask/`, `scripts/`, `.github/workflows/`,
`docs/CLI.md`, `docs/BUILDING.md`. Base: `e0b3f26` (main, 2026-12-21). The
review read the code itself, not the docs' claims; three read-only passes
(sdio, catalog, wu) were checked against the source before anything was
fixed. Line numbers are as of `0b8d0bc`.

Severity: **high** = an elevated install of the wrong or unchecked bytes, or a
feature that cannot work; **medium** = a hang, crash or wrong result an
attacker or ordinary data can cause, or a check that is weaker than documented;
**low** = robustness, messages, defence in depth.

## Summary

| Severity | Found | Fixed | Not fixed | Out of scope |
|---|---|---|---|---|
| High | 4 | 4 | 0 | 0 |
| Medium | 19 | 14 | 3 | 2 |
| Low | 24 | 17 | 5 | 2 |

Also done (requested): `detent undo` now sends one `rollback_entry` request
per journal entry (one confirmation window), see L1.

Verification:
- `cargo test` passes for detent-wu, -sdio, -catalog, -sources and -cli.
- `cargo clippy --all-targets -D warnings` is clean on Linux and on
  `x86_64-pc-windows-msvc` (cargo-xwin) for the same five crates.
- `cargo deny check` passes.
- `wu-probe` ran on a real Windows 11 PC (read-only, not elevated): 23 of 24
  checks passed, including the new "unknown device reads as absent" check
  (H2), a Windows Update search, and cancelling a search. The one failure was
  the script's 5 s limit on the inventory step: it timed the whole PowerShell
  pipeline at 5.7 s, while the probe's own timer said 2.5 s.

## High

### H1. Identical devices share one staging file and folder (catalog, NVIDIA, packs)
- **Where:** `crates/catalog/src/mucat/mod.rs:318` (`token`),
  `crates/catalog/src/nvidia/mod.rs:262-274`, `crates/sdio/src/source.rs:140-160`.
- **Failure:** two identical GPUs, NICs or USB devices get the same package.
  - Policy gives the two items distinct ids (`CandidateId::for_device`), and
    the pipeline downloads up to 4 at once.
  - The staging names came only from the update, download or manifest id, so
    both items used one name. Item B truncates, or appends to, A's `.part`
    file, and deletes A's `.cab`.
  - B also re-extracts the folder **after A's pre-install verification and
    before A's install**. A then installs bytes that no source check ever
    saw; only Windows' own signature check remains.
- **Status:** fixed in `878582c`. The staging name now carries the device hash
  (`device_suffix`, `crates/sdio/src/source.rs:207`; only hex gets through).
  Tests: a pack twin and a Studio GPU twin each get their own folder, and a
  candidate is refused another candidate's token.

### H2. SetupAPI errors were never recognised (unknown device = internal error)
- **Where:** `crates/wu/src/parse.rs:301` (new `setupapi_hresult`),
  `crates/wu/src/inventory.rs:87`.
- **Cause:** `windows::core::Error::from_win32` keeps a last-error value whose
  top bit is set unchanged. A failed `SetupDi*`/`Di*` call therefore reports
  `0xE000020B`, never the `0x800F020B` the code matched.
- **What went wrong:**
  - An unknown or removed device was "unexpected error (0xE000020B)" rather
    than "not present", so the helper answered `Internal` instead of
    `NotFound`.
  - Every SetupAPI install or rollback failure was classified as `Other` and
    retryable.
  - The rollback hint "it may have no previous driver" could never appear.
- **Status:** fixed in `3a2fec9`. Unit tests use the raw codes, and
  `wu-probe` checks it on Windows (`6e7538e`; passed on a real PC).

### H3. NVIDIA Studio drivers could never be installed
- **Where:** `crates/catalog/src/nvidia/mod.rs:247-253`.
- **Failure:** `download_blocking` refused any candidate whose `studio` flag
  differed from its own config. The helper's download source is built with
  the default (Game Ready), so every Studio item failed with "the Game
  Ready/Studio setting changed since the scan".
- **Status:** fixed in `878582c`. The re-lookup uses the candidate's own
  channel and requires `driver.studio == studio`. Test:
  `studio_candidate_for_one_of_two_gpus_downloads_through_a_game_ready_source`.

### H4. sdio `verify` checked a catalog and model lines that Windows does not use
- **Where:** `crates/sdio/src/verify.rs:48` and `:66` (new); before the fix
  it used `matcher::pick_catalog` (`crates/sdio/src/matcher/mod.rs:401`) and
  `decor_score` (`:266`).
- **Catalog choice:**
  - `pickcat` (SDIO's rule) falls back to `CatalogFile.NTx86` on x64, and to
    whichever named catalog happens to exist.
  - Windows on x64 uses `.NTamd64`, then `.NT`, then the plain name, and
    never the x86 one.
  - So `verify` could check OSAttr against a catalog Windows ignores.
- **Decorations:**
  - A decoration missing from SDIO's 372-row table counted like an
    undecorated section. `NTarm64.10.0...27000`, a newer build, or a
    server-only product type could all put a model line "on this system".
  - `verify` is the install-time gate, so it must be strict.
- **Status:** fixed in `291402a`:
  - `windows_catalog_field` follows Windows' order, and a named catalog that
    is missing is an error, with no fallback to another one.
  - `decoration_applies` parses `NT[arch][.major[.minor[.product[.suite[.build]]]]]`
    strictly. The matcher keeps SDIO parity.
  - Tests: `catalog_is_chosen_like_windows_on_x64` and
    `decorations_are_read_strictly`.

## Medium

| # | Finding | Where | Failure scenario | Status |
|---|---|---|---|---|
| M1 | Catalog hash check failed open | `crates/catalog/src/mucat/mod.rs:361` | Details dialog without a SHA-256 (layout change or a tampered page): the `.cab` was installed with no hash check, contrary to SOURCES.md | Fixed `878582c`: no published SHA-256 means no install |
| M2 | Decompression bomb through solid 7z blocks | `crates/sdio/src/extract.rs:208`, `crates/catalog/src/extract.rs:340-400` | A small pack or installer declares a 1 TB entry ahead of the driver folder in the same solid block. The caps only counted wanted files, unwanted ones were decoded into a sink with no cancel check, so the helper decoded for hours holding the batch lock | Fixed `ffc8855`: everything decoded is capped (`MAX_DECODED_BYTES`), skipped entries are read in 64 KiB steps with cancel checks |
| M3 | NVIDIA 7z extraction used a counter as the entry index | `crates/catalog/src/extract.rs:360` | sevenz-rust2 does not call back once per entry in order (skipped blocks, empty files last), so after the first skipped block the wrong entry's block was consulted. Blocks holding driver files could be skipped ("installer ended before all driver files were read") | Fixed `ffc8855`: blocks are looked up by entry name |
| M4 | Pack scan panics on non-ASCII file names | `crates/sdio/src/collection.rs:112` | `drivers\café01` (last 3 bytes inside a character) panicked in `&name[len-3..]`. Reported as "cancelled", every scan hit it again | Fixed `291402a` (byte compare); DOS device names refused as pack names. Test |
| M5 | Quadratic `%string%` substitution in wu's INF reader (helper, before the catalog check) | `crates/wu/src/inf.rs:69` | 8 MiB INF: `Provider` of 1.4 M `%a%` plus 1 M `[Strings]` lines gives about 10¹² comparisons, with the helper holding the batch mutex | Fixed `94b9203`: `[Strings]` indexed once, output capped at 32 KiB, source-file dedup by hash set. Test |
| M6 | Super-linear sdio INF indexer (helper, before the signature check) | `crates/sdio/src/inf.rs:367`, `:623` | `find` scanned every section per lookup, and each `%a%%a%…` substitution was kept whole (terabytes for a 16 MB field) | Fixed `0b8d0bc`: section index, 64 KiB per substitution, 64 MiB in total (documented DEVIATION). Real-pack parity tests unchanged. Test |
| M7 | Quadratic index validation | `crates/sdio/src/index.rs:327` | 200 MB unterminated text pool plus millions of records at offset 0: each offset was scanned to the next NUL, and `build_lookup` copied 200 MB per record | Fixed `291402a`: one scan for the last NUL; ids longer than `MAX_DEVICE_ID_LEN` not looked up |
| M8 | Restore point "created" when Windows reused one | `crates/wu/src/privileged.rs:182` | Description is always "Detent driver update", so a second batch within 24 h matched Windows' reused point and reported `Created`. The journal and UI overstated the safety net | Fixed `d1de1c7`: the new point's sequence number must exceed every earlier one (WMI before BEGIN); if that query fails, not Created (`c291489`, X5) |
| M9 | WUA jobs left running on early returns; no search timeout | `crates/wu/src/wua.rs:60`, `:184` | An error from `IsCompleted`/`GetProgress` returned without `RequestAbort`/`CleanUp`, so the next batch got `WU_E_OPERATIONINPROGRESS`. A stuck online search held the helper forever | Fixed `32ccc2a`: drop guard aborts and cleans up; 20 min search deadline, 60 s abort grace. Tested on Windows (search and cancel) |
| M10 | One unreadable WUA entry failed the whole scan | `crates/wu/src/wua.rs:309` | `record(u)?`: one getter failing on one update meant "Windows Update failed" and no other update shown | Fixed `32ccc2a`: skipped; an error only if nothing could be read |
| M11 | Catalog page timeout was 3 h | `crates/catalog/src/net.rs:150` | ureq's `timeout_recv_body` is a total, not a stall timer, and applied to pages too. Two trickling answers held both limiter slots and stalled the catalog scan for hours | Fixed `495c601`: pages 2 min, downloads 3 h (separate agents) |
| M12 | One broken details page took the catalog source down | `crates/catalog/src/mucat/mod.rs:602` | One 404/500 details page marked the source down for every remaining device | Fixed `495c601`: that update is skipped (429/503 and network errors still stop the source) |
| M13 | CI: Windows code of cli/catalog/sdio/sources never linted on Windows; first failure hid the rest | `.github/workflows/ci.yml:41-70` | Windows clippy covered only app/helper/wu, and a lint in the app skipped the build and every Windows test (as on every run since `e0b3f26`) | Fixed `c44ba23`: all crates with Windows-only code linted with `--all-targets`, app in its own step, every check runs after a failure |
| M14 | Release built Windows binaries with no Windows tests | `.github/workflows/release.yml:86` | `checks` runs on Linux, where `cfg(windows)` code (helper, wu, update, cli's helper path) is not compiled. A tag could ship untested Windows code | Fixed `c44ba23`: Windows clippy and `cargo test` before the release build |
| M15 | Windows Update install is not checked against what Windows bound | `crates/wu/src/privileged.rs:61-110` | `install_update` reports success on `orcSucceeded*` whatever is bound afterwards. If Windows keeps a better-ranked driver, the journal says "installed" (package installs do check) | **Not fixed**: needs a helper/journal decision (fail, or "Windows kept X"; a pending reboot means nothing is bound yet). For the lead/helper |
| M16 | Rollback does not check it undoes the journal's change | `crates/wu/src/privileged.rs:115`, `crates/helper/src/server.rs:862` | `DiRollbackDriver` goes back before the *last* change. If Windows Update replaced Detent's driver, "Undo" reinstalls Detent's driver and is journaled as success | **Out of scope → helper**: compare the bound driver with the entry's `after` before rolling back, and fail if nothing changed. wu's doc now says so (`2daf6a9`) |
| M17 | Attested drivers: installed `Whql` vs candidate `Attestation` | `crates/wu/src/parse.rs:268` vs `:526`; `crates/core/src/policy.rs:238` | SetupAPI scores attested drivers as WHQL (installed side), EKUs give `Attestation` (candidate side, trust 2 < 3). A vendor's newer attested driver over its older one is refused as `WeakerSignature` | **Out of scope → core policy**: treat installed `Whql` as at most `Attestation` when the installed one is a third-party OEM INF, or classify both from EKUs. Reordering the EKU checks in wu alone would make this worse |
| M18 | Catalog CAB extraction may be quadratic (cab crate re-decompresses a folder from its start per file) | `crates/catalog/src/extract.rs:178` | One-folder 1.2 GB cab with hundreds of files means tens to hundreds of GB of decompression | **Not fixed** (uncertain): measure with a real NVIDIA/large cab first; the fix is sequential extraction per folder (crate patch) |

Medium, not fixed (and not in the table, because they are parity choices):
- **sdio matcher O(n²) per device** (`crates/sdio/src/matcher/mod.rs:518`,
  SDIO's selection sort plus `is_dup_of` allocating per pair). A hostile
  index with millions of entries for one compatible id is slow, not wrong.
  Recommend a per-device cap on matches (e.g. 10k) as a documented
  DEVIATION. **Not fixed**: kept SDIO parity this round.

## Low

| # | Finding | Where | Status |
|---|---|---|---|
| L1 | CLI undid device by device (one window per device; MCP `undo_last` too) | `crates/cli/src/ops.rs:513`, `crates/cli/src/backend.rs:490` | Fixed `9eea373`: one `HelperClient::rollback_entry(EntryId)`, per-device results mapped back, declined = exit 4, partial = 3, an empty answer is an error. docs/CLI.md updated. Tests |
| L2 | Terminal output kept Unicode bidi controls in device names | `crates/cli/src/human.rs:19` | Fixed `0b2f3f2`: U+202A–202E, U+2066–2069, U+200E/F, U+061C dropped. Test |
| L3 | DOS device-name list incomplete (COM0/LPT0, COM¹²³, CONIN$, CONOUT$, `nul .txt`) | `crates/sdio/src/extract.rs:63` (shared with catalog) | Fixed `ffc8855`. Tests |
| L4 | A wanted 7z entry with data but no block was dropped silently | `crates/sdio/src/extract.rs:294` | Fixed `ffc8855`: every wanted file must be written |
| L5 | Index `inf_pos` overflow in `identifier_score` (`0x100 * inf_pos`) | `crates/sdio/src/index.rs:376` | Fixed `291402a`: positions outside 0..=0xFFFF are corrupt. Test |
| L6 | Index decoder reserved the header's size up front (21-byte file → 256 MiB) | `crates/sdio/src/sdw.rs:79` | Fixed `291402a` |
| L7 | Repeated `[Version]` keys: SDIO takes the last, SetupAPI the first | `crates/sdio/src/verify.rs:238` | Fixed `291402a`: such an INF is refused by verify. Test |
| L8 | Catalog `OSAttr` scan quadratic; compared ANSI with UTF-16 lengths | `crates/sdio/src/catalog.rs:48` | Fixed `2daf6a9`. Test |
| L9 | Resume: a complete-but-unrenamed `.part` gave 416 forever; wrong-offset 206 kept; `TooLarge` left 4 GiB behind; `n + done` overflow | `crates/catalog/src/net.rs:551` | Fixed `ab89b20`: partial dropped and fetched whole once; files removed on `TooLarge`; saturating. Test |
| L10 | Cache temp file per process, not per write (two workers, same key) | `crates/catalog/src/cache.rs:125` | Fixed `ab89b20`: unique name, `create_new` |
| L11 | NVIDIA `Wed Sep 30, 2026` dates (documented) failed to parse; verify then failed with "no release date" | `crates/catalog/src/nvidia/parse.rs:59` | Fixed `ab89b20`. Test |
| L12 | Redirect `Location: /x?u=https://…` taken as absolute (refused) | `crates/catalog/src/net.rs` `resolve_location` | Fixed `495c601`. Test |
| L13 | Refused URLs (server-supplied, up to 8 MB, control characters) put whole into messages | `crates/catalog/src/error.rs` `NotAllowed` | Fixed `495c601`: escaped, 200 characters. Test |
| L14 | SetupAPI install left an orphan `oemNN.inf` when the device was gone | `crates/wu/src/package.rs:366` | Fixed `598a7eb` (device opened first). A later failure (no compatible driver) still leaves the package: **not fixed**, needs "did this call create it" |
| L15 | HRESULT misclassification: 0x8024200C as hash mismatch, 0x80070420 as unavailable | `crates/wu/src/parse.rs` | Fixed `3a2fec9` |
| L16 | wu test left a temp folder on failure | `crates/wu/src/inf.rs` tests | Fixed `94b9203` (drop guard) |
| L17 | CI hygiene: checkout kept the token, no timeouts, release spliced `vars.*` into a script, tag name unchecked in `Pack` | `.github/workflows/ci.yml:27`, `release.yml:130` | Fixed `c44ba23` |
| L18 | Undo can remove the wrong package if Windows reused the `oemNN.inf` number | `crates/wu/src/package.rs:438` | **Out of scope → helper/core**: the journal should carry the original INF name and provider; check them with `driver_store_inf` + `version_info` before `DiUninstallDriverW` |
| L19 | Catalog `provider` (raw page text, no cap, bidi) reaches the app and MCP output | `crates/catalog/src/mucat/mod.rs:399` | **Out of scope → core/app**: `Candidate.provider` is a `String`, not `UntrustedText`. CLI output is cleaned (L2) and listed in `untrusted_fields` |
| L20 | NVIDIA installer EXE is parsed (7z) elevated with no publisher check | `crates/catalog/src/nvidia/mod.rs:274` | **Not fixed**: TLS + host pin only until then; the extracted INF still goes through the catalog-signature check. Recommend `WinVerifyTrust` with an NVIDIA publisher pin before `find_7z` |
| L21 | `signer.rs` matches the WHQL OID anywhere in the `.cat` | `crates/catalog/src/signer.rs:4` | **Not fixed**: the helper discards it and derives the signer itself; candidate display only |
| L22 | sdio `verify::text` is Latin-1, the index is cp1252 (0x80–0x9F) | `crates/sdio/src/verify.rs:167` | **Not fixed**: fails closed (folder names with `–`, `’` don't match) |
| L23 | `SRSetRestorePointW` is linked at load time (no `srclient.dll` on Server SKUs) | `crates/wu/src/privileged.rs:185` | **Not fixed**: Detent targets client Windows; dynamic loading is the documented way |
| L24 | Unverified (marked uncertain by the reviewer): OEM-targeted catalog packages offered to other makers' PCs (`mucat/mod.rs:614`); NVIDIA notebook INFs listing only SUBSYS ids (`package.rs:229`); `IWindowsDriverUpdate4` entries ignored (`wua.rs:262`); `dwVersion = 0` when the build can't be read (`package.rs:239`); NVIDIA `IsDeviceOsBlackListed` ignored; dedupe "same date + provider" | various | **Not fixed**: each needs real data (a notebook package, an OEM catalog hit) before changing behaviour. For the lead |

## Reviewed, no defect found

- **MCP server** (`crates/cli/src/mcp.rs`):
  - Read-only by default. Install and undo tools are not listed without
    `--allow-install`, and calls to them are protocol errors.
  - Annotations are correct, and every result carries `untrusted_fields`.
  - One install or undo at a time; progress only rises.
  - Device names in progress messages are cleaned.
  - The cached `list_updates` result used by `install_updates` is
    re-resolved by the helper, so a stale list can't install anything the
    helper doesn't offer now.
- **CLI exit codes and JSON contract:**
  - Unchanged; `undo` keeps its JSON shape.
  - "Nothing could be undone" from the helper (`ErrorCode::Policy`) maps to
    exit 1.
- **`unsafe` in wu:**
  - Buffer sizing uses the two-call pattern with byte lengths; odd byte
    counts are rejected.
  - `DEVPROP_TYPE` is checked; `HDEVINFO` is freed by a guard.
  - VARIANT, BSTR and CoTaskMem are freed; COM objects are dropped before
    `CoUninitialize`.
- **sdio has no `unsafe`.** Index cross-references are validated before use.
- **Downloads:**
  - Redirects are refused by ureq (`max_redirects(0)`), and every hop is
    checked against the allow-list.
  - HTTPS only; userinfo, ports and IP literals are refused.
  - Size caps hold with lying or chunked lengths.
- **xtask:**
  - Keys are written `0600` with `create_new`; the secret key only comes
    from the environment or a file.
- **scripts:**
  - `fetch-fxc.py` checks SHA-256 against Microsoft's manifest.
  - `urlopen` has no timeout (cosmetic for a developer tool).

## Cross-review: Reviewer B's findings in this scope

Reviewer B (`docs/reviews/round1-b.md`) reported five findings in these
crates. I checked each against the code:

| # | Reviewer B's rating | Finding | Where | Verdict and status |
|---|---|---|---|---|
| X1 | High | The driver signature check never checked revocation, passed a NULL window, and read `CTL_USAGE` without size or null checks | `crates/wu/src/package.rs:176-266` | **Real; I rate it Medium.** Certificates in Windows' Disallowed store fail chain building anyway, and with `WTD_UI_NONE` no UI was shown. Fixed `8ea13e0`: revocation is checked for the whole chain except the root. When Windows can't tell (offline, CRL server down: `0x800B010E`, `0x80092013`, `0x80092012`), the check repeats without revocation, as PnP's own install check does. That happens once per package, so files don't each wait on the network. A revoked certificate (`0x80092010`, `0x800B010C`) fails. `INVALID_HANDLE_VALUE` is passed as the window. `ekus()` checks the size, caps the count to the buffer and skips null pointers. Checked on the real PC (online, non-elevated): 5 WHQL packages pass. NVIDIA, with 198 files, takes 10 s, which is hashing. A vendor-signed Arduino catalog is refused (`0x800B0109`) and a Windows 7/8-era Wacom catalog too (`0x47F`, wrong OS; its message now says so, `5e2cf36`). No revocation errors |
| X2 | High | `source_files` skips `[SourceDisksFiles.ntamd64]` and OS-decorated sections; `package_members` follows links for the INF and catalog | `crates/wu/src/inf.rs:351`, `:405-419` | **Sections: not a bug.** Windows reads only `[SourceDisksFiles]` and `[SourceDisksFiles.<arch>]` (`.amd64` on x64). NT and OS-version decorations apply to Models and DDInstall sections, not to source media. Windows also checks every file it copies against the catalog during install. Reading extra sections would refuse valid packages that list other products' files there. **Links: real.** Fixed `b54b273`: the INF, its catalog and every folder on the way must be plain (no symlink or junction). Unix test |
| X3 | Medium | An INF with no `Provider` passed when the source named one | `crates/catalog/src/package.rs:278-285` | **Real.** Fixed `81c4cd2`. Test. sdio compares Provider exactly and already caught this |
| X4 | Medium | sdio `resolve` checked only the last component for links | `crates/sdio/src/verify.rs:185-204` | **Real** (our extractors write no links, so it only matters if someone else can write to the staging folder). Fixed `8a1d1c6`: each folder on the way must be a real folder. Unix test |
| X5 | Low | `create_restore_point` reported Created when the WMI query failed | `crates/wu/src/privileged.rs:219-231` | **Partly real.** When WMI failed *before* BEGIN, a point reused from earlier that day (same description) counted as Created. Fixed `c291489`: Created only when the point is known to be new. Unknown means Skipped with a reason. If WMI fails only afterwards and the sequence number is new, the point is still Created. The logic moved to `parse::judge_restore_point`, tested on Linux |

Also: Reviewer B's scheduler change (`ffa902d`, display drivers after network)
changed the CLI's golden install order. The goldens were regenerated
(`f143bd1`) after I checked that the only difference is that order.

## For the lead and the other areas

1. **CI is red on Windows because of the app:** clippy `needless_return` at
   `crates/app/src/backend.rs:175` (owned by the UI engineer). With
   `c44ba23` the other Windows checks now run and report despite it.
2. **Helper (reviewer B):** M15 (check the bound driver after a WU install), M16
   (refuse an undo when the bound driver is no longer the journal's `after`),
   L18 (verify the `oemNN.inf` before uninstalling it).
3. **Core policy:** M17 (installed `Whql` vs candidate `Attestation`).
4. **Core/app:** L19 (`Candidate.provider` should be `UntrustedText`).
5. **Uncertain behaviours (L24)** need real hardware or data, not code
   reading.
