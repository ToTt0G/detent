# Round 2 review: wu, sdio, catalog, sources, cli, xtask, scripts, CI

Scope: `crates/wu`, `crates/sdio`, `crates/catalog`, `crates/sources`,
`crates/cli` (CLI and MCP server), `xtask/`, `scripts/` (excluding
`scripts/win-tests/helper*.ps1`), `.github/workflows/`, `docs/CLI.md`,
`docs/BUILDING.md`, `docs/SOURCES.md`. Base: `3dd1eac` (main, 2026-12-21).
Fresh independent review of every file in scope, verification of all round-1
fixes in `docs/reviews/round1-opus.md`, and closure of open round-1 items
**M18**, **L20**, **L22**, **L23**, **L14** plus the catalog attestation
verification follow-up to core policy `36f666b`.

Severity rubric (matching round 1): **high** = elevated install of wrong or
unchecked bytes, or a feature that cannot work; **medium** = a hang, crash,
DoS, or wrong result an attacker or ordinary data can cause, or a check
weaker than documented; **low** = robustness, messages, defence in depth.

## Summary

| Severity | Found | Fixed | Left for the lead | Out of scope |
| --- | ---: | ---: | ---: | ---: |
| High | 1 | 1 | 0 | 0 |
| Medium | 8 | 8 | 0 | 0 |
| Low | 16 | 15 | 1 | 3 |

Commits:

- `363ce32`: harden CI workflows (`ci.yml`, `release.yml`), `fetch-fxc.py`, and Windows test scripts
- `e269fe7`: `wu`: dynamic `SRSetRestorePointW` (L23), orphan `oemNN.inf` cleanup (L14), `verify_exe_signer`, WUA/INF/verify hardening
- `ac8502a`: `sdio`: cp1252 decode (L22), strict `TargetOSVersion` ranking, extraction and index-name hardening
- `9b2486f`: `catalog` and `sources`: sequential CAB extractor (M18), NVIDIA Authenticode publisher pin (L20), 7z block-index rewrite, attestation parity, resume/dedupe/settings hardening
- `a71afcc`: `cli`, `xtask`, `docs/CLI.md`: sanitize all JSON/MCP `untrusted_fields`, reject mixed `InstallArgs`, helper exit code and journal cap, `xtask` hardening

## Findings

### High

**H1. Catalog verification refused attestation-signed packages (follow-up to round-1 M17 / core `36f666b`).** Fixed in `9b2486f`.
- **Where:** `crates/catalog/src/package.rs:321-334`, `crates/catalog/src/signer.rs:11-15`, `docs/SOURCES.md:116-127`.
- **Failure scenario:** The Microsoft Update Catalog does not distinguish WHQL-signed from Microsoft attestation-signed packages on its web pages, so `mucat` scans them as `SignerClass::Whql`. Even after core policy (`36f666b`) treated WHQL and attestation as equal against the installed driver, `package::verify_dir` compared raw `signer.trust() < expect.signer.trust()` and rejected every attestation-signed catalog package before policy or the helper ran.
- **Fix:** Added `windows_trust()` in `crates/catalog/src/package.rs` matching `detent_core::policy::rank` (`Attestation` ties `Whql`, both outrank `Authenticode`/`Unsigned`/`Unknown`). Attestation-signed catalogs are now accepted and classified honestly (`VerifiedDriver { signer: SignerClass::Attestation }`), while catalogs carrying neither Microsoft driver EKU (`Unknown`) are still refused. Updated `signer.rs`, `docs/SOURCES.md`, and unit tests (`package::tests::rejects_lies`).

### Medium

**M1. Quadratic `O(N²)` CAB extraction and panic on out-of-bounds file offset (round-1 M18).** Fixed in `9b2486f`.
- **Where:** `crates/catalog/src/extract.rs:161-168`, new `crates/catalog/src/cab_extract.rs`.
- **Failure scenario:** `cab-0.6.0::Cabinet::read_file(name)` creates a fresh `FolderReader` and re-decompresses from block 0 for every file in a folder (`O(N * S)`). On a large single-folder Microsoft Update Catalog driver CAB with hundreds of files, this decompresses tens to hundreds of gigabytes. Measured on single-folder MSZIP CABs (32 KiB/file, debug build, this server):
  - 50 files (1.6 MiB uncompressed): `0.203 s`
  - 100 files (3.2 MiB uncompressed): `0.640 s` (3.15×)
  - 200 files (6.4 MiB uncompressed): `2.530 s` (**3.95×** for 2× files — quadratic `O(N²)`)
  Additionally, `cab-0.6.0/src/folder.rs:142` panics (`index out of bounds`) when a crafted CAB's `uncompressed_offset` exceeds the folder's decoded blocks, and `Decompressor::Uncompressed` skipped checking `compressed_size == uncompressed_size`.
- **Fix:** Implemented a sequential per-folder CAB extractor in `crates/catalog/src/cab_extract.rs` using `flate2` (`rust_backend`) and `lzxd` (both already in `Cargo.lock`), supporting uncompressed, MSZIP (32 KiB sliding dictionary carryover, reserving `expected + 1` to catch oversized deflate blocks), and LZX (`KB32..=MB32`, guarding `expected <= lzxd::MAX_CHUNK_SIZE` to avoid an internal `lzxd` slice panic). Verifies CAB block checksums, rejects multi-volume, overlapping, duplicate case-insensitive, unsafe, and out-of-bounds entries, and enforces `MAX_EXTRACT_FILES`, `MAX_EXTRACT_BYTES`, `MAX_DECODED_BYTES`, and per-block cancellation. Moved `cab` to `[dev-dependencies]`.
- **Measured after fix** (exact same CABs): 50 files `0.013 s` (**15.6× faster**), 100 files `0.035 s` (**18.3× faster**), 200 files `0.052 s` (**48.7× faster**, linear `O(N)` scaling). Regression tests cover multi-block MSZIP carryover, LZX, out-of-bounds offsets, and overlapping files.

**M2. NVIDIA installer EXE parsed (7z) in elevated helper without Authenticode publisher verification (round-1 L20, raised to Medium).** Fixed in `e269fe7` and `9b2486f`.
- **Where:** `crates/wu/src/package.rs:471-544`, `crates/wu/src/helper.rs:257-263`, `crates/catalog/src/nvidia/mod.rs:130-152, 315-338`, `docs/SOURCES.md:160-170`.
- **Failure scenario:** Because NVIDIA publishes no SHA-256 hash for its ~900 MB installer EXE, the elevated helper fed raw downloaded bytes directly into `find_7z` and the 7z decoder without verifying who signed the executable. A compromised CDN node or trusted-CA MitM could expose the elevated archive parser to arbitrary crafted input.
- **Fix:** Added `detent_wu::helper::verify_exe_signer` (`WinVerifyTrust` `WINTRUST_ACTION_GENERIC_VERIFY_V2`, whole-chain revocation excluding root, `INVALID_HANDLE_VALUE` no-UI) and an `ExeVerifier` trait seam on `NvidiaSource` (`with_net_and_verifier`). Before `extract_sfx_folder` opens the file, `download_blocking` verifies the Authenticode signature and pins `subject_cn == "NVIDIA Corporation" && subject_o == "NVIDIA Corporation"`, deleting the downloaded `.exe` on any failure. Tests verify valid pins, mismatched CN/O, and rejection before 7z parsing.

**M3. NVIDIA SFX 7z duplicate-name decompression-bomb bypass, streamless-entry double-visit, and `OffsetReader::seek` overflow (regression in round-1 M2/M3).** Fixed in `9b2486f`.
- **Where:** `crates/catalog/src/extract.rs:180-395`.
- **Failure scenario:** Round-1 M3 tracked needed blocks in `needed_by_name` keyed by filename (`*m.entry(name) |= needed`). A crafted 7z containing `"junk"` in block 0 (unneeded, 1 TB bomb — excluded from the upfront `decoded` sum) and `"junk"` in block 1 (needed, 0 bytes) marked `"junk"` needed, causing `ArchiveReader::for_each_entries_with_decision` to decode the entire 1 TB block 0 with no runtime byte limit. Separately, `sevenz_rust2::ArchiveReader::for_each_entries_with_decision` visits streamless (0-byte) entries inside solid blocks twice (causing `AlreadyExists` failure if `Display.Driver` contains an empty file), encrypted entries were not rejected, and `OffsetReader::seek` computed `self.base + n` without overflow checks.
- **Fix:** Switched `extract_sfx_folder` to `Archive::read_with_memory_limit` + `BlockDecoder::new` keyed by exact archive file index (matching `crates/sdio/src/extract.rs`), added runtime `actual_decoded <= MAX_DECODED_BYTES` enforcement on both skipped and extracted streams (and in `crates/sdio/src/extract.rs`), rejected encrypted and duplicate case-insensitive entries, and used `checked_add` in `OffsetReader::seek`. Tests cover duplicate names across blocks, empty files in `Display.Driver`, and seek overflow.

**M4. WUA `Downloader` had no abort grace timeout and accepted new requests during abort.** Fixed in `e269fe7`.
- **Where:** `crates/wu/src/wua.rs:608-690`.
- **Failure scenario:** Unlike `search()` (fixed in round-1 M9), `download()` waited forever after `RequestAbort()` if WUA ignored the abort, permanently deadlocking the singleton `Downloader` worker thread. Requests arriving while `aborted.is_some()` could attach to the aborting job instead of being queued in `later`, and a `RequestAbort()` error on a concurrently finishing job could mask cancellation or search timeout.
- **Fix:** Applied `ABORT_GRACE` (60 s) to `download()`, routed requests arriving while `aborted.is_some()` into `later`, and ignored `RequestAbort()` errors in `search()` and `download()`.

**M5. `wu::inf::source_files` failed open past `MAX_SOURCE_FILES` and `plain_file` / `safe_components` hardening gaps.** Fixed in `e269fe7`.
- **Where:** `crates/wu/src/inf.rs:363-475`.
- **Failure scenario:** At `MAX_SOURCE_FILES` (20,000), `source_files()` broke out of the loop and returned `Ok(out)`, silently skipping catalog hash verification for any files listed past the cap. Additionally, `safe_components` allowed DOS device names (`NUL`/`CON`), wildcards, and control characters; `[SourceDisksNames]` disk IDs were matched case-sensitively; `plain_file` treated non-`NotFound` I/O errors as "file absent" and did not explicitly reject Windows `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`); and `Inf::substitute` kept unmatched trailing `%` spans.
- **Fix:** Made `source_files` return `Err` when exceeding `MAX_SOURCE_FILES`, rejected DOS device names/wildcards/control chars/trailing dots in `safe_components`, lowercased disk IDs, distinguished `NotFound` from other errors and rejected `FILE_ATTRIBUTE_REPARSE_POINT` in `plain_file`/`package_members`, and added unit tests.

**M6. `wu::package::verify_member` overwrote real SHA-256 catalog errors with SHA-1 `TRUST_E_NOSIGNATURE` (refinement of round-1 X1).** Fixed in `e269fe7`.
- **Where:** `crates/wu/src/package.rs:210-335`.
- **Failure scenario:** When a package member hashed into the catalog under SHA-256 but `WinVerifyTrust` failed with a real signature/OS error (`0x47F` wrong OS, `0x800B0109` untrusted root), the loop fell through to `SHA1`, which failed with `0x800B0100` ("not a member") and overwrote `last`, obscuring the real failure. Also `verify_signature` reopened `CatAdmin` handles per member file, did not rewind the file handle before hashing, and `ekus()` did not cap its allocation or verify that `rgpszUsageIdentifier` pointed inside `buf`.
- **Fix:** Restricted SHA-1 fallback to `NOT_A_MEMBER` (`0x800B0100 | 0x80092004 | 0x800B0003`), hoisted `CatAdmin::new` out of the member loop, rewound `file` (`SeekFrom::Start(0)`) before hashing, and capped `ekus()` at 64 KiB with a `buf_start..=buf_end` pointer check.

**M7. `sdio::verify` accepted negative TargetOSVersion fields and misranked unlisted/26100 Windows builds (refinement of round-1 H4).** Fixed in `ac8502a`.
- **Where:** `crates/sdio/src/verify.rs:58-165, 345-365`.
- **Failure scenario:** `decoration_applies` parsed fields as signed `i64`, accepting negative values like `NTamd64.-1` or `NTamd64.10.0...-5` as `<= target`. In addition, `verify_package` ranked applicable decorations using SDIO's frozen 372-row table, where unlisted future builds (e.g. `NTamd64.10.0...26150`) fell back to score `1` (losing to `NTamd64.10.0` at `164`) and build `26100` tied `22000` at `165` — letting `verify_package` accept model lines from a section Windows SetupAPI ignores.
- **Fix:** Parsed TargetOSVersion numbers as unsigned `u32` rejecting `+`/`-`, replaced table scoring in `verify_package` with exact Windows specificity ranking `(arch, major, minor, build, has_product)`, and rejected Windows `FILE_ATTRIBUTE_REPARSE_POINT` in `resolve()`. Added unit tests.

**M8. CLI and MCP JSON `untrusted_fields` were not sanitized as documented.** Fixed in `a71afcc`.
- **Where:** `crates/cli/src/views.rs:36-70`, `crates/cli/src/ops.rs`, `crates/cli/src/mcp.rs:95-99`.
- **Failure scenario:** `docs/CLI.md:166` guarantees every field listed in `untrusted_fields` is stripped of control and bidi characters and capped at 256 characters. In practice only `UntrustedText` fields were sanitized (and missed `U+061C`), while `DriverJson.provider`, `UpdateJson.provider`, `WarningJson.message`, `RestorePointJson.reason`, `HistoryItemJson.message`, `ResultItemJson.message`, `UndoItemJson.message`, `InstallEventJson::{Item.message, Refused.reason}`, and `ErrorData.message` passed raw third-party strings into JSON and MCP responses.
- **Fix:** Added `views::sanitize_untrusted` (strips control chars plus `U+061C`, `U+200B..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`, `U+FEFF`, capped at 256 scalar values), enforced on construction (`From` impls, `ops.rs`, MCP progress messages) and universally via `Document::sanitize(&mut self)` inside `Envelope::new`. All golden files and schemas remain unchanged; unit tests verify sanitization across document kinds.

### Low, fixed

| # | Finding | Where | Status |
| --- | --- | --- | --- |
| L1 | `SRSetRestorePointW` statically linked (`srclient.dll` absent on Server SKUs) and `WBEM_INFINITE` WMI query had no timeout (round-1 L23) | `crates/wu/src/privileged.rs:166-225, 340` | Fixed `e269fe7`: dynamic `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` + RAII `FreeLibrary` guard + `GetProcAddress`; 15 s `WMI_ROW_TIMEOUT_MS` checking `WBEM_S_TIMEDOUT` |
| L2 | Orphan `oemNN.inf` left in driver store when SetupAPI install fails after `SetupCopyOEMInfW` (round-1 L14) | `crates/wu/src/package.rs:550-630` | Fixed `e269fe7`: snapshot `%windir%\INF\oem*.inf` before staging; on failure, call `SetupUninstallOEMInfW(&wide, 0, None)` (no `SUOI_FORCEDELETE`) only if this call created the INF |
| L3 | `sdio::verify::text` and `catalog::package::text` decoded Latin-1 instead of cp1252 (`0x80–0x9F`) (round-1 L22) | `crates/sdio/src/verify.rs:209`, `crates/sdio/src/inf.rs:119`, `crates/catalog/src/package.rs:106` | Fixed `ac8502a` and `9b2486f`: shared `CP1252_HIGH` via `detent_sdio::verify::decode_cp1252`. Round-trip test added |
| L4 | `setupapi_hresult` bitmask `0xE000_0000` misclassified C++/CLR exceptions (`0xE06D7363`) as SetupAPI `0x800F_xxxx` (round-1 H2 nit) | `crates/wu/src/parse.rs:298` | Fixed `e269fe7`: tightened mask to `hr & 0xFFFF_0000 == 0xE000_0000`. Test added |
| L5 | `inventory::verify_inf` trusted `SignerScore` when `SetupVerifyInfFileW` failed; `system::windows_facts` `8 + declared` could wrap on 32-bit | `crates/wu/src/inventory.rs`, `crates/wu/src/system.rs:163` | Fixed `e269fe7`: refused scores `< AUTHENTICODE` when `!ok.as_bool()`; used `8usize.saturating_add(declared)` |
| L6 | `sdio`: `Parser::substitute` copied full string before truncating; `pub fn index_file_name` panicked on non-ASCII non-`.7z`; `load_pack` used `is_file()` (followed symlinks); `matcher::sort` re-checked already-marked `dup` entries; `extract` lacked runtime `actual_decoded` cap | `crates/sdio/src/{inf.rs, collection.rs, extract.rs, matcher/mod.rs}` | Fixed `ac8502a`: slice to remaining `MAX_SUBSTITUTED` room; check `is_7z` before slicing; use `symlink_metadata` + `FILE_ATTRIBUTE_REPARSE_POINT` in `load_pack`; skip `m[i].dup`/`m[j].dup`; enforce runtime `actual_decoded <= MAX_DECODED_BYTES`. Tests added |
| L7 | `catalog::net`: weak ETags (`W/`) accepted for `If-Range`; `206` did not check `resp.etag == old_tag`; `200` opened `.part` with `File::create` (follows symlinks); `AllowList::check` accepted control/whitespace and empty DNS labels (`..`); `resolve_location` dropped `/` when base had no path | `crates/catalog/src/net.rs:215-320, 545-595` | Fixed `9b2486f`: strong-ETag check, `206` ETag match check, remove + `create_new(true)` on `200`, stricter `AllowList::check`, fixed `resolve_location`. Tests added |
| L8 | `catalog::dedupe::same_driver` did not compare `is_extension()`, allowing a WU function driver to drop an extension driver (or vice versa) | `crates/catalog/src/dedupe.rs:33` | Fixed `9b2486f`: require `a.is_extension() == b.is_extension()`. Test added |
| L9 | `catalog::package::find_infs` did not check Windows `FILE_ATTRIBUTE_REPARSE_POINT` | `crates/catalog/src/package.rs:110-150` | Fixed `9b2486f`: use `symlink_metadata` and skip symlinks / reparse points |
| L10 | `sources::Settings::load` had no size cap; `Settings::save` used fixed `settings.json.tmp` | `crates/sources/src/settings.rs` | Fixed `9b2486f`: cap load at 1 MiB; save via unique temp file with `create_new(true)`. Test added |
| L11 | `cli`: `helper_error` mapped `ClientError::Connection(_)` to exit 1 instead of 6 (`Unavailable`); `helper_journal` had no size cap; `SystemBackend::settings` printed unsanitized `LoadProblem` to stderr | `crates/cli/src/backend.rs:465, 558, 624` | Fixed `a71afcc`: map `Connection` to `Exit::Unavailable`, cap journal read at 64 MiB, sanitize stderr warning with `human::clean` |
| L12 | `cli`/`mcp`: `InstallArgs` silently ignored `skip`/`categories`/`all` when `ids` was set (unlike clap CLI); MCP descriptions named only Windows Update; `docs/CLI.md` listed stale install order | `crates/cli/src/{ops.rs, mcp.rs}`, `crates/cli/tests/mcp.rs`, `docs/CLI.md` | Fixed `a71afcc`: reject combining `ids` with `all`/`categories`/`skip` in `ops::plan` (tested in `tests/mcp.rs`); updated MCP text and `docs/CLI.md` install order |
| L13 | `xtask`: `refresh_feed` did not reject `:` or control chars in asset filenames; `keys::home` ignored `USERPROFILE` and fell back to empty `PathBuf` (writing dev key into CWD) | `xtask/src/{dist.rs:237, keys.rs:41}` | Fixed `a71afcc`: reject `:`/control/empty names; check `HOME` then `USERPROFILE` and return `Err` if neither is set |
| L14 | CI workflows: Windows clippy omitted `detent-core`, `detent-winres`, `xtask`; `release.yml` lacked `timeout-minutes` on `signpath`/`publish` and used unquoted `$notes ${VPK_AZURE_ARGS:-}` word-splitting (round-1 L17 refinement) | `.github/workflows/{ci.yml, release.yml}` | Fixed `363ce32` |
| L15 | Scripts: `fetch-fxc.py` lacked HTTPS enforcement and `urlopen` timeout; `cli-helper.ps1` expected per-device undo windows after L1; `wu.ps1` timed PowerShell pipeline instead of probe's own `elapsed_ms`; `first-real-install.ps1` read oldest history entry (`-Last 1` instead of `-First 1`) | `scripts/fetch-fxc.py`, `scripts/win-tests/{cli-helper, wu, first-real-install}.ps1` | Fixed `363ce32` |

### Low, not fixed (for the lead)

| # | Finding | Where | Notes |
| --- | --- | --- | --- |
| L16 | `mucat` parses `det.driver_class` but never sets `class_guid = Some(EXTENSION_CLASS_GUID)` for catalog extension updates | `crates/catalog/src/mucat/mod.rs:607` | Safe/fail-closed (the helper refuses if the INF's `ClassGuid` disagrees with the candidate), so extension drivers from the catalog cannot currently be offered as extensions. Needs real catalog extension fixture data before enabling |

Round-1 L24 items (OEM-targeted catalog packages, NVIDIA notebook SUBSYS-only INFs, `IWindowsDriverUpdate4`, `dwVersion = 0`, NVIDIA `IsDeviceOsBlackListed`, dedupe same-date+provider) also remain for real hardware/data verification, as noted in round 1.

## Round-1 fixes re-checked

Every fix from `docs/reviews/round1-opus.md` in these crates was audited directly against the current source:

| Round-1 ID | Verdict |
| --- | --- |
| H1 (`device_suffix` staging isolation) | **Holds.** Only lowercase hex `<= 16` chars passes; `mucat`, `nvidia`, and `sdio` all check token ownership on verify. |
| H2 (`setupapi_hresult`) | **Holds, refined (L4).** Bitmask tightened from `0xE000_0000` to `0xFFFF_0000 == 0xE000_0000`. |
| H3 (NVIDIA Studio re-resolution) | **Holds.** `download_blocking` queries the candidate's own channel and checks `driver.studio == studio`. |
| H4 (`sdio::verify` catalog choice and strict decorations) | **Holds for catalog choice; refined for decorations (M7).** Unsigned parsing + Windows TargetOSVersion tuple ranking now handles unlisted builds and `26100 > 22000`. |
| M1 (catalog SHA-256 required) | **Holds.** Missing SHA-256 removes `.cab` and fails closed. |
| M2 & M3 (solid 7z bomb cap & NVIDIA block lookup) | **Holds in `sdio` (added runtime byte cap in L6); bypassed in `catalog` via duplicate entry names and empty-file double-visit — fixed in M3.** |
| M4 (`is_7z` non-ASCII + DOS device pack names) | **Holds.** Also fixed public `index_file_name` UTF-8 slicing panic (L6). |
| M5 (`wu::inf` indexed `[Strings]`, cap) | **Holds.** Tightened `MAX_SOURCE_FILES` to fail closed (M5). |
| M6 (`sdio::inf` section index, substitution caps) | **Holds.** Sliced per-expansion copy to remaining room before extending (L6). |
| M7 (`sdio::index` validation + `MAX_DEVICE_ID_LEN`) | **Holds.** Single tail-NUL scan, bounded lookup keys. |
| M8 & X5 (restore point `judge_restore_point`) | **Holds.** Unknown/WMI-error before BEGIN reports `Skipped`, never `Created`. |
| M9 & M10 (WUA drop guard, search timeout, skip unreadable entry) | **Holds for `search()`; `download()` lacked abort grace and abort-in-progress guard — fixed in M4.** |
| M11 & M12 (catalog page timeout, single bad details page) | **Holds.** Separate 2 min page / 3 h download `ureq` agents; 404/500 details skip that update while 429/503/network stop the scan. |
| M13 & M14 (CI Windows clippy coverage & release tests) | **Holds, refined (L14).** Added `detent-core`, `detent-winres`, `xtask` to Windows clippy. |
| L1–L17 | **Hold**, with refinements to L17 (`release.yml` timeouts/quoting, L14) and `net.rs` resume hardening (L7), and closure of open items L14, L20, L22, L23, M18. |
| X1 (`WinVerifyTrust` revocation, `INVALID_HANDLE_VALUE`, `ekus`) | **Holds, refined (M6).** Restricted SHA-1 fallback to `NOT_A_MEMBER`, hoisted `CatAdmin`, rewound file handle, bounded `ekus()` buffer and pointer range. |
| X2 (`wu::inf` link checks) | **Holds, refined (M5).** Added explicit Windows `FILE_ATTRIBUTE_REPARSE_POINT` check and distinguished `NotFound` from other errors. |
| X3 (`catalog::package` missing `Provider` rejected) | **Holds.** |
| X4 (`sdio::verify::resolve` intermediate folder link check) | **Holds, refined (M7).** Added explicit Windows `FILE_ATTRIBUTE_REPARSE_POINT` check. |

## Verification

All checks ran locally in an isolated `CARGO_TARGET_DIR` (subsequently deleted):

- `cargo fmt -p detent-wu -p detent-sdio -p detent-catalog -p detent-sources -p detent-cli -p xtask -- --check`: **pass**.
- `cargo test -p detent-wu -p detent-sdio -p detent-catalog -p detent-sources -p detent-cli -p xtask --locked` (including `detent-sdio --test real_packs`, `detent-cli --test golden`, `detent-cli --test mcp`, and `detent-catalog --test parse_fixtures`): **pass** (all tests green).
- `cargo clippy -p detent-wu -p detent-sdio -p detent-catalog -p detent-sources -p detent-cli -p xtask --all-targets --locked -- -D warnings`: **pass** (zero warnings).
- `XWIN_ACCEPT_LICENSE=1 cargo xwin clippy -p detent-wu -p detent-cli -p detent-catalog -p detent-sources -p detent-sdio -p xtask --target x86_64-pc-windows-msvc --locked -- -D warnings`: **pass** (zero warnings).
- `cargo deny check`: **pass**.

## CI status and out-of-scope items for the lead

1. **CI is currently red for two out-of-scope reasons** (observed on `ToTt0G/detent` runs `50740120906`, `50747472000`, and `50749141092`):
   - **Linux `cargo fmt --all --check`** fails on four files outside this scope touched by other round-2 commits: `crates/core/src/policy.rs`, `crates/helper/src/checked.rs`, `crates/helper/src/server.rs`, and `crates/update/src/apply.rs`. (Linux clippy, test, and `cargo deny` all pass.)
   - **Windows `Clippy (app)`** fails on `needless_return` at `crates/app/src/backend.rs:175-177` (owned by the UI engineer). All non-app Windows clippy checks pass.
2. **`crates/core/src/device.rs:316` (`UntrustedText::new`, out of scope):** strips `U+200B..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`, and `U+FEFF`, but omits `U+061C` (Arabic Letter Mark), which `crates/cli/src/human.rs` and `crates/cli/src/views.rs` now strip. Worth adding to `UntrustedText::new` for consistency with `crates/app`.
3. **Windows live-PC verification of new Windows-only code paths:** the dynamic `SRSetRestorePointW` loader (L1), orphan `oemNN.inf` cleanup on post-stage SetupAPI failure (L2), and NVIDIA EXE `WinVerifyTrust` publisher check (M2) compile cleanly under `cargo xwin clippy --target x86_64-pc-windows-msvc -- -D warnings`, and should be exercised on the Windows test PC when available (e.g. via `wu.ps1` and a real NVIDIA installer `.exe` check).
