# Detent threat model (first draft)

*Status: draft, written before the helper code as PLAN §3 requires. Every new
helper request, file location or elevation path updates this document in the
same change.*

## 1. What we protect

1. **The PC's ability to boot and work.** A bad driver can blue-screen it,
   drop its network, or (firmware) brick it.
2. **The kernel.** Installing a driver means running code in ring 0. A signed
   but vulnerable old driver is a well-known privilege-escalation tool (BYOVD).
3. **The user's consent.** Drivers change only when the person at the PC
   clicks. That's a product promise, not just a security property.
4. **The update channel** for Detent itself (it ships an elevation path).

## 2. The boundary that matters

**UAC is not a security boundary** (Microsoft's own position): a process
running as an administrator account with a filtered token can often get
elevated without a prompt. **Standard user → administrator is a boundary**,
and so is "another account on this PC → this user".

So we design for:

| Scenario | In scope? |
|---|---|
| Malware running as a **standard user** tries to use `detent-helper.exe` to install, remove or roll back drivers | **Yes**: this must fail. |
| Malware running as the **same user, on an admin account (UAC, filtered token)** | Partly. It can already elevate on its own in many setups, so we can't stop it from installing drivers by other means. We still refuse to *help*: the helper requires its own confirmation for every install, and accepts no paths, hashes or commands. |
| Malware already running **elevated / as SYSTEM** | No. It can install drivers itself. |
| A **remote** attacker (network, update feed, driver source) | **Yes**: feed authenticity, source verification, blocklist. |
| An **AI agent** driving `detent mcp` / `detent install` on the user's behalf | **Yes**: an agent must not be able to approve its own installs. |

Same-user malware on a standard account is the main adversary for the helper
design.

## 3. Components and trust

```
 user's session (unelevated, untrusted)         elevated (trusted)
 ┌──────────────────────────┐   named pipe   ┌─────────────────────────┐
 │ detent-app.exe / detent  │ ─────────────► │ detent-helper.exe       │
 │ (UI, CLI, MCP)           │  detent-ipc    │ policy, staging, WUA,   │
 └──────────────────────────┘                │ install, journal        │
                                             └─────────────────────────┘
```

- The app and CLI are **untrusted clients**. Anything they say is a request,
  never a fact.
- The helper is the **only** elevated code. It lives in Program Files
  (per-machine install), never in a user-writable folder.

## 4. Threats and mitigations

### T1. Confused deputy: the helper installs what a caller chose

*Attack:* a user-level process connects to the pipe and asks the helper to
install its own malicious or vulnerable driver.

*Mitigations:*
- **Short request list** (`detent-ipc`): install Windows Update item *by
  UpdateID* (the helper searches WUA again itself), install pack driver *by
  manifest id* (from a manifest the helper fetched and verified itself), roll
  back a device, create a restore point, status, subscribe, cancel. **No paths
  and no command lines** are accepted. The only hashes a request carries
  name a bundle (a depot's, or one Detent prepared from a vendor in the
  intake folder; see *Local upstreams*); a hash only ever narrows what the
  helper accepts, and the driver is still checked like any other. Ids are validated on
  deserialization; unknown fields are rejected; frames are capped at 1 MiB.
- **The helper re-evaluates policy** (`detent_core::policy`) for every item:
  tier rules, ranking, blocklists. The UI's verdict is never trusted.
- **The helper's own confirmation window** lists the exact drivers (device,
  old → new version, source) before any install. It is drawn by the elevated
  process, on the secure path a non-elevated process cannot drive (UIPI blocks
  synthetic input to a higher-integrity window). An agent or script cannot click it.
- **Pipe ACL**: the pipe is created per session and admits only the
  interactive user's SID for that session (and SYSTEM/Administrators), with
  `PIPE_REJECT_REMOTE_CLIENTS`. The helper checks the client's session id and
  token on connect. When a standard user's session is elevated with an admin's
  credentials, or under Administrator Protection, the helper runs as a different
  account: it must derive "the user" from the pipe client and the session, not
  from its own token or profile paths.

### T2. Swapping files between verification and install (TOCTOU)

- Files are **copied into an admin-only staging folder**
  (`%ProgramData%\Detent\staging`, ACL: SYSTEM + Administrators full, no one
  else), **then verified there**, then installed from there. Nothing is
  installed from a user-writable path.
- `%ProgramData%\Detent` is created by the installer with an explicit,
  non-inherited ACL (by default `%ProgramData%` lets users create files).
- WUA downloads go to Windows' own protected cache.

### T3. Old, signed, vulnerable drivers (BYOVD) and poisoned indexes

- The helper checks **Microsoft's vulnerable driver blocklist** against the
  files of every staged package (Authenticode hash, file name and version,
  signer) and **Detent's own signed blocklist** against every candidate. It
  fetches and verifies both itself; see docs/BLOCKLIST.md. Detent's list
  needs a minisign signature by a compiled-in key (held outside GitHub), a
  serial that never goes down and an expiry date. **No key is compiled in
  yet, so Detent's own list is off.** Windows Update installs go through
  Windows' own agent: Detent's list applies to them, Microsoft's can't be
  checked against their files (Windows enforces its own copy at load time
  when the blocklist is on).
- Driver-pack indexes are **untrusted**: after staging, the helper re-reads
  version, date, provider and hardware ids from the real INF and its catalog,
  and verifies the catalog signature. A poisoned index can't present an old
  driver as new.
- Policy never offers an older-dated driver. Among candidates it ranks WHQL
  above attestation; against the installed driver the two tie, as Windows
  ranks them (SetupAPI scores an installed attested driver as WHQL).

### T4. Loading code from user-writable places

- Per-machine install in Program Files (Velopack MSI `PerMachine`). The helper
  is started only from there.
- No DLLs loaded from the application directory beyond our own; set
  `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` early in the helper.
- The helper verifies its own Authenticode signature at start (publisher pinned).

### T5. Malicious Detent update

- App updates are applied only after **our own checks**, by one
  rule in `crates/update/src/policy.rs`, used by the app and the helper:
  - **With a feed key compiled in** (`crates/update/keys/release.pub`): a
    minisign signature over the release feed from that key (kept offline,
    never on GitHub), the package's size and SHA-256 from that signed feed,
    and a feed never older than one already seen (anti-rollback).
  - **With none ("GitHub trust", today's builds):** the update must be a
    published (not draft) release of `ToTt0G/detent`, as GitHub's API
    reports it over HTTPS from pinned hosts, and the package's size and
    SHA-256 must match both the release's own `releases.win.json` and the
    `digest` GitHub's API reports for the file (GitHub computes it on
    upload). A missing digest refuses the update.
  - In both cases: strictly newer than the installed version, and, **once a
    publisher is pinned**, its Authenticode identity on every executable in
    the package (pinned by identity, not by certificate, since Artifact
    Signing certificates rotate every few days).
- **Today the GitHub account that publishes Detent's releases is the trust
  anchor** (the maintainer's decision for now). Whoever controls that
  account, or a token that can publish releases on the repository, can ship
  code that the helper runs as administrator on every PC that updates, the
  next time its person clicks "Update". The account must use two-factor
  sign-in (a security key or an authenticator app, not SMS), hold no
  long-lived tokens with release rights, and the release workflow's
  `contents: write` token lives only for one run. What a feed key would add:
  a stolen account or a compromised workflow alone could then no longer
  ship an update, because the key never touches GitHub; an attacker would
  need the offline key too. What a code-signing certificate would add on
  top: a second, independently held key, and Windows' own reputation
  checks. Either can be added later without changing anything else
  (RELEASING.md).
- GitHub trust in the elevated helper: it **never takes the app's word**.
  From the app it takes only a version and the path of the downloaded
  package; it asks GitHub's API for that release itself, downloads its
  feed itself, checks both against each other and against its own copy of
  the package in an admin-only folder, and requires a version strictly
  newer than the one installed in Program Files. Its HTTPS can't be
  steered by an unelevated user: **no proxy** (the environment's
  `HTTPS_PROXY`, which a user sets in `HKCU\Environment` and an elevated
  process inherits, is ignored) and **Mozilla's root certificates compiled
  in**, never the user's own root store (Windows' default chain engine also
  trusts `CurrentUser\Root`, which the user can extend). Every request and
  redirect hop goes to pinned GitHub hosts only, with size caps and
  timeouts. Offline, or a GitHub error: the helper refuses with one plain
  sentence and nothing changes; the app waits for that verdict and stays
  open. The helper's blocklist downloads use the same hardened HTTPS, with
  their own pinned hosts.
- Which release is newest comes from GitHub's public release list. With a
  feed key it is only a hint (the signed feed decides); with GitHub trust it
  is GitHub's word, checked again by the helper. A forged list can at worst
  hide a release for a while.
- The elevated helper copies the files the app names into a fresh folder
  below `%ProgramData%\Detent\update` (administrators only, made by the
  helper itself, never a folder or link that was there before under another
  owner) and checks the copies, so it never hands an unverified copy of an
  admin-only file to a standard user. The file the app downloaded is never
  opened again.
- **The helper replaces the files itself** (`crates/update/src/apply.rs`).
  Velopack's `Update.exe` is never run: it can lose the installed app when a
  file is in use, and elevated it writes a log and shortcuts in folders the
  user controls. The verified package is unpacked (no links, no `..`, no
  absolute or odd names, size limits, only the known layout) into
  `<install>\update-swap`, where files inherit exactly the permissions the
  MSI's files have; owner, permissions and version are checked before
  anything is replaced. The one thing it writes that everyone can read is
  `%ProgramData%\Detent\update-error.txt`, in a folder only administrators
  can write.
- **An update can't leave Detent broken.** Files are replaced one at a time,
  each in one step, and `detent-app.exe` last, so every program is there,
  old or new, whenever the power goes. A journal, written first, lets the
  next start of the elevated helper put the old files back (or finish, if
  all were new). A file that can't be replaced, or a new version that
  doesn't start, means the old version comes back. The one gap: putting
  back a program that is itself running takes two renames, and losing power
  between those (a second power cut, during the repair of the first) leaves
  that program missing until Detent is installed again.
- An update and a driver install never overlap: the update holds the
  PC-wide batch lock from before its checks until the new version is
  confirmed, and refuses if someone has it. Only then does it stop Detent's
  own programs (by their path in the install folder).
- The update test in CI (RELEASING.md) offers its own releases through a
  build feature, `update-test`. It can't be in a release: it doesn't compile
  without debug assertions, and the release workflow refuses binaries that
  contain its marker.
- CI: pinned action SHAs, `cargo-deny`, provenance attestations, protected
  release environment, OIDC signing with no stored secrets.
- Release binaries are built from a clean checkout **without a build
  cache**. The checks are not repeated at release time: the release
  workflow requires a successful CI run of a push of the tagged commit to
  `main` (read with an `actions: read` token only). **Trade-off:** that CI
  run shares a build cache across runs, so a poisoned cache could only make
  the *checks* pass wrongly; it never reaches the shipped binaries
  (RELEASING.md, "What the release takes from CI"). CI's test-build MSIs
  come from that cached build and are workflow artifacts for testing, never
  releases.

### T6. Agents and prompt injection (CLI / MCP)

- `detent mcp` is **read-only by default** (`scan`, `list_updates`,
  `get_device`, `list_history`, `plan_install`, `list_sources`,
  `depot_status`). `plan_install` never contacts the helper, `depot_status`
  never returns the driver server's token, and no tool changes the settings.
  `--allow-install` adds `install_updates` and `undo_last`, and every install
  and undo still goes through the helper's confirmation window, which an
  agent can't click.
- **Non-interactive installs** need a short-lived approval created in the GUI.
- Device names and driver titles are **vendor-controlled text**. They are
  sanitized (`UntrustedText`: control and bidi characters stripped, length
  capped) and the JSON output names the fields that hold untrusted text.
- **Honest limit:** an administrator can still script installs (they could
  install drivers directly anyway). The docs say so.

### T7. Breaking the PC (safety, not attackers)

- Firmware is never in "Update all"; boot-critical storage needs Windows
  Update as the source, goes last, and requires a restore point; network
  drivers install after all downloads.
- Installs run inside the helper, so a UI crash (e.g. while the GPU driver is
  replaced under the renderer) can't interrupt them. The UI re-attaches via the journal.
- The journal records the driver bound before and after (read back), and Undo
  uses `DiRollbackDriver` first. Windows Update's "succeeded" only means the
  package was installed: if the device still uses its old driver afterwards,
  the item is journaled as failed with "Windows kept X" (with a restart
  pending, `after` stays empty: nothing is bound yet).

### T8. Denial of service on the helper

- One connection's malformed frames close that connection only. Oversized
  frames are rejected from the header, before allocating.
- One batch at a time; other requests get `Busy`.
- The helper exits when the app session ends or after an idle timeout.

## 5. What the helper implements (v0.1)

Where each mitigation lives in code, and what is not done yet. Tested on
Linux by `cargo test -p detent-helper` (the real server and the real ipc
client over socket pairs, the fake installer and a scripted confirmation
window); on Windows by `scripts/win-tests/helper.ps1` (no admin, `--fake
--test-unelevated`).

### Elevation and start-up (`crates/helper/src/sys/mod.rs`)

- The `requireAdministrator` manifest (from `packaging/winres`) means the
  helper only runs elevated. The app or CLI starts it with
  `ShellExecuteExW("runas")`, once per session and **before downloads**
  (`HelperClient::ensure_running`). If the process is not elevated, it
  exits with code 3. The only exception is `--fake --test-unelevated`.
- First thing: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` (T4).
- `--test-unelevated` is refused without `--fake`. In fake mode the
  installer, inventory and sources only change memory. The journal and log
  go to `%TEMP%\detent-helper-fake`, and `%ProgramData%` is never touched.
- Idle exit: when nothing is running, nobody is connected or subscribed,
  and no request has arrived for 5 minutes (`--idle-timeout`).
- **Not yet:** the helper does not check its own Authenticode signature
  (waits for signing, T4), and does not check that it runs from Program
  Files.

### The pipe (`sys/pipe_server.rs`, `detent-ipc/src/pipe.rs`) (T1)

- `\\.\pipe\detent-helper-<session>`, created with
  `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x120183;;;<user>)S:(ML;;NW;;;ME)`.
  `<user>` is the session's interactive user, looked up through
  `WTSQuerySessionInformation` + `LookupAccountName`, not taken from the
  helper's own token. This keeps it right when a standard user elevates with
  an administrator's credentials.
- The user's mask grants read/write of data and attributes but **not**
  `FILE_CREATE_PIPE_INSTANCE`, so nobody can add a server instance under our
  name. The one exception is the unelevated `--fake --test-unelevated`
  helper, whose user entry grants full access to its test pipe: without
  Administrators it could not make its own second instance. That mode installs nothing and uses
  its own pipe name. The client opens with exactly the client mask, plus
  `SECURITY_IDENTIFICATION` QoS (a fake server cannot impersonate the client).
- `FILE_FLAG_FIRST_PIPE_INSTANCE`: if the name already exists (a squatter,
  or another helper), the helper exits with code 5.
  `PIPE_REJECT_REMOTE_CLIENTS` blocks network clients.
- Before reading a byte, the helper checks the client's **session** (must
  be its own). It also checks the client's **image path** (must be in the
  helper's own directory) when Windows reveals it; when it can't (protected
  processes), the ACL and the session check still apply. Clients that fail
  are disconnected and logged.
- **Squatting:** a same-user process could create the pipe name before
  the helper starts. The helper then refuses to start (code 5). The client
  checks **who serves the pipe before sending anything**
  (`detent_ipc::pipe::server_identity`): the pipe must be owned by
  Administrators or SYSTEM (what an elevated administrator's or SYSTEM's
  objects get by default; an unelevated process cannot make either the
  owner), or the server process must run at High or System integrity
  (its token, read with `PROCESS_QUERY_LIMITED_INFORMATION`). Otherwise the
  connection is dropped and the client reports that the program on the
  pipe is not Detent's helper. The client opens the pipe with exactly the
  mask the helper's DACL grants users (`0x120183`, which includes
  `READ_CONTROL` for this check). Even without the check a squatter gained
  nothing privileged (no secrets are sent; identification-only QoS), but it
  could have shown a fake window or lied about results. The test pipe of
  `--test-unelevated` is not checked (that helper is unelevated by
  design).

### Requests (`server.rs`, `resolve.rs`, `checked.rs`) (T1, T3, T8)

- The first frame must be `Hello` with the same protocol version. Malformed,
  oversized (checked from the header) or out-of-order frames get an `Error`
  frame and close **that connection only**.
- `Install`: the helper reads the device list itself and **asks the
  sources again**: a fresh WUA search for Windows Update, the update's
  details page for the Microsoft Update Catalog (by id, not a full search),
  NVIDIA's lookup on the requested channel, a scan of the pack folders. It
  keeps only candidates whose ids were requested and runs
  `policy::evaluate_all` with its **own** options and blocklist. Every item
  must resolve, or nothing is shown or installed.
- Preflight runs next (pending reboot, power, BitLocker, free space,
  metered, Remote Desktop, Windows Update service). Blockers refuse with
  the `Preflight` error code and a message; warnings appear in the
  confirmation window.
- `CheckedInstaller` reads the device again and **re-runs
  `policy::evaluate` right before every install**. A refusal fails that item
  with `Policy`, and nothing is installed for it.
- `Install` while a batch runs: ids already in the batch are retried (no new
  window). New ids are resolved, checked and confirmed in a new window, then
  added. A second driver for a device already in the batch is refused.
- `Rollback` is only allowed for a device the **journal** shows Detent
  changed (an undo target), and it is confirmed in the window. Other devices
  get `NotFound`. `RollbackEntry` undoes every device still undoable from
  one journal entry after **one** window listing them all; each device is
  undone and journaled in turn, and one failure does not stop the rest.
- **Extension drivers** (INF class `Extension`) add to a device's driver
  instead of replacing it. The journal records the device's extension from
  the same provider before and after (not its function driver), and undo
  removes the package Detent added (`DiUninstallDriverW` on its
  `oemNN.inf`) instead of `DiRollbackDriver`, which would roll back the
  *function* driver. A removal cannot itself be undone by Detent (it would
  have to reinstall the package); that is refused with a reason.
- Undo only reverses the change the journal entry made: the device must
  still use the driver the entry left (same published INF, provider,
  version and date), checked when the window opens and again right before
  acting. If Windows or the user changed it since, or it is already back on
  the old driver, Detent refuses with what it found. `oemNN.inf` numbers are
  reused by Windows, so a published name alone never identifies a package.
- `CreateRestorePoint` needs no confirmation (harmless; Windows limits it to
  one every 24 hours) and gets `Busy` while anything else runs.
- One batch or rollback at a time on the whole PC: a `Global\` named
  mutex. Standard users cannot create global objects, so they cannot squat it.
- Each event subscriber gets its own writer thread and a bounded queue (4096
  events). A client that stops reading is dropped; the batch is never held up.

### Driver packages (`packages.rs`, `sources.rs`) (T2, T3)

Everything that is not a Windows Update install: driver packs, the
Microsoft Update Catalog, NVIDIA.

- **Downloads and extraction go to the admin-only staging folder**, and
  the web sources run **without a cache** (a cache in a user-writable
  folder would let the user's processes feed the helper answers). NVIDIA's
  installer is never run: only its display driver folder is extracted.
- **Pack folders** come from the helper's **own** list,
  `%ProgramData%\Detent\pack-folders.json` (administrators write, users
  read), never from the person's settings file, which anything running as
  the person can write. A folder gets on the list only through
  `SetPackFolders` **and the person's approval in the helper's window**
  (which warns that whoever can write to the folder decides what is
  offered); taking one off needs no approval. Only local absolute folder
  paths are kept (no UNC, device, verbatim or `..` paths), at most 16. The
  list says where to look, never what is safe: the packs are read as
  untrusted input, the needed driver is extracted into staging, and only
  that copy is checked and installed.
- **Right before installing**, on the staged copy: the source re-verifies
  the folder (the INF listing the claimed hardware id on a model line for
  this OS and architecture; a catalog in the package whose `OSAttr` covers
  this build; the INF's real `DriverVer`, `Provider`, `ClassGuid` against
  the candidate); the device must have one of the ids the INF lists; the
  INF's class decides function driver vs. extension and must match the
  offer; **every file of the package that the INF names must hash into the
  catalog** (one that no install section leads to, such as another
  product's leftover in NVIDIA's INF, is deleted from staging if it does
  not, so every file the INF names that Windows is handed is one the
  catalog covers), and the catalog must pass `WinVerifyTrust` with the
  driver policy for this Windows build. The **signer class comes from the signing
  certificate's EKUs**, never from the candidate. Policy runs again with
  the INF's version and date and that signer, then **Microsoft's
  vulnerable driver blocklist** is checked against the package's files and
  catalog; a file that can't be read or parsed refuses the package. Files
  an INF names that the
  package does not ship are logged, not fatal (vendors list files for other
  variants; Windows fails an install that needs one).
- **Install**: a function driver with `SetupCopyOEMInfW` +
  `DiInstallDevice` on exactly the chosen device (not
  `UpdateDriverForPlugAndPlayDevices`, which would apply to every matching
  device); an extension with `DiInstallDriverW`. The bound driver is read
  back; if Windows bound a different version, the item fails and says what
  Windows kept.

### Driver server (`depot.rs`, `sources.rs`) (T1, T2, T3)

The person's own depot (docs/DEPOT.md) is one more package source. It is
trusted no more than a driver pack.

- **Which depot** comes from the helper's **own** file,
  `%ProgramData%\Detent\depot.json` (address and bearer token), readable and
  writable by SYSTEM and Administrators only, because the token lets anyone
  holding it ask the depot what it has. It is created as a new file with
  that protected descriptor and renamed into place. The person's settings
  file has its own copy for the unelevated app; the helper never reads it.
- **`SetDepot`** (protocol 6) sets or clears it. A **new server is shown in
  the helper's window first** (`Let Detent install drivers from this driver
  server?`, with who asked); a new token for the same server (pairing
  again) and clearing need no approval. The address must be
  `https://host[:port]` and nothing else (plain `http://` only for this PC
  or a literal private, CGNAT or unique-local address; a name over plain
  http could be answered by anyone on the path); the token visible ASCII, at
  most 512 bytes. The log records the address, never the token, and
  `DepotLogin`'s `Debug` leaves the token out.
- **Requests are narrowed** (`InstallDepotDriver { offer_id, bundle_sha256,
  hardware_id }`): the helper asks `GET /v1/offers/{offer_id}` itself (the
  id percent-encoded as one path segment). The offer must name this PC's
  device, the requested hardware id, and, when the request carried one, the
  same bundle hash; then policy runs on what the helper built, not on what
  the caller said. A withdrawn or changed offer is "no longer offered".
- **Network**: the configured host and port only, TLS checked against the
  system's roots; redirects are refused,
  JSON answers are capped at 8 MiB, bundles at 4 GiB and must have exactly
  the size and SHA-256 the offer gave.
- **Bundles** are untrusted archives, unpacked into the admin-only staging
  folder: no absolute, `..`, drive or device paths, no links, no duplicate
  names (case-insensitive), at most 20 000 entries, 2 GiB a file and 6 GiB in
  all, counted as written. The manifest (`detent-bundle.json`) must name
  this offer and its INF (or, for a vendor package, several, at most 256,
  every path held to the same rules). The INF used is the first whose
  facts match the offer (version, date, provider, class, the device's
  hardware id on a model line for this Windows) and whose catalog's
  `OSAttr` fits; none matching installs nothing. That INF then goes through
  every other driver-package check above (file hashes, `WinVerifyTrust`,
  signer from the certificate, policy, read-back).
- **Policy** treats depot drivers like driver packs for boot-critical
  storage (Windows Update only) and refuses firmware from a depot.

### Local upstreams (`upstream_intake.rs`, `sys/paths.rs`) (T1, T2, T3)

Without a depot, Detent searches the vendors' and SDIO's catalogs itself
(AMD, Intel, Dell, HP, Lenovo, ASUS, SDIO; docs/SOURCES.md). The vendors'
download pages need cookies, redirects and per-vendor parsing that do not
belong in the elevated process, so the **unelevated** Detent downloads the
vendor's package and slices it into a bundle, and the helper takes only the
bundle's file, by hash, and checks it as if a stranger had made it. That
is the design choice: the helper gains one narrow, file-based input instead
of seven web clients, and nothing it believes depends on the vendor's
index, the caller, or the files' journey.

**The intake folder** `%ProgramData%\Detent\intake` is made by the helper
(`secure_dir`, like `staging`: a link, junction or untrusted owner is moved
aside), owner Administrators, protected DACL
`O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x100082;;;BU)(A;OIIO;FA;;;CO)`:
Users may add files (and read the folder's attributes), on the folder only;
each file's creator has full control of that file. Users cannot list the
folder, make subfolders, or read, change or delete anyone else's files.
Detent writes `<sha256>.zip` there through a temporary file and a rename.

**The request** is `InstallUpstreamDriver { offer_id, bundle_sha256,
hardware_id }` (protocol 7). The helper matches an item only to a candidate
it built with that same bundle hash; an item without a hash finds nothing.
For each item it:

1. Opens `intake\<bundle_sha256>.zip` (the hash is 64 hex digits, checked
   on deserialization, so the name holds no path) with
   `FILE_FLAG_OPEN_REPARSE_POINT` and refuses it unless the opened handle is
   a regular file, not a reparse point, and at most 4 GiB.
2. Copies it into the admin-only staging folder (`create_new`) while
   hashing, and goes on only if the copy's SHA-256 is `bundle_sha256`.
   From here on the helper reads only its own copy: whatever the person
   does to the intake file afterwards is irrelevant (T2).
3. Unpacks the copy with the depot's archive rules (no absolute, `..`,
   drive or device paths, no links, no duplicate names, at most 20 000
   entries, 2 GiB a file, 6 GiB in all, counted as written) and deletes it.
   The manifest must be for `offer_id`.
4. Builds the candidate **from the INF only**: `DriverVer` version and
   date, `Provider` and `ClassGuid` are read from each INF the manifest
   names (`detent_sdio::verify::inf_facts`, same path, size and
   repeated-key rules as the other checks), and the first INF that then
   passes `verify_package` is used: `hardware_id` on a model line for this
   Windows version and architecture, its catalog for this architecture in
   the package, the catalog's `OSAttr` covering this build. Nothing the
   vendor's index or the caller said reaches the candidate: not the
   version, date, provider, class, title or size.
5. Offers it to every device that has `hardware_id`, at the rank Windows
   would give it, as `Attestation` (the weakest signer Detent accepts)
   until the certificate is read.

Then the usual path: policy in the resolver on those facts (never older,
better rank, never a generic match over a working driver), the
confirmation window (marked "from the vendor, via Detent"), and right
before installing the *Driver packages* checks: the staged folder re-read
against the candidate (`verify_package` again), the device re-read, every
file hashed into the catalog, `WinVerifyTrust` with the driver policy,
signer class from the certificate, policy again with those, install on
exactly this device, read-back. Policy treats these drivers like driver
packs: never boot-critical storage, never firmware.

*What an attacker on the person's account can do:* put any file in the
intake folder and ask for it. They get exactly what they could get by
handing the helper a driver pack: a package that installs only if it is
signed by Microsoft for this Windows, lists the device, is newer and ranks
at least as well as what is installed, and passes the person's
confirmation. They cannot make the helper read a file outside the folder
(no paths; no links), swap the files after the check (the helper's own
copy), or pass a claim about the package (there is none). A hard link
named like a bundle could point the helper at a file the person cannot
read; making one needs write access to that file, and the helper only
hashes it and refuses it unless the hash is the one asked for. Filling the
disk is bounded by the size limits and the person's own quota; the
unelevated side deletes each bundle after the batch, and the helper, at
start-up, removes intake files older than an hour and then the oldest until
4 GB are left (`housekeeping.rs`; it removes links as links and follows
none). Staging is emptied whenever the PC-wide batch lock is released
(every write to it happens under that lock) and at start-up when no batch
runs; an installed driver's staged files go as soon as it is installed.

*What a malicious vendor feed or torrent can do:* serve a different
package than its index described. Detent then offers what the INF says,
or nothing; an older but signed driver is refused by policy (T3), and both
blocklists apply.

### Driver backups (`backup.rs`, `server/backups.rs`) (T2, T7, T8)

- **Backup** copies, for every `oemNN.inf` bound to a present device
  (function drivers and extensions; inbox drivers are part of Windows), the
  whole package folder Windows reports (`SetupGetInfDriverStoreLocationW`)
  into `%ProgramData%\Detent\backups\<id>\`, regular files only (links and
  reparse points are skipped), with a `manifest.json`. It is built under a
  `.partial` name and renamed when complete. It changes no driver, so there
  is no window; to keep a caller from filling the disk, at most one backup
  per minute and the newest three are kept. The folder inherits the data
  folder's ACL (administrators write, users read).
- **Restore** reads the manifest (ids and folder names are checked to be
  plain names: a manifest cannot point outside its backup), lists **every
  device whose driver differs from the backup in one confirmation**, makes a
  restore point, then per device copies the package into the admin-only
  staging folder and, on that copy, requires every file the INF names to
  hash into its catalog (as above) and the catalog to pass `WinVerifyTrust` (an
  unsigned package is refused), installs it on exactly that device and
  reads the device back. It is journaled as a batch, so History can undo
  it. Policy is not applied (a restore deliberately puts back older
  versions); the person approved the exact list.

### The confirmation window (`confirm.rs`, `sys/dialog.rs`) (T1, T6)

- A `TaskDialog` drawn by the elevated helper. It lists every driver
  (device, old → new version, source, "firmware, cannot be undone",
  extension drivers as such), whether a restore point is made, that
  graphics drivers install last and the screen may go dark while one
  installs, NVIDIA's licence link for NVIDIA drivers (shown as text; the
  elevated helper never opens a browser), the preflight warnings, and
  **who asked**
  ("An AI agent (detent mcp) asked for this" for MCP clients). All text comes
  from what the helper resolved. Device names are `UntrustedText`, with
  control and bidi characters stripped.
- *Cancel* is the default button. **UIPI** stops medium-integrity processes
  (the app, the CLI, an agent, same-user malware) from sending input or
  window messages to a high-integrity window, so they cannot press *Install*.
  The client calls `AllowSetForegroundWindow` for the helper's process so
  the window can come to the front.
- **Limits:**
  - This relies on the normal desktop plus UIPI. An administrator's
    unfiltered process, or a `uiAccess` application, can still drive the
    window. Both are already outside our boundary (§2).
  - In `--test-unelevated` mode the window is medium integrity, and the
    test script presses its buttons by sending it `TDM_CLICK_BUTTON`, the
    very message UIPI blocks for the elevated window. That mode installs
    nothing.
  - The secure desktop remains an open question (§6).
- **Accessibility:** the buttons are the TaskDialog's own command buttons.
  UI Automation exposes them as buttons with the Invoke pattern (checked on
  Windows 11 build 26200 with `uia_dump.exe`, `scripts/win-tests/integ-a.ps1`),
  so screen readers, which run with `uiAccess`, can read and press them.
  Ordinary medium-integrity UI Automation clients cannot press them on the
  elevated window (UIPI), which is the point.

### Files (`journal_store.rs`, `sys/paths.rs`) (T2, T7)

- `%ProgramData%` comes from `SHGetKnownFolderPath`, never from the
  environment, which the unelevated caller controls.
- `%ProgramData%\Detent`: owner Administrators, protected DACL (SYSTEM and
  Administrators full, Users read). `…\staging` and `…\depot.json`: SYSTEM
  and Administrators only. `…\intake`: Users may add files only (see
  *Local upstreams*). If any of these folders already exists as a link or junction, or has an
  owner other than SYSTEM, Administrators or TrustedInstaller, it is renamed
  aside and recreated.
- The journal is written atomically: a new uniquely named file
  (`create_new`, so a planted file or hard link is never opened), then
  renamed over `journal.json`. This happens on every change: batch created
  at approval, restore-point status, each install's before/after (read
  back), the end of the batch. Rollbacks are recorded with before/after.
  The batch's `Finished` event is sent only after the journal is final.
- A journal that fails to parse is moved aside. A journal from a newer
  Detent stops the helper from starting, so its record is never overwritten.
- The journal records items that **reached install** (installed or failed
  at install). Items cancelled, or failed before install (download or
  verify), changed nothing and are not recorded.
- Driver packages (packs, catalog, NVIDIA) are downloaded or extracted
  into `staging` and verified there (see *Driver packages*). Windows Update
  installs from WUA's own protected cache.

### Re-attaching (T7)

- Installs run in the helper. If the app dies (e.g. while the GPU driver
  is replaced), the batch continues. `HelperClient::attach()` re-subscribes
  and rebuilds the item list from `Status`.
- A batch session that has already reached the helper keeps trying for
  5 s when the pipe is momentarily absent or a connection closes during the
  handshake (the helper re-creates pipe instances and ends subscriptions
  after a decline), so it neither launches a second helper (another UAC
  prompt) nor gives up on a running batch.
- An idle batch that nobody watches is closed after 2 minutes. That leaves
  time to re-attach, and Retry stays possible while someone watches.

### Not yet implemented

- Detent's own signed blocklist is built but off: no public key is compiled
  in (T3, docs/BLOCKLIST.md). Microsoft's list is on.
- Non-interactive approvals for the CLI (T6): every install shows the window.
- The helper's own policy options: it always uses the defaults (no pack
  drivers for working devices), whatever the UI's hidden setting says. That
  is stricter, so a user who enabled the setting gets a `Policy` refusal.

## 6. Open questions

- Exact secure-desktop vs. normal-desktop choice for the confirmation window
  (normal desktop + UIPI is the baseline; secure desktop is stronger but heavier).
- How the short-lived GUI approval for non-interactive installs is stored and
  scoped (per update ids, expiry, single use).
- Whether same-user malware on an admin account is worth more mitigation than
  "refuse to help".
- Restore points on PCs with System Protection off: offer to enable, or just say so?
