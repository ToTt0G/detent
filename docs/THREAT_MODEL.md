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
  back a device, create a restore point, status, subscribe, cancel. **No paths,
  no hashes, no command lines** are accepted. Ids are validated on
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

- Candidates are checked against **Microsoft's vulnerable driver blocklist**
  and **Detent's own signed blocklist** (fetched at scan time; signature key
  held outside GitHub).
- Driver-pack indexes are **untrusted**: after staging, the helper re-reads
  version, date, provider and hardware ids from the real INF and its catalog,
  and verifies the catalog signature. A poisoned index can't present an old
  driver as new.
- Policy never offers an older-dated driver and ranks WHQL above attestation.

### T4. Loading code from user-writable places

- Per-machine install in Program Files (Velopack MSI `PerMachine`). The helper
  is started only from there.
- No DLLs loaded from the application directory beyond our own; set
  `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` early in the helper.
- The helper verifies its own Authenticode signature at start (publisher pinned).

### T5. Malicious Detent update

- App updates (Velopack) are applied only after **two checks of our own**: a
  minisign signature over the release feed (offline key, not in GitHub) and
  the Authenticode publisher identity (pinned by identity, not by certificate,
  since Artifact Signing certificates rotate every few days).
- CI: pinned action SHAs, `cargo-deny`, provenance attestations, protected
  release environment, OIDC signing with no stored secrets.

### T6. Agents and prompt injection (CLI / MCP)

- `detent mcp` is **read-only by default** (`scan`, `list_updates`,
  `get_device`, `list_history`). `--allow-install` adds `install_updates` and
  `undo_last`, and every install still goes through the helper's confirmation
  window, which an agent can't click.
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
  uses `DiRollbackDriver` first.

### T8. Denial of service on the helper

- One connection's malformed frames close that connection only. Oversized
  frames are rejected from the header, before allocating.
- One batch at a time; other requests get `Busy`.
- The helper exits when the app session ends or after an idle timeout.

## 5. Open questions

- Exact secure-desktop vs. normal-desktop choice for the confirmation window
  (normal desktop + UIPI is the baseline; secure desktop is stronger but heavier).
- How the short-lived GUI approval for non-interactive installs is stored and
  scoped (per update ids, expiry, single use).
- Whether same-user malware on an admin account is worth more mitigation than
  "refuse to help".
- Restore points on PCs with System Protection off: offer to enable, or just say so?
