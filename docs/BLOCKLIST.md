# Driver blocklists

Detent refuses to install drivers that are known to be vulnerable or
broken. Two lists do this, and the elevated helper enforces both itself;
it never takes the app's word for either (THREAT_MODEL T3). The code is in
`crates/blocklist`.

| | Microsoft's vulnerable driver blocklist | Detent's own list |
|---|---|---|
| What it blocks | `.sys` and other kernel files, by Authenticode hash, by signer, and by original file name with a version range | Driver/device pairs: hardware-id prefix, provider, version range, with a reason |
| Checked against | The actual files of a staged driver package, right before install | Every candidate, when offered and again before install (`detent_core::policy`) |
| Source | `https://aka.ms/VulnerableDriverBlockList` (Microsoft's download), fetched by the helper | `blocklist/detent-blocklist.json` and its `.minisig` in this repository, fetched by the helper from GitHub |
| Trust | HTTPS (the OS certificate verifier) from Microsoft; it must parse as an App Control policy. The XML itself is not signed. | A minisign (Ed25519) signature by a key compiled into Detent; a serial that never goes down; an expiry date |
| Refreshed | Every 7 days (Microsoft updates it quarterly) | Every 6 hours |
| Cached in | `%ProgramData%\Detent\blocklist\` (admin-only) | the same |

## Microsoft's list

Microsoft publishes its recommended driver block rules as an App Control
for Business policy:
<https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules>.
The download (`aka.ms/VulnerableDriverBlockList`, a zip on
download.microsoft.com) holds the policy as XML and as binary `.p7b`/`.cip`.
Detent reads `DriverPolicy_Enforced.xml`. Today it has about 1,700 hash
rules, 160 file-attribute rules and 50 signer-wide rules.

**Why it is downloaded, not shipped.** The download carries no licence of
its own, so Microsoft's [Terms of Use](https://www.microsoft.com/en-us/legal/terms-of-use)
apply: software downloaded from Microsoft is used under its accompanying
licence, and "copying or reproduction of the software to any other server
or location for further reproduction or redistribution is expressly
prohibited", unless that licence allows it. Nothing allows it, so Detent
does not commit or bundle the list. Each PC downloads it from Microsoft.

**Why not Windows' own copy.** Windows keeps its list in
`%windir%\System32\CodeIntegrity\driversipolicy.p7b`, a binary policy
format that Microsoft doesn't document, and updates it only with Windows
servicing. Microsoft says its download "usually contains a more complete
set" than the copy in Windows. When the blocklist is on (the default since
the Windows 11 2022 update, and always with memory integrity, Smart App
Control or S mode), Windows also refuses to load a blocked driver on its
own. Detent's check stops it earlier: the driver is never installed.

**How files are matched** (`crates/blocklist/src/ms.rs`). Every file of the
package that the INF names and the catalog covers, plus the catalog:

- PE files (by content, whatever their name): the Authenticode SHA-1 and
  SHA-256 hash, computed while streaming the file (at most 512 MiB);
  `OriginalFilename`, `InternalName`, `ProductName` and `FileDescription`
  with the file version from the version resource; and the names in the
  embedded signature.
- Catalogs: the names in their signature.

Detent is stricter than Windows in two places, so that what it can't fully
model blocks instead of passes:

- File-attribute rules belong to a signer in the policy; Detent blocks on
  the file attributes alone, whoever signed the file. A rule with only a
  minimum version covers every version.
- A signer rule's publisher name may be on any certificate of the
  signature, not only the leaf.

A rule naming Microsoft's hardware-signing OEM (`CertOemID`) is never
widened: without its OEM it would block nearly every driver.

A file that can't be read, or that is a malformed PE file or signature,
can't be shown to be off the list: the helper refuses the package.

**Windows Update installs.** Windows Update downloads and installs a driver
through its own agent, so Detent never sees its files before they are
installed and can't check them against Microsoft's list. Detent's own list
still applies to it (hardware id, provider and version are known before
install). Windows itself enforces its built-in copy of Microsoft's list at
load time when the blocklist is on. The same Windows Update drivers taken
from the Microsoft Update Catalog are staged by Detent, so they are
checked.

## Detent's own list

`blocklist/detent-blocklist.json`, signed with minisign:

```json
{
  "format": 1,
  "serial": 1,
  "expires": "2027-06-30",
  "entries": [
    { "hardware_id_prefix": "PCI\\VEN_10EC&DEV_8168", "provider": "Realtek",
      "versions": ["10.0.0.0", "10.0.0.9"], "reason": "drops the link after sleep" }
  ]
}
```

Each entry needs a hardware-id prefix or a provider; `versions` is an
inclusive range and may be left out. `reason` is shown to the user.

**Off until a key exists.** `crates/blocklist/keys/blocklist.pub` is empty,
so this build trusts no key and never fetches the list. That is the
project owner's decision; nothing here creates a key.

### Switching it on

On a trusted machine with [minisign](https://jedisct1.github.io/minisign/)
(keep the secret key off GitHub and out of CI):

```sh
# 1. Once: make the key pair (asks for a password).
minisign -G -p detent-blocklist.pub -s ~/.minisign/detent-blocklist.key

# 2. Put the public key line in crates/blocklist/keys/blocklist.pub, commit,
#    and release. Only builds with the key fetch the list. Publish the
#    first signed list (step 3) before that release.
tail -n 1 detent-blocklist.pub >> crates/blocklist/keys/blocklist.pub

# 3. Each change: edit blocklist/detent-blocklist.json, raise "serial",
#    set "expires" (e.g. six months ahead), sign, commit both files, push.
minisign -S -s ~/.minisign/detent-blocklist.key -m blocklist/detent-blocklist.json
```

`minisign -S` writes `blocklist/detent-blocklist.json.minisig`. Renew the
list before it expires, even with no changes (raise the serial).

## Failure behaviour

| Situation | What happens |
|---|---|
| No list yet (first run offline), or the server is unreachable | The cached copy is used, or none. Installs go ahead. Retried after 15 minutes. |
| Detent's list has expired | It keeps applying (blocking a known-bad driver is never wrong) and the helper log says so. A downloaded list that is already expired is not taken. |
| Invalid signature, unknown key, malformed list | Never used, never cached; the list in use stays. |
| Lower serial, or the same serial with other content | Refused (rollback); the list in use stays. |
| Microsoft's download is not a readable policy | Not used, not cached; the cached copy stays. |
| A package file can't be read or is malformed | That driver is refused. |
| A driver is on Detent's list | It is not offered (the app and CLI read the helper's verified cache). If it is asked for anyway, the helper refuses it: "Detent's helper refused this driver: it is on a blocklist (*reason*)." |
| A package file is on Microsoft's list | Its files are only known once it is downloaded, so it may be offered; the helper refuses it before install: "Detent's helper refused this driver: *file* is on Microsoft's vulnerable driver blocklist." |
