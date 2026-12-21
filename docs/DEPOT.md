# Detent Depot: a self-hosted driver server

Status: design, 2026-12-21. The research behind it is in
[`research/sdio-packs-distribution.md`](research/sdio-packs-distribution.md)
and [`research/vendor-driver-catalogs.md`](research/vendor-driver-catalogs.md).

Detent works on its own. A **depot** is an optional server you run yourself,
for example on a home server reached over Tailscale. Your PCs subscribe to it.
The depot:

- **indexes everything** it can read, so it knows every driver version the
  sources offer, mapped by hardware id;
- **stores only what its subscribers need**: for each subscribed PC, the best
  newer driver for each device, sliced down to just that driver's files;
- **keeps that current**: when a source publishes something newer for one of
  your devices, the depot fetches it and tells that PC;
- **never decides what gets installed.** The PC re-checks everything as it
  does today: Microsoft signature, INF, hardware id and policy. A depot can
  offer a driver, but it can't make a PC trust one.

It's for personal use. Each person runs their own depot and fetches from the
sources' official channels. Detent hosts no mirror, and a depot must not be
exposed to the internet.

## Pieces

```
            sources (official channels)
   SDIO torrent · MS Update Catalog · NVIDIA · AMD · Intel DSA · Dell · HP · Lenovo
                              │  indexers (schedule / on demand)
                              ▼
   ┌───────────────────────── detent-depot ─────────────────────────┐
   │ Index (SQLite): offers by hardware id      ← everything          │
   │ Subscribers: each PC's inventory           ← POST /v1/inventory  │
   │ Plans: best newer offer per device         ← policy from core    │
   │ Shelf: bundles for planned offers          ← fetch + slice       │
   │ Feed: per-PC generation, long-poll         → GET /v1/updates     │
   │ Status page                                → GET /               │
   └──────────────────────────────────────────────────────────────────┘
                              │  HTTP over Tailscale, bearer token
                              ▼
   PC: Detent app/CLI (DepotSource) · helper (re-resolves, verifies)
       · `detent notify` (scheduled task → Windows toast)
```

### Index: know everything, store nothing

Each source has an **indexer** that turns the source's catalog into
**offers**. An offer is one installable driver package: its hardware ids, OS
and architecture range, version, date, provider, class, function or
extension, and a **payload** (where its files are and how to get them).

| Source | How it is indexed | Payload | Stored by default |
|---|---|---|---|
| SDIO packs | The `SDIO_Update.torrent` URL, fetched conditionally once a day. Indexes (24 MB) come from the web seed and are checked against the torrent's piece hashes, then parsed with `detent_sdio` in index-only mode. | One INF folder inside a pack (`.7z`), fetched by torrent, selecting only that file | yes |
| Microsoft Update Catalog | On demand: each subscribed hardware id is searched at most once a day | CAB | yes |
| NVIDIA | Current lookup, plus Studio and other branches through `DriverManualLookup` | 7z SFX, `Display.Driver` only | yes (one private copy) |
| AMD | `drivers.amd.com/.../version.json` and its per-channel details (`DEV-REV` pairs) | 7z SFX | yes |
| Intel | `dsadata.intel.com/data/en/data.json` (ZIP) | The vendor URL, passed through | **no**: Intel's terms forbid copying to another server, so the PC downloads from Intel |
| Dell, HP, Lenovo | Per-model catalogs, chosen by the subscriber's SMBIOS manufacturer and model | Dell: 7z appended to the EXE; HP: CAB inside the EXE; Lenovo: index only in v1 (Inno Setup) | Dell and HP yes |

Each source can be switched off, and each one's storage choice can be
changed in `depot.toml`.

### Subscribers and plans

A PC pairs once and then sends its **inventory** whenever it changes:

- the device list (`detent_core::device::Device`, which already holds the
  hardware and compatible ids and the installed driver);
- the match target (`detent_sdio::matcher::Target`: Windows build,
  architecture, laptop flag);
- SMBIOS manufacturer, model, SKU and Lenovo machine type.

Collecting it is the fast part of a scan (2–4 s, no network).

The depot matches the inventory against the index. It ranks candidates with
the same policy code as the PC (`detent_core::policy`), so the depot and the
PC agree on what "best" means. The result is that PC's **plan**: for each
device, the best offer newer than the installed driver. Firmware stays out
of every plan unless the PC asks for it.

### Shelf: store only what someone needs

The **pin set** is every offer in every subscriber's plan. The shelf fetches
each pinned payload and **slices** it into a **bundle**: a deterministic zip
of one INF and every file it references, named by its SHA-256. Bundles are
small: a 900 MB NVIDIA installer becomes the display driver folder, and a
1 GB SDIO pack becomes the one Wi-Fi driver you need.

- **Sources** (packs, vendor installers) are deleted after slicing. A
  torrent pack is kept only for its seeding window, at most 24 h or a 1.0
  upload ratio, whichever comes first.
- **A bundle is kept** while any plan pins it, plus a grace period (14 days
  by default), so Undo-and-reinstall stays local.
- **When the shelf is full** (100 GB by default), it evicts unpinned bundles
  by last use. It never evicts pinned bundles; if those alone would exceed
  the quota, the status page says so.
- **SDIO pack updates** get new file names. When a pack family's version
  changes or the family disappears, its offers are replaced, plans are
  recomputed, and stale bundles fall out of the pin set.

### Feed and notifications

Every subscriber has a **generation** number. It goes up when that PC's plan
changes **and** the new bundles are ready.

- `GET /v1/updates?after=<gen>` returns at once if there is something newer.
  Otherwise it holds for up to 60 s (long poll).
- **On the PC, `detent notify`** (the CLI), or `detent-app.exe --notify`
  without a console window, which a per-user Scheduled Task starts at logon
  and every 4 hours. It does the following:
  1. Reads the inventory and posts it if it changed.
  2. Asks for updates after the last generation it saw.
  3. Shows **one Windows toast** for anything new, e.g. "NVIDIA GeForce GTX
     1060: 582.90 is ready", or "3 driver updates are ready" when there are
     several. What it announced is kept in `%LOCALAPPDATA%\Detent\notify.json`.
  4. Clicking the toast opens Detent.

  Nothing installs without a click in Detent.
- **The toggle** ("Notify me about new drivers") is in Settings. It appears
  only when a depot is paired, and is on by default after pairing.

### On the PC

- **`DepotSource`** (`crates/sources`): a new `SourceKind::Depot` with
  `CandidateSource::Depot { offer_id, bundle_sha256, hardware_id, upstream }`
  (`bundle_sha256` is empty while the offer is pending; the download waits
  for it).
  - **Scan:** `POST /v1/match` with the inventory returns offers, so the PC
    gets the depot's answer even when it has no plan yet.
  - **Download:** fetches the bundle, then checks its SHA-256.
  - **Verify:** uses the same package checks as driver packs.
- **Which sources the PC uses** once a depot is paired:
  - **Windows Update stays local.** Its installs go through WUA on the PC.
  - **Local catalog, NVIDIA and pack sources switch off by default,** because
    the depot covers them. Settings can turn them back on.
  - **Dedupe order:** WU > Depot > Catalog > NVIDIA > packs.
- **The helper** reads the depot from its own admin-only
  `%ProgramData%\Detent\depot.json` (URL and token), never from the user's
  settings file.
  - Pairing writes `depot.json` through a helper request, confirmed in the
    helper's own window, as adding a pack folder is.
  - For an install, the helper resolves the offer id with the depot again
    (it must still be for the same hardware id and, if the request named
    one, the same bundle), downloads the bundle into staging, checks the
    SHA-256 and unzips it with path and size limits.
  - It then runs the existing `PackageCheck` path: INF, catalog, Microsoft
    signature from the certificate, policy and read-back.
- **Pairing:** `detent-depot pair` on the server prints a one-time code and a
  link, `detent://pair?url=…&code=…`. The link is also shown as a QR code on
  the status page. In Detent, Settings → "Driver server" takes the link, or
  the URL plus the code (`detent depot pair` on the command line). The code
  is exchanged for a device token with `POST /v1/pair`; then the helper is
  asked to keep the depot, then the settings file is saved. If either step
  fails the new token is revoked (`DELETE /v1/device`) and nothing changes.

## Security

- **Bad offers can't be installed.** A depot can be wrong or compromised and
  still can't get a driver installed that the PC wouldn't accept from a local
  pack: Microsoft-signed only (the signer comes from the certificate), the
  hardware id must be listed in the INF for this OS, the version must be
  newer, firmware is excluded, and the helper confirms in its own window.
- **The worst case** is offering a real, signed driver that isn't the best
  one. That's the same risk as an outdated SDIO pack.
- **Transport and tokens:** HTTP inside Tailscale, which is WireGuard and
  encrypted. HTTPS through `tailscale serve` is optional. Each PC has its own
  bearer token, stored hashed on the server, and `detent-depot devices revoke`
  removes it.
- **Binding:** by default the depot binds to the Tailscale address only. It
  refuses `0.0.0.0` unless `--allow-any-address` is given.
- **Everything a source sends is untrusted:** titles, URLs, archive paths. The
  rules: `UntrustedText`, no `..` and no absolute paths when slicing, size
  limits, SHA-256 checks wherever the source publishes one, and HTTPS-only
  sources with host allowlists per source.

## Running it

The depot is one program, `detent-depot`, with one data folder: `depot.toml`
(optional settings), `depot.sqlite`, the shelf (`shelf/`), each source's
working files (`upstreams/`) and the status page's `admin-token`. Run it on
a machine that is on your tailnet, with the data folder on a disk with room
for the shelf (100 GB by default).

### With Docker Compose

`deploy/depot/` holds a Dockerfile (Rust build, Debian slim runtime,
non-root user, one `/data` volume) and `compose.yaml`. Compose publishes
port 8740 on the address you give it, which should be the server's
Tailscale address:

```sh
cd deploy/depot
mkdir -p /var/lib/detent-depot        # any folder on a big disk
cat > .env <<EOF
DEPOT_BIND_IP=$(tailscale ip -4)
DEPOT_DATA=/var/lib/detent-depot
DEPOT_UID=$(id -u)
DEPOT_GID=$(id -g)
EOF
docker compose up -d --build
docker compose logs -f            # Ctrl-C stops following, not the depot
```

The first build takes a while: it compiles the server at the lowest CPU
priority, two jobs at a time (the `CARGO_BUILD_JOBS` build argument changes
that). Then:

```sh
docker compose exec depot detent-depot status     # sources, PCs, shelf, and the status page's admin link
docker compose exec depot detent-depot pair       # a pairing code and link
docker compose exec depot detent-depot devices list
docker compose exec depot detent-depot devices revoke <id>
docker compose exec depot detent-depot reindex sdio
```

To update, or to pick up sources added since the last build, run
`git pull && docker compose up -d --build`. After editing
`<data>/depot.toml`, run `docker compose restart`.

Torrent peers use port 8741. By default it is published on the Tailscale
address too, so the depot only makes outgoing peer connections (it still
seeds over those). To accept incoming peers, set `DEPOT_PEER_BIND_IP=0.0.0.0`
in `.env` and forward the port on your router. If you change `peer_port` in
`depot.toml`, change the port mapping in `compose.yaml` to match.

### Without Docker

```sh
cargo build --release -p detent-depot
./target/release/detent-depot --data /var/lib/detent-depot serve
```

It binds the machine's Tailscale address (the first `100.64.0.0/10`
address on any interface), or `127.0.0.1` without one. `bind` in
`depot.toml` (or `--bind`) chooses another address; `0.0.0.0` and `::` are
refused unless `allow_any_address = true`. The admin commands above work
the same way, e.g. `detent-depot --data /var/lib/detent-depot status`. They use
the database directly, so they work while the server runs.

### The status page

`http://<server>:8740/` shows the sources (offers, last index, last
error), the paired PCs (last seen, ready and pending drivers), the shelf
and the torrent's rates. Its "Pair a PC" button shows a pairing code, its
link and a QR code.

The page needs the admin token, made at first start and kept in
`<data>/admin-token`. `detent-depot status` prints the admin link,
`http://<server>:8740/?admin=<token>`. Opening it once stores the token as
an `HttpOnly`, `SameSite=Strict` cookie in that browser and drops it from
the address bar. The page is served only on the depot's own address
(Tailscale or loopback). Treat the link like a password; to replace the
token, delete `<data>/admin-token` and restart.

### Settings (`<data>/depot.toml`)

Every key is optional; unknown keys are an error.

```toml
name = "Home depot"
# bind = "100.101.102.103"   # default: the Tailscale address, else 127.0.0.1
port = 8740
# url = "https://depot.example.ts.net"   # the address PCs use, for pairing links
allow_any_address = false
shelf_quota_gb = 100
bundle_grace_days = 14

[torrent]
upload_limit_kib = 1024      # KiB/s
seed_hours = 24
seed_ratio = 1.0
peer_port = 8741

[upstreams.intel]            # any of sdio, catalog, nvidia, amd, intel, dell, hp, lenovo
enabled = true
store = false                # Intel's default: PCs see its drivers but fetch them from Intel
# refresh_hours = 24
```

### Torrent

- `librqbit` (Apache-2.0) with selective files.
- Upload is capped at 1 MB/s.
- Each file seeds until it reaches a 1.0 ratio or 24 h, whichever comes
  first.
- The peer port is configurable and DHT is on.
- The depot seeds only files it holds.

### How the depot decides

- **Matching.** An offer matches a device when it lists one of the
  device's hardware or compatible ids (the most specific one it lists sets
  the match rank) and one of its OS ranges fits the PC's architecture and
  build. Firmware is left out unless the PC asks for it.
- **Ranking** uses `detent_core::policy`, the PC's own code: per device, at
  most one function driver and one extension, each newer than what is
  installed. The depot cannot check signatures (the PC does), so it ranks
  every offer as attestation-signed. When policy finds two offers equal,
  the Microsoft Update Catalog wins, then the device vendor's source, then
  SDIO packs, lower SDIO score first.
- **What it can deliver comes first.** The best offer is chosen among
  those the depot may store. A source whose payloads it does not store
  (Intel by default) is shown, as unavailable, only for devices nothing
  else covers. A source can say why it cannot slice a package (an
  `unsliceable` reason in its payload locator); the PC sees that reason.
- **The bundle's INF has the last word.** Once a bundle is on the shelf,
  its INF's `DriverVer` replaces the version and date the source listed
  (some sources, such as AMD, list no version), and its provider fills a
  missing one. Until then an offer without a version is ranked by date.
- **The feed.** A PC's generation goes up whenever its set of ready
  drivers changes; `new_since` lists the drivers that became ready after
  the generation the PC last saw.
- **Fetching** runs two downloads at a time per source and re-hashes every
  bundle. A failed fetch is retried after 1 h, 2 h, 4 h and so on, up to a
  day. After three failures the PC sees the driver as unavailable, with
  the error, until a retry works.

## Code

| Crate | What |
|---|---|
| `crates/depot-proto` | Wire types shared by the server and Detent (serde, platform-neutral). |
| `crates/depot` | Server library and the `detent-depot` binary: index, subscribers, plans, shelf, feed, HTTP API, status page, pairing, indexers. |
| `crates/depot/src/sources/*` | One indexer and fetcher per source, reusing `detent_sdio` (index, extract) and `detent_catalog` (catalog, NVIDIA, CAB, 7z). |
| `crates/sources/src/depot.rs` | `DepotSource` for the app and CLI. |
| `crates/helper/src/depot.rs` | The helper's depot lookup and download into staging. |
| `crates/cli` | `detent depot pair|status|unpair`, `detent notify`, and installing or removing the scheduled task. |

Server internals are behind two traits (`crates/depot/src/source.rs`). Each
source implements them:

- `Indexer::refresh` for scheduled full indexes, and `Indexer::for_devices`
  for on-demand lookups by hardware id or model.
- `Fetcher::fetch`, which turns a payload into a bundle on the shelf.

## Not in v1

- WSUS server-to-server sync, as a bulk alternative to catalog scraping.
- Lenovo payloads (Inno Setup extraction).
- ASUS boards, Realtek, MSI, Gigabyte and ASRock, which have no usable feeds.
- Signal messages from the depot.
- Several depots per PC.
- A depot serving Detent's own updates.
