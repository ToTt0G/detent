# Detent Depot: a self-hosted driver server

**Setting one up? Follow the short guide:
[`crates/depot/README.md`](../crates/depot/README.md).** This page is the design
and the reference.

Status: design, 2026-12-21. The research behind it is in
[`research/sdio-packs-distribution.md`](research/sdio-packs-distribution.md)
and [`research/vendor-driver-catalogs.md`](research/vendor-driver-catalogs.md).

Detent works on its own. A **depot** is an optional server you run yourself,
for example on a home server. Your PCs subscribe to it.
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

**Without a depot**, Detent runs the same upstreams itself on the PC
(AMD, Intel, Dell, HP, Lenovo, ASUS and SDIO; the catalog and NVIDIA have
their own PC sources), so a freshly installed PC finds an update for every
device it can with no setup (docs/SOURCES.md, *Without a driver server*).
A depot adds what one PC can't do alone: one index and one download for
several PCs, packs kept between installs, and notifications.

It's for personal use. Each person runs their own depot for their own PCs
and fetches from the sources' official channels. Detent hosts no mirror. A
depot runs either on a private network or behind HTTPS on the internet,
and either way nothing it serves is anonymous: every request needs a PC's
device token or a status-page sign-in. It must never be run as a public
mirror.

## Pieces

```
            sources (official channels)
   SDIO torrent · MS Update Catalog · NVIDIA · AMD · Intel DSA · Dell · HP · Lenovo · ASUS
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
                              │  HTTPS (or a private network), bearer token
                              ▼
   PC: Detent app/CLI (DepotSource) · helper (re-resolves, verifies)
       · `detent notify` (scheduled task → Windows toast)
```

### Index: know everything, store nothing

Each source has an **indexer** that turns the source's catalog into
**offers**. An offer is one installable driver package: its hardware ids, OS
and architecture range, version, date, provider, class, function or
extension, and a **payload** (where its files are and how to get them).

| Source | How it is indexed | Payload | Stored by default (see "Your responsibility") |
|---|---|---|---|
| SDIO packs | The `SDIO_Update.torrent` URL, fetched conditionally once a day. Indexes (24 MB) come from the web seed and are checked against the torrent's piece hashes, then parsed with `detent_sdio` in index-only mode. | One INF folder inside a pack (`.7z`), fetched by torrent, selecting only that file | yes |
| Microsoft Update Catalog | On demand: each subscribed hardware id is searched at most once a day | CAB | yes |
| NVIDIA | Current lookup, plus Studio and other branches through `DriverManualLookup` | 7z SFX, `Display.Driver` only | yes (one private copy) |
| AMD | `drivers.amd.com/.../version.json` and its per-channel details (`DEV-REV` pairs) | 7z SFX | yes |
| Intel | `dsadata.intel.com/data/en/data.json` (ZIP) | The package's driver folder; installers that cannot be sliced are listed with the reason, and the PC gets them from Intel | yes (Intel's terms don't allow copies on another server) |
| Dell, HP, Lenovo | Per-model catalogs, chosen by the subscriber's SMBIOS manufacturer and model | Dell: 7z appended to the EXE; HP: SoftPaqs, often 7z self-extractors (older ones hold a CAB); Lenovo: Inno Setup, unpacked with the `inno` crate. A package's INFs that list the offer's ids all go in one bundle | yes |
| ASUS | Boards: indexed by content (each package is unpacked once and every INF inside becomes an offer). Laptops: ASUS's hardware-id lists per model | The package's INFs, as above | yes |

MSI, Gigabyte and ASRock are left out: their download sites are
bot-protected, and Detent doesn't get around that.

Each source can be switched off, and each one's storage choice can be
changed in `depot.toml`.

**Your responsibility.** Some vendors' terms (Intel's, for example) don't
allow copies of their downloads on another server; NVIDIA's allow one
private copy. A depot is meant for your own private use. Storing is on by
default, and whether to keep it on is your call. Set `store = false` for an
upstream to only list its drivers; PCs then download them from the vendor.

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
  - **Scan:** `POST /v1/inventory` leaves the inventory with the depot (a
    new or changed one starts its lookups), then `POST /v1/match` returns
    offers from what the depot knows now. What the lookups find joins the
    next scan, so the first scan after pairing can miss some drivers.
  - **Download:** fetches the bundle, then checks its SHA-256.
  - **Verify:** uses the same package checks as driver packs.
- **Which sources the PC uses** once a depot is paired:
  - **Windows Update stays local.** Its installs go through WUA on the PC.
  - **Local catalog, NVIDIA, vendor (AMD, Intel, Dell, HP, Lenovo, ASUS),
    SDIO and pack sources switch off when pairing,** because the depot
    covers them. Settings or `detent sources enable <name>` can turn them
    back on; unpairing restores every switch as it was before pairing.
    Detent does not ask the depot which upstreams it runs: a depot that
    turned one off leaves that gap until the person turns the local one on.
  - **Dedupe order:** WU > Depot > Catalog > vendors (NVIDIA, AMD, Intel,
    Dell, HP, Lenovo, ASUS) > SDIO > the person's own packs.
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
- **Pairing:** the status page's "Pair a PC" (or `detent-depot pair` on the
  server) shows the depot's address and a one-time code. In Detent, Settings
  → "Driver server" → Pair opens a card to type both in (`detent depot pair`
  on the command line). The address needs no scheme: Detent uses `https://`,
  or `http://` for this PC and private network addresses. On the same PC,
  "Open in Detent" is a `detent://pair?url=…&code=…` link that fills the card
  in. The code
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
- **Nothing is anonymous.** Every API request but `POST /v1/pair` needs the
  PC's device token, bundle downloads included, so a depot is never a
  public mirror. Each PC has its own token, stored hashed on the server;
  `detent-depot devices revoke` or the status page removes it.
- **Transport:** on the internet, run it behind a reverse proxy with
  HTTPS; on a private network (a tailnet, a LAN), plain HTTP inside it is
  fine.
- **Pairing** takes a one-time code that expires in 10 minutes. Each client
  address gets 5 tries a minute, then a lockout that doubles each time (up
  to an hour); all clients together get 20 wrong codes per 10 minutes.
- **The status page** needs a sign-in with the admin token. The session
  cookie is `HttpOnly`, `SameSite=Strict` and, when the depot's URL is
  HTTPS, `Secure`, and lasts 12 hours. Every form carries a CSRF token and
  must come from the page's own origin. Sign-in has the same limits as
  pairing. The token never appears in a URL.
- **Limits:** request bodies are capped (8 MiB for an inventory, 64 KiB
  otherwise), every request has 90 seconds to produce its response (bundle
  downloads then stream for as long as they take), and each PC may hold 4
  long-polls. Pages get a strict CSP and can't be framed, and every
  response is `nosniff`.
- **Client addresses** (for limits and logs) are the peer's, unless the
  peer is a reverse proxy listed in `trusted_proxies`; then they come from
  its header (`client_ip_header`, default `X-Forwarded-For`).
- **Binding:** run bare, the depot binds the machine's Tailscale address,
  else loopback, and refuses `0.0.0.0` unless `allow_any_address` is set,
  as the container image does: in a container, the reverse proxy's network
  or the published host address decides who can connect.
- **Everything a source sends is untrusted:** titles, URLs, archive paths. The
  rules: `UntrustedText`, no `..` and no absolute paths when slicing, size
  limits, SHA-256 checks wherever the source publishes one, and HTTPS-only
  sources with host allowlists per source.

## Running it

The depot is one program, `detent-depot`, with one data folder: `depot.toml`
(settings, written with everything commented out at first start),
`depot.sqlite`, one index file per source (`index/`), the shelf (`shelf/`),
each source's working files (`upstreams/`) and the status page's
`admin-token`. Put the data folder on a disk with room for the shelf
(100 GB by default) and the indexes (SDIO's is about 250 MB).

Run it one of two ways:

- **Behind HTTPS** on the internet: a reverse proxy (Traefik, Caddy,
  nginx) terminates TLS for `https://<your-domain>` and forwards to port
  8740. The proxy must allow responses of at least 90 seconds (long-polls
  wait up to 60) and stream large downloads without buffering them.
- **On a private network** only (a tailnet or a LAN), over plain HTTP.

### With Docker Compose

`deploy/depot/` holds a Dockerfile (Rust build, Debian slim runtime,
non-root user, one `/data` volume) and `compose.yaml`. Compose publishes
port 8740 on `127.0.0.1` for a reverse proxy on the same host (or on the
address in `DEPOT_HTTP_BIND`), and the torrent peer port on TCP and UDP:

```sh
cd deploy/depot
mkdir -p /var/lib/detent-depot        # any folder on a big disk
cat > .env <<EOF
DEPOT_URL=https://<your-domain>
DEPOT_DATA=/var/lib/detent-depot
DEPOT_UID=$(id -u)
DEPOT_GID=$(id -g)
# Behind a proxy that forwards the client address:
# DEPOT_TRUSTED_PROXIES=172.16.0.0/12
# DEPOT_CLIENT_IP_HEADER=X-Forwarded-For
EOF
docker compose up -d --build
docker compose logs depot | grep -A1 "Admin token"   # printed once, at first start
```

On a private network instead, set `DEPOT_URL=http://<private address>:8740`
and `DEPOT_HTTP_BIND=<private address>`.

The first build takes a while: it compiles the server at the lowest CPU
priority, two jobs at a time (the `CARGO_BUILD_JOBS` build argument changes
that). Then:

```sh
docker compose exec depot detent-depot admin-token      # the status page's token
docker compose exec depot detent-depot admin-token --rotate
docker compose exec depot detent-depot status           # sources, PCs, shelf
docker compose exec depot detent-depot pair             # a pairing code and link
docker compose exec depot detent-depot devices list
docker compose exec depot detent-depot devices revoke <id>
docker compose exec depot detent-depot reindex sdio
```

To update, or to pick up sources added since the last build, run
`git pull && docker compose up -d --build`. After editing
`<data>/depot.toml`, run `docker compose restart`.

Torrent peers use port 8741, TCP and UDP (DHT uses the same port). To
accept incoming peers, forward it on your router. If you change `peer_port`
in `depot.toml`, change the port mapping in `compose.yaml` to match.

### Without Docker

```sh
cargo build --release -p detent-depot
./target/release/detent-depot --data /var/lib/detent-depot serve
```

It binds the machine's Tailscale address (the first `100.64.0.0/10`
address on any interface), or `127.0.0.1` without one. `bind` in
`depot.toml` (or `--bind`) chooses another address; `0.0.0.0` and `::` are
refused unless `allow_any_address = true`. `url` (or `--url`) is the address
PCs use, for pairing links. The admin commands above work the same way,
e.g. `detent-depot --data /var/lib/detent-depot status`. They use the
database directly, so they work while the server runs.

### The status page

`<depot URL>/` shows the sources (offers, last index, last error, "Index
now"), the paired PCs (last seen, ready and pending drivers, "Revoke"), the
shelf and the torrent. Its "Pair a PC" button shows the address and the
code to type in Detent, and an "Open in Detent" link.

Sign in with the admin token. The server prints it once, at its first
start; `detent-depot admin-token` shows it again, and
`detent-depot admin-token --rotate` replaces it and signs every browser
out. Treat it like a password.

### Settings (`<data>/depot.toml`)

Every key is optional; unknown keys are an error. The first start writes
this file with every key commented out:

```toml
name = "Home depot"
# bind = "127.0.0.1"         # default: the Tailscale address, else 127.0.0.1
port = 8740
# url = "https://<your-domain>"   # the address PCs use, for pairing links
allow_any_address = false    # true in a container
# trusted_proxies = ["172.16.0.0/12"]   # reverse proxies whose header is believed
# client_ip_header = "CF-Connecting-IP" # default X-Forwarded-For
shelf_quota_gb = 100
bundle_grace_days = 14

[torrent]
upload_limit_kib = 1024      # KiB/s
seed_hours = 24
seed_ratio = 1.0
peer_port = 8741

[upstreams.intel]            # any of sdio, catalog, nvidia, amd, intel, dell, hp, lenovo
enabled = true
store = true                 # false: PCs see its drivers but fetch them from the vendor
# refresh_hours = 24
```

Settings for `serve` can also come from the environment:
`DETENT_DEPOT_BIND`, `DETENT_DEPOT_PORT`, `DETENT_DEPOT_URL`,
`DETENT_DEPOT_ALLOW_ANY_ADDRESS`, `DETENT_DEPOT_TRUSTED_PROXIES`
(comma-separated) and `DETENT_DEPOT_CLIENT_IP_HEADER`.

### API notes

- Offer ids can contain `/` and `:` (SDIO's are `sdio:<pack>/<INF path>`).
  Clients percent-encode the id as one path segment in
  `GET /v1/offers/{id}` (`sdio%3ADP_WLAN%2Fx64%2Fwifi.inf`); the server
  also accepts a raw `/`. Optional `device` and `hardware_id` query
  parameters select a specific device's offer when multiple devices share
  one offer id.
- A bundle can hold several INFs: a vendor package often has one per
  device family, and its offer lists all their ids. The manifest's `inf`
  is the one that lists the most of them; `infs` (present only when there
  is more than one) lists them all, `inf` first. The PC installs the one
  that lists the device's hardware id.
- Errors are `ApiError` JSON. 401 `bad_token` means re-pair; 429
  `too_many` means wait (a pairing lockout, or more than 4 long-polls from
  one PC).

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
  (`store = false`), or a package it cannot slice, is shown, as
  unavailable, only for devices nothing else covers. A source can say why it cannot slice a package (an
  `unsliceable` reason in its payload locator); the PC sees that reason.
- **The bundle's INF has the last word.** Once a bundle is on the shelf,
  its INF's `DriverVer` replaces the version and date the source listed
  (some sources, such as AMD, list no version), its provider fills a
  missing one, and its install sections classify whether the package is a
  real driver, a name-only null INF, or an inbox-delegating software
  wrapper (`Offer.effect`). Until then an offer without a version is ranked
  by date.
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
| `crates/depot` | Server library and the `detent-depot` binary: index, subscribers, plans, shelf, feed, HTTP API, status page, pairing, indexers. Two features: `upstreams` (the seam, bundles, `plan` and `sources/*`, which Detent on the PC uses with `default-features = false`) and `server` (default: axum, SQLite, the store, the API and the binary). |
| `crates/depot/src/sources/*` | One indexer and fetcher per source, reusing `detent_sdio` (index, extract) and `detent_catalog` (catalog, NVIDIA, CAB, 7z). |
| `crates/sources/src/depot.rs` | `DepotSource` for the app and CLI. |
| `crates/sources/src/upstreams/` | `LocalUpstreams`: the upstreams run on the PC without a depot, and `PreparingRunner`, which turns their drivers into bundles in the helper's intake folder before an install. |
| `crates/helper/src/upstream_intake.rs` | The helper's side: a bundle from the intake folder, by hash, checked from its INF alone. |
| `crates/helper/src/depot.rs` | The helper's depot lookup and download into staging. |
| `crates/cli` | `detent depot pair|status|unpair`, `detent notify`, and installing or removing the scheduled task. |

Server internals are behind two traits (`crates/depot/src/source.rs`). Each
source implements them:

- `Indexer::refresh` for scheduled full indexes, and `Indexer::for_devices`
  for on-demand lookups by hardware id or model.
- `Fetcher::fetch`, which turns a payload into a bundle on the shelf.

## Not in v1

- WSUS server-to-server sync, as a bulk alternative to catalog scraping.
- Realtek, which has no usable feed.
- Signal messages from the depot.
- Several depots per PC.
- A depot serving Detent's own updates.
