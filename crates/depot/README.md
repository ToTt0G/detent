# Detent Depot

A small driver server you run yourself, for example on a home server. Detent
works fine without one.

**Why run one**

- **One download for all your PCs.** It fetches each driver once and keeps
  only the files your PCs need.
- **It tells you.** Windows shows a notification when a new driver is ready.
- **Nothing to trust blindly.** Every PC still checks each driver itself:
  Microsoft's signature, the exact device, and that it's newer.

It's for your own PCs only, never a public mirror. Some vendors limit copies
of their drivers: see
[Your responsibility](../../docs/DEPOT.md#index-know-everything-store-nothing).

## Set it up

You need a computer that stays on, with Docker, Git and some disk space (it
keeps up to 100 GB of drivers by default).

**1. Get the code**

```sh
git clone https://github.com/ToTt0G/detent.git
cd detent/deploy/depot
mkdir -p data
```

**2. Choose the address your PCs will use**, and write it to `.env`.

*At home, on your own network or Tailscale.* Use the server's own address:

```sh
cat > .env <<EOF
DEPOT_URL=http://192.168.1.20:8740
DEPOT_HTTP_BIND=192.168.1.20
DEPOT_UID=$(id -u)
DEPOT_GID=$(id -g)
EOF
```

*Over the internet.* Use a domain with HTTPS, and a reverse proxy on the
same machine that forwards it to port 8740:

```sh
cat > .env <<EOF
DEPOT_URL=https://drivers.example.com
DEPOT_UID=$(id -u)
DEPOT_GID=$(id -g)
EOF
```

With [Caddy](https://caddyserver.com), the proxy is one line, certificate
included: `caddy reverse-proxy --from drivers.example.com --to 127.0.0.1:8740`

**3. Start it**

```sh
docker compose up -d --build
```

The first start compiles the server, which takes a while.

**4. Get the token for its web page**

```sh
docker compose exec depot detent-depot admin-token
```

Treat it like a password.

## Pair a PC

1. Open the server's address in a browser, sign in with the token and press
   **Pair a PC**. It shows an address and a code such as `ABCD-EFGH`.
2. In Detent, open **Settings**, press **Pair** next to *Driver server*, and
   type both. On the same PC, press **Open in Detent** instead.
3. Detent asks you to allow the server. Done.

A code works once, for 10 minutes. No browser at hand?
`docker compose exec depot detent-depot pair` prints one too.

The first scan after pairing can miss some drivers while the server looks
them up. Scan again a little later.

## Look after it

| To | Run in `deploy/depot` |
|---|---|
| Update it | `git pull && docker compose up -d --build` |
| See sources, PCs and disk use | `docker compose exec depot detent-depot status` |
| Remove a PC | press **Revoke** on the web page |
| Replace the token | `docker compose exec depot detent-depot admin-token --rotate` |
| Stop it | `docker compose down` (your data stays in `data/`) |

Settings such as the disk limit are in `data/depot.toml`; run
`docker compose restart` after changing them.

Everything else, from proxies and running without Docker to the security
design: [docs/DEPOT.md](../../docs/DEPOT.md).
