//! `detent-depot`: the depot server and its admin commands. See
//! `docs/DEPOT.md` ("Running it").
//!
//! The admin commands work on the data folder's database directly, so they
//! also work while the server runs; `reindex` and `devices revoke` leave a
//! request the running server picks up within seconds.

#![allow(clippy::print_stdout, reason = "a command-line tool")]

use std::{net::IpAddr, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
use detent_depot::{
    api::{self, AppState},
    config::{ALL_UPSTREAMS, Config, parse_upstream, upstream_name},
    depot::{Depot, new_pair_code, now, rfc3339},
    guard::AdminToken,
    net, page, sources,
    store::{Db, Store},
};

#[derive(Debug, Parser)]
#[command(
    name = "detent-depot",
    version,
    about = "Detent depot: a self-hosted driver server"
)]
struct Cli {
    /// Data folder: depot.toml, the database, the shelf.
    #[arg(
        long,
        env = "DETENT_DEPOT_DATA",
        default_value = "depot-data",
        global = true
    )]
    data: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Runs the server.
    Serve {
        /// Address to listen on (default: depot.toml's `bind`, else this
        /// machine's Tailscale address, else 127.0.0.1).
        #[arg(long, env = "DETENT_DEPOT_BIND")]
        bind: Option<IpAddr>,
        /// Port (default: depot.toml's `port`, 8740).
        #[arg(long, env = "DETENT_DEPOT_PORT")]
        port: Option<u16>,
        /// Allow listening on 0.0.0.0 or ::.
        #[arg(long, env = "DETENT_DEPOT_ALLOW_ANY_ADDRESS")]
        allow_any_address: bool,
        /// The URL PCs use, for pairing links.
        #[arg(long, env = "DETENT_DEPOT_URL")]
        url: Option<String>,
        /// Reverse proxies whose client-address header is believed,
        /// comma-separated addresses or ranges (e.g. `172.16.0.0/12`).
        #[arg(long, env = "DETENT_DEPOT_TRUSTED_PROXIES", value_delimiter = ',')]
        trusted_proxies: Vec<String>,
        /// The header those proxies put the client's address in (default
        /// `X-Forwarded-For`; e.g. `CF-Connecting-IP`).
        #[arg(long, env = "DETENT_DEPOT_CLIENT_IP_HEADER")]
        client_ip_header: Option<String>,
    },
    /// Prints the status page's admin token; `--rotate` replaces it (and
    /// signs every browser out).
    AdminToken {
        /// Make a new token.
        #[arg(long)]
        rotate: bool,
    },
    /// Prints the address and a one-time code to pair a PC (valid 10 minutes).
    Pair {
        /// The URL PCs use (default: as `serve` would advertise).
        #[arg(long, env = "DETENT_DEPOT_URL")]
        url: Option<String>,
    },
    /// Paired PCs.
    Devices {
        #[command(subcommand)]
        command: DevicesCommand,
    },
    /// Upstreams, PCs, the shelf, and where the status page is.
    Status {
        /// The URL PCs use (default: as `serve` would advertise).
        #[arg(long, env = "DETENT_DEPOT_URL")]
        url: Option<String>,
    },
    /// Asks the running server to index an upstream now.
    Reindex {
        /// `sdio`, `catalog`, `nvidia`, `amd`, `intel`, `dell`, `hp` or `lenovo`.
        upstream: String,
    },
}

#[derive(Debug, Subcommand)]
enum DevicesCommand {
    /// Lists paired PCs.
    List,
    /// Removes a PC; its token stops working at once.
    Revoke {
        /// The PC's id (from `devices list`).
        id: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("detent-depot: {e}");
            ExitCode::FAILURE
        }
    }
}

type Res<T> = Result<T, String>;

fn load(data: &PathBuf) -> Res<Config> {
    std::fs::create_dir_all(data).map_err(|e| format!("{}: {e}", data.display()))?;
    let data = std::fs::canonicalize(data).map_err(|e| format!("{}: {e}", data.display()))?;
    Config::load(&data).map_err(|e| e.to_string())
}

fn open_store(cfg: &Config) -> Res<Store> {
    Store::open(&cfg.db_path()).map_err(|e| e.to_string())
}

/// The URL pairing links use.
fn advertised_url(cfg: &Config, url: Option<String>) -> Res<String> {
    if let Some(u) = url.or_else(|| cfg.url.clone()) {
        return Ok(u.trim_end_matches('/').to_owned());
    }
    let ip = net::choose_bind(cfg.bind, cfg.allow_any_address, net::tailscale_address())?;
    let ip = if ip.is_unspecified() {
        net::tailscale_address().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    } else {
        ip
    };
    Ok(net::base_url(ip, cfg.port))
}

fn run(cli: Cli) -> Res<()> {
    let mut cfg = load(&cli.data)?;
    match cli.command {
        Command::Serve {
            bind,
            port,
            allow_any_address,
            url,
            trusted_proxies,
            client_ip_header,
        } => {
            if bind.is_some() {
                cfg.bind = bind;
            }
            if let Some(p) = port {
                cfg.port = p;
            }
            cfg.allow_any_address |= allow_any_address;
            if url.is_some() {
                cfg.url = url;
            }
            let trusted: Vec<String> = trusted_proxies
                .into_iter()
                .map(|c| c.trim().to_owned())
                .filter(|c| !c.is_empty())
                .collect();
            if !trusted.is_empty() {
                cfg.trusted_proxies = trusted;
            }
            if client_ip_header.is_some() {
                cfg.client_ip_header = client_ip_header;
            }
            if Config::write_template(&cfg.data_dir).map_err(|e| format!("depot.toml: {e}"))? {
                eprintln!(
                    "Wrote {} with every setting commented out.",
                    cfg.data_dir
                        .join(detent_depot::config::CONFIG_FILE)
                        .display()
                );
            }
            serve(cfg)
        }
        Command::AdminToken { rotate } => {
            let admin = AdminToken::new(&cfg.data_dir);
            let token = if rotate {
                admin.rotate().map_err(|e| e.to_string())?
            } else {
                admin.load_or_create().map_err(|e| e.to_string())?.0
            };
            println!("{token}");
            if rotate {
                eprintln!("New admin token; browsers signed in with the old one are signed out.");
            }
            Ok(())
        }
        Command::Pair { url } => {
            let base = advertised_url(&cfg, url)?;
            let store = open_store(&cfg)?;
            let code = new_pair_code(&store, now()).map_err(|e| e.to_string())?;
            println!("In Detent, open Settings, press Pair and type these:");
            println!("Address: {}", page::typed_address(&base));
            println!("Code:    {}", code.code);
            println!("Or open: {}", page::pair_link(&base, &code.code));
            println!("Works once, until {}.", rfc3339(code.expires_at));
            Ok(())
        }
        Command::Devices { command } => {
            let mut store = open_store(&cfg)?;
            match command {
                DevicesCommand::List => {
                    let subs = store.subscribers().map_err(|e| e.to_string())?;
                    if subs.is_empty() {
                        println!("No PCs paired.");
                    }
                    for s in subs {
                        println!(
                            "{}  {}  Detent {}  last seen {}  {} devices",
                            s.id,
                            s.name,
                            s.client_version,
                            page::ago(s.last_seen, now()),
                            s.inventory.map_or(0, |i| i.devices.len()),
                        );
                    }
                    Ok(())
                }
                DevicesCommand::Revoke { id } => {
                    if store.remove_subscriber(&id).map_err(|e| e.to_string())? {
                        store
                            .add_request("subscribers")
                            .map_err(|e| e.to_string())?;
                        println!("Removed {id}. Its token no longer works.");
                        Ok(())
                    } else {
                        Err(format!("no PC with id {id}"))
                    }
                }
            }
        }
        Command::Status { url } => {
            let base = advertised_url(&cfg, url)?;
            let store = open_store(&cfg)?;
            let e = |e: detent_depot::store::DbError| e.to_string();
            let rows = store.upstream_rows().map_err(e)?;
            println!("{} · Detent depot {}", cfg.name, env!("CARGO_PKG_VERSION"));
            println!("Data: {}", cfg.data_dir.display());
            println!();
            println!("Sources:");
            // Building the registry starts nothing (upstreams connect lazily).
            let built = sources::upstreams(&cfg);
            for k in ALL_UPSTREAMS {
                let r = rows.get(&k).cloned().unwrap_or_default();
                let state = match built.iter().find(|u| u.kind == k) {
                    None => {
                        println!("  {:<8} not in this build", upstream_name(k));
                        continue;
                    }
                    Some(u) if u.enabled => "on",
                    Some(_) => "off",
                };
                println!(
                    "  {:<8} {state:<3} {:>8} offers  indexed {}{}",
                    upstream_name(k),
                    r.offers,
                    r.last_indexed.map_or_else(|| "never".into(), rfc3339),
                    r.last_error
                        .map_or_else(String::new, |e| format!("  error: {e}")),
                );
            }
            let subs = store.subscribers().map_err(e)?;
            let bundles = store.bundles().map_err(e)?;
            let used: u64 = bundles.iter().map(|b| b.size_bytes).sum();
            println!();
            println!("PCs: {}", subs.len());
            println!(
                "Shelf: {} bundles, {} of {}",
                bundles.len(),
                page::bytes(used),
                page::bytes(cfg.shelf_quota_bytes())
            );
            println!();
            println!("Status page: {base}/ (sign in with `detent-depot admin-token`)");
            Ok(())
        }
        Command::Reindex { upstream } => {
            let k = parse_upstream(&upstream)
                .ok_or_else(|| format!("unknown upstream {upstream:?}"))?;
            let store = open_store(&cfg)?;
            store
                .add_request(&format!("reindex:{}", upstream_name(k)))
                .map_err(|e| e.to_string())?;
            println!(
                "Queued; the running server starts indexing {} within seconds.",
                upstream_name(k)
            );
            Ok(())
        }
    }
}

fn serve(cfg: Config) -> Res<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    let ip = net::choose_bind(cfg.bind, cfg.allow_any_address, net::tailscale_address())?;
    let base = advertised_url(&cfg, None)?;
    if ip.is_unspecified() && cfg.url.is_none() {
        tracing::warn!(
            "listening on {ip} without a url: pairing links use {base}; set DETENT_DEPOT_URL"
        );
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let store = open_store(&cfg)?;
        let db = Db::new(store);
        let ups = sources::upstreams(&cfg);
        for u in &ups {
            tracing::info!(
                "source {}: {}{}",
                upstream_name(u.kind),
                if u.enabled { "on" } else { "off" },
                if u.store { "" } else { ", payloads not stored" }
            );
        }
        if ups.is_empty() {
            tracing::warn!("this build has no sources yet");
        }
        let proxies = cfg.proxies()?;
        let (admin, created) = AdminToken::new(&cfg.data_dir)
            .load_or_create()
            .map_err(|e| format!("admin token: {e}"))?;
        if created {
            // Printed once, at first start; `detent-depot admin-token`
            // shows it again.
            eprintln!("Admin token for the status page at {base}/ (shown once):\n{admin}");
        }
        drop(admin);
        let port = cfg.port;
        let depot = Depot::new(cfg, db, ups).await.map_err(|e| e.to_string())?;
        depot.start();
        let listener = tokio::net::TcpListener::bind((ip, port))
            .await
            .map_err(|e| format!("listening on {}: {e}", net::base_url(ip, port)))?;
        tracing::info!("listening on {}", net::base_url(ip, port));
        let state = AppState::new(depot, base, proxies);
        api::serve(listener, state, shutdown())
            .await
            .map_err(|e| e.to_string())
    })
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    tracing::info!("shutting down");
}
