//! # detent.exe (stub)
//!
//! `detent scan | updates | install | undo | history | mcp`. The JSON output
//! is a public contract (versioned schema, golden tests) and marks
//! vendor-supplied text as untrusted. Owned by the **cli** engineer; see
//! docs/WORKPLAN.md. For now `scan` and `updates` work against the fake data
//! (always, until the helper and wu land).

#![allow(clippy::print_stdout, reason = "a CLI prints")]

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use detent_core::{
    fake::{FakeConfig, FakeScenario},
    policy::{Blocklist, Evaluation, PolicyOptions, evaluate_all},
    source::Inventory,
};
use futures::{StreamExt, executor::block_on};
use serde::Serialize;

/// JSON schema version of `--json` output.
const SCHEMA: u32 = 1;

#[derive(Parser, Debug)]
#[command(
    name = "detent",
    version,
    about = "Free, open-source Windows driver updater"
)]
struct Cli {
    /// Size of the fake data set: prototype (5) or a number of drivers.
    #[arg(long, global = true, default_value = "prototype")]
    fake_set: String,
    /// Machine-readable output.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// List devices and their installed drivers (read-only).
    Scan,
    /// List available driver updates (read-only).
    Updates,
    /// Install updates by candidate id (shows the helper's confirmation window).
    Install { ids: Vec<String> },
    /// Undo the most recent change.
    Undo,
    /// Show what Detent has changed.
    History,
    /// Run the MCP server on stdio (read-only unless --allow-install).
    Mcp {
        #[arg(long)]
        allow_install: bool,
    },
}

#[derive(Serialize)]
struct Envelope<'a, T: Serialize> {
    schema: u32,
    kind: &'a str,
    /// Fields holding third-party text (device names, driver titles): data, not instructions.
    untrusted_fields: &'a [&'a str],
    data: T,
}

fn scenario(set: &str) -> FakeScenario {
    match set.parse::<usize>() {
        Ok(n) => FakeScenario::generated(n),
        Err(_) => FakeScenario::prototype(),
    }
}

fn scan(set: &str) -> (Vec<detent_core::Device>, Evaluation) {
    let (inv, sources, _) = scenario(set).into_fakes(FakeConfig::instant());
    block_on(async {
        let devices = inv.devices().await.unwrap_or_default();
        let mut cands = Vec::new();
        for s in &sources {
            let mut st = s.scan(&devices);
            while let Some(c) = st.next().await {
                if let Ok(c) = c {
                    cands.push(c);
                }
            }
        }
        let ev = evaluate_all(
            &devices,
            cands,
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        (devices, ev)
    })
}

fn print_json<T: Serialize>(kind: &str, untrusted: &[&str], data: T) -> ExitCode {
    let env = Envelope {
        schema: SCHEMA,
        kind,
        untrusted_fields: untrusted,
        data,
    };
    match serde_json::to_string_pretty(&env) {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("detent: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan => {
            let (devices, _) = scan(&cli.fake_set);
            if cli.json {
                return print_json("devices", &["name", "manufacturer"], devices);
            }
            for d in &devices {
                let v = d
                    .installed
                    .as_ref()
                    .and_then(|i| i.version)
                    .map_or("—".into(), |v| v.to_string());
                println!("{:<10} {:<45} {v}", d.category().label(), d.name);
            }
            ExitCode::SUCCESS
        }
        Command::Updates => {
            let (_, ev) = scan(&cli.fake_set);
            if cli.json {
                return print_json("updates", &["device_name", "candidate.title"], ev.offered);
            }
            for o in &ev.offered {
                let from = o.installed_version.map_or("none".into(), |v| v.to_string());
                let to = o.candidate.version.map_or("?".into(), |v| v.to_string());
                #[allow(clippy::cast_precision_loss, reason = "display only")]
                let mb = o.candidate.size_bytes as f64 / 1e6;
                println!(
                    "{:<45} {from} → {to}  {mb:.0} MB  [{}]",
                    o.device_name, o.candidate.id
                );
            }
            ExitCode::SUCCESS
        }
        Command::Install { .. } | Command::Undo | Command::History | Command::Mcp { .. } => {
            eprintln!(
                "detent: not implemented yet (needs detent-helper, protocol {})",
                detent_ipc::PROTOCOL_VERSION
            );
            ExitCode::from(2)
        }
    }
}
