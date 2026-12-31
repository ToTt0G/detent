//! # detent-cli
//!
//! `detent.exe`, the lightweight Detent for people, scripts and AI agents:
//!
//! ```text
//! detent scan [--problems-only] [--category <name>…] [--query <text>]
//!        | updates [--category <name>…] [--query <text>]
//!        | install <id>… [--all] [--skip <id|category>…] [--category <name>…] [--dry-run]
//!        | undo [<batch>] | history [--limit <n>] | mcp [--allow-install]
//!        | depot pair <link | url code> | depot status | depot unpair
//!        | sources list | enable <name> | disable <name>
//!        | sources nvidia <game-ready|studio|off> | sources packs list|add|remove <folder>
//!        | ignored list | add <device> | remove <device>
//!        | notify [--install-task | --remove-task]
//!        | completions <bash|zsh|fish|powershell|elvish>
//! ```
//!
//! - [`args`]: the command line (clap).
//! - [`backend`]: the one seam: this PC (`detent-wu` + the helper) or fake data.
//! - [`ops`]: what each command does, shared by the CLI and the MCP server.
//! - [`views`]: the `--json` contract (versioned, JSON Schema in `schema/`).
//! - [`human`]: output for people.
//! - [`mcp`]: `detent mcp`, an MCP server on stdio (`rmcp`).
//! - [`depot`]: `detent depot` and `detent notify` (the person's own driver
//!   server; not offered over MCP).
//! - [`sources`] and [`ignored`]: the settings the command line can change
//!   (not offered over MCP).
//!
//! The CLI never runs elevated and never installs anything itself: installs
//! and rollbacks are requests to the elevated helper, which shows its own
//! confirmation window. See docs/CLI.md.

#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod args;
pub mod backend;
pub mod depot;
pub mod error;
pub mod human;
pub mod ignored;
pub mod mcp;
pub mod ops;
pub mod sources;
pub mod time;
pub mod views;

use std::{io::Write, sync::Arc};

use detent_ipc::ClientKind;
use detent_sources::NvidiaChannel;

use crate::{
    args::{Cli, Command, DepotCommand, IgnoredCommand, NvidiaArg, PacksCommand, SourcesCommand},
    backend::{Backend, FakeBackend, SystemBackend},
    error::{CliError, Exit},
    ops::{InstallOptions, Request},
    views::{DeviceStatus, Document, Envelope, ErrorData, InstallEventData, InstallEventJson},
};

/// Where output goes. Progress and errors for people go to `err`; results
/// (and every JSON document) go to `out`.
pub struct Io<'a> {
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    /// `err` is a terminal: show a live status line during searches
    /// and installs.
    pub err_is_tty: bool,
}

impl std::fmt::Debug for Io<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Io")
            .field("err_is_tty", &self.err_is_tty)
            .finish_non_exhaustive()
    }
}

/// The backend the arguments ask for.
#[must_use]
pub fn backend_for(cli: &Cli) -> Arc<dyn Backend> {
    match cli.fake {
        Some(set) => {
            let mut b = FakeBackend::new(set, cli.fake_timing);
            if cli.test_helper {
                b = b.with_test_helper();
            }
            // `depot`, `notify`, `sources` and `ignored` change only this
            // file with --fake.
            if let Some(p) = std::env::var_os("DETENT_SETTINGS") {
                b = b.with_settings_file(p.into());
            }
            Arc::new(b)
        }
        None => Arc::new(SystemBackend),
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, CliError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| CliError::error(format!("Couldn't start: {e}")))
}

/// Runs one command (not `mcp`, which needs stdio: see [`run_mcp`]).
pub fn run(cli: &Cli, backend: &dyn Backend, io: &mut Io<'_>) -> Exit {
    let label = backend.label();
    let result = runtime().and_then(|rt| rt.block_on(command(cli, backend, io)));
    match result {
        Ok(exit) => exit,
        Err(e) => {
            // `install --json` is JSON lines: its error is one line too.
            let lines = matches!(cli.command, Command::Install(_));
            report_error(cli.json, lines, &label, &e, io);
            e.exit
        }
    }
}

/// Prints a failure: a JSON `error` document on stdout with `--json`, else
/// one line on stderr.
fn report_error(json: bool, compact: bool, label: &str, e: &CliError, io: &mut Io<'_>) {
    if json {
        let data = ErrorData {
            error: e.exit,
            exit_code: e.exit.code(),
            message: e.message.clone(),
        };
        let _ = print_doc(io.out, label, data, !compact);
    } else {
        let _ = writeln!(io.err, "detent: {}", human::clean(&e.message));
    }
}

fn print_doc<D: Document>(
    out: &mut dyn Write,
    label: &str,
    data: D,
    pretty: bool,
) -> Result<(), CliError> {
    let env = Envelope::new(label, data);
    let s = if pretty {
        serde_json::to_string_pretty(&env)
    } else {
        serde_json::to_string(&env)
    }
    .map_err(|e| CliError::error(format!("Couldn't encode the result: {e}")))?;
    writeln!(out, "{s}").map_err(|e| CliError::error(format!("Couldn't write output: {e}")))
}

fn write(out: &mut dyn Write, s: &str) -> Result<(), CliError> {
    out.write_all(s.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| CliError::error(format!("Couldn't write output: {e}")))
}

/// Searches every source. On a terminal, a status line says how far it is; it
/// is gone when this returns, also after a failure.
async fn search(
    cli: &Cli,
    backend: &dyn Backend,
    io: &mut Io<'_>,
) -> Result<ops::Search, CliError> {
    if cli.json || !io.err_is_tty {
        return ops::search(backend).await;
    }
    let err = &mut *io.err;
    // The status line is a nicety: failing to draw it must not stop a search.
    let result = ops::search_with(backend, |p| {
        let line = human::searching(&p);
        let _ = write(err, &format!("{}{line}", human::CLEAR_LINE));
    })
    .await;
    let _ = write(err, human::CLEAR_LINE);
    result
}

async fn command(cli: &Cli, backend: &dyn Backend, io: &mut Io<'_>) -> Result<Exit, CliError> {
    let label = backend.label();
    match &cli.command {
        Command::Scan(a) => {
            let filter = ops::DeviceFilter {
                categories: ops::parse_categories(&a.category)?,
                statuses: if a.problems_only {
                    vec![DeviceStatus::NeedsDriver, DeviceStatus::Problem]
                } else {
                    Vec::new()
                },
                query: a.query.clone(),
            };
            let only_problems = a.problems_only && a.category.is_empty() && a.query.is_none();
            let data = ops::scan(backend, &filter).await?;
            if cli.json {
                print_doc(io.out, &label, data, true)?;
            } else {
                write(io.out, &human::scan(&data, only_problems))?;
            }
            Ok(Exit::Ok)
        }
        Command::Updates(a) => {
            let filter = ops::UpdateFilter {
                categories: ops::parse_categories(&a.category)?,
                query: a.query.clone(),
            };
            let data = search(cli, backend, io).await?.updates_data(&filter);
            if cli.json {
                print_doc(io.out, &label, data, true)?;
            } else {
                write(io.out, &human::updates(&data))?;
            }
            Ok(Exit::Ok)
        }
        Command::Install(a) => {
            // Fail before a minute-long search if installing can't work here.
            // A dry run needs no helper.
            if !a.dry_run {
                backend.runner(ClientKind::Cli)?;
            }
            ops::parse_categories(&a.category)?;
            let search = search(cli, backend, io).await?;
            for w in &search.warnings {
                if !cli.json {
                    write(io.err, &format!("Note: {}\n", human::clean(&w.message)))?;
                }
            }
            let request = Request {
                ids: a.ids.clone(),
                all: a.all,
                categories: a.category.clone(),
                skip: a.skip.clone(),
            };
            if a.dry_run {
                let data = ops::plan_data(&search, &request)?;
                if cli.json {
                    print_doc(io.out, &label, data, false)?;
                } else {
                    write(io.out, &human::plan(&data))?;
                }
                return Ok(Exit::Ok);
            }
            let plan = ops::plan(&search.evaluation.offered, &request)?;
            if plan.items.is_empty() {
                // Not an error: everything asked for was skipped or excluded.
                if cli.json {
                    print_doc(
                        io.out,
                        &label,
                        InstallEventData(InstallEventJson::plan(&plan)),
                        false,
                    )?;
                    print_doc(io.out, &label, views::InstallData::empty(), false)?;
                } else {
                    write(io.out, "Nothing to install.\n")?;
                }
                return Ok(Exit::Ok);
            }
            let mut progress = human::Progress::new(io.err_is_tty);
            let mut io_err = None;
            let opts = InstallOptions {
                retry_once: !a.no_retry,
                client: ClientKind::Cli,
            };
            let json = cli.json;
            let installed = {
                let out = &mut *io.out;
                let err = &mut *io.err;
                ops::install(backend, &plan, opts, |e| {
                    let r = if json {
                        print_doc(out, &label, InstallEventData(e), false)
                    } else {
                        write(err, &progress.render(&e))
                    };
                    if let Err(e) = r {
                        io_err.get_or_insert(e);
                    }
                })
                .await?
            };
            if let Some(e) = io_err {
                return Err(e);
            }
            if json {
                print_doc(io.out, &label, installed.data, false)?;
            } else {
                write(io.err, &progress.finish())?;
                write(io.out, &human::installed(&installed.data))?;
            }
            Ok(installed.exit)
        }
        Command::Undo { batch } => {
            let (data, exit) = ops::undo(backend, *batch, ClientKind::Cli).await?;
            if cli.json {
                print_doc(io.out, &label, data, true)?;
            } else {
                write(io.out, &human::undone(&data))?;
            }
            Ok(exit)
        }
        Command::History { limit } => {
            let mut data = ops::history(backend)?;
            if let Some(n) = limit {
                data.entries.truncate(n.get());
            }
            if cli.json {
                print_doc(io.out, &label, data, true)?;
            } else {
                write(io.out, &human::history(&data))?;
            }
            Ok(Exit::Ok)
        }
        Command::Depot(d) => {
            let (data, action) = match d {
                DepotCommand::Pair { link } => {
                    (depot::pair(backend, link)?, human::DepotAction::Pair)
                }
                DepotCommand::Status => (depot::status(backend)?, human::DepotAction::Status),
                DepotCommand::Unpair => (depot::unpair(backend)?, human::DepotAction::Unpair),
            };
            if cli.json {
                print_doc(io.out, &label, data, true)?;
            } else {
                write(io.out, &human::depot(&data, action))?;
            }
            Ok(Exit::Ok)
        }
        Command::Ignored(c) => {
            let data = match c {
                IgnoredCommand::List => ignored::list(backend),
                IgnoredCommand::Add { device } => ignored::add(backend, device).await?,
                IgnoredCommand::Remove { device } => ignored::remove(backend, device).await?,
            };
            if cli.json {
                print_doc(io.out, &label, data, true)?;
            } else {
                write(io.out, &human::ignored(&data))?;
            }
            Ok(Exit::Ok)
        }
        Command::Sources(c) => {
            let data = match c {
                SourcesCommand::List => sources::list(backend),
                SourcesCommand::Enable { name } => sources::set(backend, name, true)?,
                SourcesCommand::Disable { name } => sources::set(backend, name, false)?,
                SourcesCommand::Nvidia { channel } => {
                    let channel = match channel {
                        NvidiaArg::GameReady => NvidiaChannel::GameReady,
                        NvidiaArg::Studio => NvidiaChannel::Studio,
                        NvidiaArg::Off => NvidiaChannel::Off,
                    };
                    sources::set_nvidia(backend, channel)?
                }
                SourcesCommand::Packs(c) => {
                    let data = match c {
                        PacksCommand::List => sources::packs(backend),
                        PacksCommand::Add { folder } => sources::add_pack(backend, folder)?,
                        PacksCommand::Remove { folder } => sources::remove_pack(backend, folder)?,
                    };
                    if cli.json {
                        print_doc(io.out, &label, data, true)?;
                    } else {
                        write(io.out, &human::pack_folders(&data))?;
                    }
                    return Ok(Exit::Ok);
                }
            };
            if cli.json {
                print_doc(io.out, &label, data, true)?;
            } else {
                write(io.out, &human::sources(&data))?;
            }
            Ok(Exit::Ok)
        }
        Command::Notify(a) => {
            let data = depot::notify(backend, a, || {
                futures::executor::block_on(ops::devices(backend))
            })?;
            if cli.json {
                print_doc(io.out, &label, data, true)?;
            } else {
                write(io.out, &human::notify(&data))?;
            }
            Ok(Exit::Ok)
        }
        Command::Completions { shell } => {
            // A script, not a document: --json changes nothing.
            io.out
                .write_all(&args::completions(*shell))
                .and_then(|()| io.out.flush())
                .map_err(|e| CliError::error(format!("Couldn't write output: {e}")))?;
            Ok(Exit::Ok)
        }
        Command::Mcp { .. } => Err(CliError::usage("mcp runs on stdio; use run_mcp")),
    }
}

/// `detent mcp`: serves until the client disconnects. Errors go to stderr
/// (stdout belongs to the protocol).
pub fn run_mcp(backend: Arc<dyn Backend>, allow_install: bool, err: &mut dyn Write) -> Exit {
    let r = runtime().and_then(|rt| rt.block_on(mcp::serve_stdio(backend, allow_install)));
    match r {
        Ok(()) => Exit::Ok,
        Err(e) => {
            let _ = writeln!(err, "detent: {}", human::clean(&e.message));
            e.exit
        }
    }
}
