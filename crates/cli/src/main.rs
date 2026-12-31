//! `detent.exe`: see the `detent_cli` library for everything; this only
//! wires the process (arguments, stdio, exit code).

use std::{io::IsTerminal, process::ExitCode};

use clap::Parser;
use detent_cli::{Io, args::Command, backend_for, run, run_mcp};

fn main() -> ExitCode {
    let cli = detent_cli::args::Cli::parse();
    let backend = backend_for(&cli);
    // Never locked for longer than a write: sources and installs run on threads
    // of their own, and one that reports a problem on stderr would wait forever.
    let mut err = std::io::stderr();
    let exit = if let Command::Mcp { allow_install } = cli.command {
        run_mcp(backend, allow_install, &mut err)
    } else {
        let mut out = std::io::stdout().lock();
        // Status lines need escape codes, which an old Windows console may not
        // know (`Some(false)`); `None` is any other system.
        let err_is_tty =
            err.is_terminal() && anstyle_query::windows::enable_ansi_colors() != Some(false);
        run(
            &cli,
            backend.as_ref(),
            &mut Io {
                out: &mut out,
                err: &mut err,
                err_is_tty,
            },
        )
    };
    exit.into()
}
