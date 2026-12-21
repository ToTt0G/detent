//! `detent.exe`: see the `detent_cli` library for everything; this only
//! wires the process (arguments, stdio, exit code).

use std::{io::IsTerminal, process::ExitCode};

use clap::Parser;
use detent_cli::{Io, args::Command, backend_for, run, run_mcp};

fn main() -> ExitCode {
    let cli = detent_cli::args::Cli::parse();
    let backend = backend_for(&cli);
    let mut err = std::io::stderr().lock();
    let exit = if let Command::Mcp { allow_install } = cli.command {
        run_mcp(backend, allow_install, &mut err)
    } else {
        let mut out = std::io::stdout().lock();
        let err_is_tty = std::io::stderr().is_terminal();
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
