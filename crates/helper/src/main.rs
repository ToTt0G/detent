//! # detent-helper.exe
//!
//! The only elevated Detent code: see the library docs (`src/lib.rs`) and
//! docs/THREAT_MODEL.md. Started by the app or CLI through UAC; GUI
//! subsystem (no console window); logs to `%ProgramData%\Detent\helper.log`.
//!
//! Exit codes: 0 idle exit, 2 bad command line, 3 not elevated, 4 setup
//! failed (see the log), 5 another helper already serves this session.

#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    detent_helper::log::log_panics();
    let args = match detent_helper::args::parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            detent_helper::log::line(format!("bad command line: {e}"));
            std::process::exit(2);
        }
    };
    std::process::exit(run(&args));
}

#[cfg(windows)]
fn run(args: &detent_helper::args::Args) -> i32 {
    detent_helper::sys::run(args)
}

#[cfg(not(windows))]
fn run(_args: &detent_helper::args::Args) -> i32 {
    detent_helper::log::line(
        "detent-helper runs only on Windows; on other systems its logic is tested with `cargo test -p detent-helper`",
    );
    2
}
