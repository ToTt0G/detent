//! # detent-helper.exe
//!
//! The only elevated Detent code: see the library docs (`src/lib.rs`) and
//! docs/THREAT_MODEL.md. Started by the app or CLI through UAC; GUI
//! subsystem (no console window); logs to `%ProgramData%\Detent\helper.log`.
//!
//! Exit codes: 0 idle exit, 2 bad command line, 3 not elevated, 4 setup
//! failed (see the log), 5 another helper already serves this session.
//! Started with `detent-update`'s arguments it applies an app update
//! instead (`detent_update::helper_entry`: 0 done, 1 failed, 2 bad
//! arguments); with any others it first puts right an update that was cut
//! short (`detent_update::apply::recover_at_start`).

#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    if let Err(e) = detent_helper::sys::security::restrict_dll_search() {
        detent_helper::log::line(format!("SetDefaultDllDirectories failed: {e}"));
        std::process::exit(4);
    }
    detent_helper::log::log_panics();
    // Applying an app update is a different job of this binary
    // (`detent-update`'s own arguments); it must run before our own
    // argument parsing, which would reject them.
    #[cfg(windows)]
    if let Some(code) = detent_update::helper_entry(
        std::env::args_os().skip(1),
        detent_helper::sys::prepare_update,
    ) {
        std::process::exit(code);
    }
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
