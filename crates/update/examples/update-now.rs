//! Stands in for the app in CI's update test
//! (scripts/win-tests/self-update.ps1): what a person's "Check for updates"
//! and "Update to X" do, without the window. Copied into the installed
//! `current\` folder, where the app is.
//!
//! ```text
//! update-now             check, download, apply; exits 0 when the helper took over
//! update-now --corrupt   the same, with a byte of the download changed before apply
//! ```
//!
//! Prints one line; exits 1 when the update was refused (nothing changed).

#![allow(clippy::print_stdout, reason = "a test tool prints its verdict")]

use std::process::ExitCode;

use detent_update::{Check, Config, Updater};

fn update(corrupt: bool) -> Result<String, String> {
    let updater = Updater::new(Config::installed());
    let offer = match updater.check().map_err(|e| format!("check: {e}"))? {
        Check::Available(offer) => offer,
        other => return Err(format!("nothing to install: {other:?}")),
    };
    let ready = updater
        .download(&offer, &mut |_, _| {})
        .map_err(|e| format!("download: {e}"))?;
    if corrupt {
        let mut bytes = std::fs::read(&ready.package).map_err(|e| e.to_string())?;
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        std::fs::write(&ready.package, bytes).map_err(|e| e.to_string())?;
    }
    updater
        .apply(&ready, true)
        .map_err(|e| format!("apply: {e}"))?;
    Ok(format!("the helper took over for {}", offer.version()))
}

fn main() -> ExitCode {
    match update(std::env::args().any(|a| a == "--corrupt")) {
        Ok(msg) => {
            println!("OK {msg}");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            println!("REFUSED {msg}");
            ExitCode::FAILURE
        }
    }
}
