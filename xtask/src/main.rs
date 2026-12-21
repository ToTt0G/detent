//! `cargo xtask <task>`: build-windows, dist, icons.

#![allow(clippy::print_stdout, reason = "a build tool prints")]

use std::{
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

fn run(cmd: &mut Command) -> ExitCode {
    match cmd.status() {
        Ok(s) if s.success() => ExitCode::SUCCESS,
        Ok(s) => {
            eprintln!("xtask: {cmd:?} failed: {s}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("xtask: cannot run {cmd:?}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn build_windows() -> ExitCode {
    run(Command::new(repo().join("scripts/build-windows.sh")).current_dir(repo()))
}

fn dist() -> ExitCode {
    let code = build_windows();
    if code != ExitCode::SUCCESS {
        return code;
    }
    let dir = repo().join("dist/windows");
    let zip = repo().join(format!(
        "dist/detent-{}-windows-x64.zip",
        env!("CARGO_PKG_VERSION")
    ));
    run(Command::new("python3")
        .args(["-I", "-m", "zipfile", "-c"])
        .arg(&zip)
        .args([
            "detent-app.exe",
            "detent.exe",
            "detent-helper.exe",
            "SHA256SUMS",
        ])
        .current_dir(dir))
}

fn icons() -> ExitCode {
    let ico = repo().join("assets/icon/detent.ico");
    match std::fs::read(&ico) {
        Ok(b) if b.len() >= 6 && b[..4] == [0, 0, 1, 0] => {
            let count = u16::from_le_bytes([b[4], b[5]]);
            println!(
                "{}: {count} images; embedded in detent-app.exe and detent.exe via build.rs",
                ico.display()
            );
            println!(
                "Regenerating PNG/ICO from detent.svg is not automated yet (see assets/icon)."
            );
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("xtask: {} is missing or not an .ico", ico.display());
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("build-windows") => build_windows(),
        Some("dist") => dist(),
        Some("icons") => icons(),
        _ => {
            eprintln!("usage: cargo xtask <build-windows | dist | icons>");
            ExitCode::FAILURE
        }
    }
}
