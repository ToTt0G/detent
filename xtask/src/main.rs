//! `cargo xtask <task>`:
//!
//! | Task | What |
//! |---|---|
//! | `build-windows` | `scripts/build-windows.sh`: the three .exe files into `dist/windows/` |
//! | `dist [--no-build] [--bin-dir D] [--out D] [--channel C] [--release-notes F] [--version V] [--sign-template T] [--azure-sign-file F]` | Velopack package + feed (Linux), plus the per-machine MSI (Windows) |
//! | `zip` | `dist/detent-<ver>-windows-x64.zip` of the bare binaries |
//! | `icons [--check]` | PNGs + `detent.ico` from `assets/icon/*.svg` |
//! | `keygen --dev` / `keygen --out DIR` | minisign feed key (dev / release ceremony) |
//! | `refresh-feed FEED` | re-hash packages listed in FEED (after SignPath changed them) |
//! | `sign-feed FEED [--key FILE] [--channel C]` | `FEED.minisig` with the trusted comment the updater requires |

#![allow(clippy::print_stdout, reason = "a build tool prints")]

mod dist;
mod icons;
mod keys;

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

fn run(cmd: &mut Command) -> Result<(), String> {
    match cmd.status() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("{cmd:?} failed: {s}")),
        Err(e) => Err(format!("cannot run {cmd:?}: {e}")),
    }
}

fn build_windows() -> Result<(), String> {
    run(Command::new(repo().join("scripts/build-windows.sh")).current_dir(repo()))
}

fn zip() -> Result<(), String> {
    build_windows()?;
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

/// Minimal flag parsing: `--flag value` pairs and bare switches.
struct Args(Vec<String>);

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        let before = self.0.len();
        self.0.retain(|a| a != name);
        self.0.len() != before
    }
    fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        let Some(i) = self.0.iter().position(|a| a == name) else {
            return Ok(None);
        };
        if i + 1 >= self.0.len() {
            return Err(format!("{name} needs a value"));
        }
        let v = self.0.remove(i + 1);
        self.0.remove(i);
        Ok(Some(v))
    }
    fn positional(&mut self) -> Option<String> {
        let i = self.0.iter().position(|a| !a.starts_with("--"))?;
        Some(self.0.remove(i))
    }
    fn done(&self) -> Result<(), String> {
        match self.0.first() {
            Some(a) => Err(format!("unexpected argument {a:?}")),
            None => Ok(()),
        }
    }
}

const USAGE: &str = "usage: cargo xtask <build-windows | dist | zip | icons [--check] | refresh-feed FEED | keygen (--dev | --out DIR) | sign-feed FEED [--key FILE] [--channel C]>";

fn main() -> ExitCode {
    let mut all = std::env::args().skip(1);
    let task = all.next();
    let mut a = Args(all.collect());
    let result = (|| match task.as_deref() {
        Some("build-windows") => build_windows(),
        Some("zip") => zip(),
        Some("dist") => {
            let opt = dist::Options {
                no_build: a.flag("--no-build"),
                bin_dir: a.value("--bin-dir")?.map(PathBuf::from),
                out: a.value("--out")?.map(PathBuf::from),
                sign_template: a.value("--sign-template")?,
                azure_sign_file: a.value("--azure-sign-file")?.map(PathBuf::from),
                channel: a.value("--channel")?,
                release_notes: a.value("--release-notes")?.map(PathBuf::from),
                version: a.value("--version")?,
            };
            a.done()?;
            dist::run_dist(&repo(), &opt)
        }
        Some("refresh-feed") => {
            let feed = a.positional().ok_or("refresh-feed needs the feed file")?;
            a.done()?;
            dist::refresh_feed(Path::new(&feed))
        }
        Some("icons") => {
            let check = a.flag("--check");
            a.done()?;
            icons::run(&repo(), check)
        }
        Some("keygen") => {
            let dev = a.flag("--dev");
            let out = a.value("--out")?.map(PathBuf::from);
            a.done()?;
            keys::keygen(&repo(), dev, out)
        }
        Some("sign-feed") => {
            let key = a.value("--key")?.map(PathBuf::from);
            let channel = a
                .value("--channel")?
                .unwrap_or_else(|| detent_update::CHANNEL.to_owned());
            let feed = a.positional().ok_or("sign-feed needs the feed file")?;
            a.done()?;
            keys::sign_feed(Path::new(&feed), key.as_deref(), &channel)
        }
        _ => Err(USAGE.to_owned()),
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}
