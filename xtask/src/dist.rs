//! `cargo xtask dist`: Velopack packages from the Windows binaries.
//!
//! - **On Linux** (`vpk [win] pack`, cross-OS): the full `.nupkg` and the
//!   feed `releases.win.json`: everything the updater needs, for testing.
//!   No installer: Velopack can only build the MSI on Windows, and its
//!   Setup.exe installs per-user into `%LOCALAPPDATA%`, which Detent must
//!   never do (an elevated helper in a user-writable folder, REVIEW C3).
//! - **On Windows** (CI's release job): the same plus the per-machine MSI
//!   (`--msi --instLocation PerMachine` → `C:\Program Files\Detent`).
//!   Setup.exe is deleted for the same reason.
//!
//! Output: `dist/windows/pkg/` (override with `--out`). Feed signing is a
//! separate step (`cargo xtask sign-feed`) because the key is offline.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// The vpk version this tree is tested with (`dotnet tool install vpk --version …`).
pub(crate) const VPK_VERSION: &str = "1.2.161";

const EXES: &[&str] = &["detent-app.exe", "detent.exe", "detent-helper.exe"];

#[derive(Debug, Default)]
pub(crate) struct Options {
    pub(crate) no_build: bool,
    /// Where the three .exe files are (default `dist/windows`).
    pub(crate) bin_dir: Option<PathBuf>,
    pub(crate) out: Option<PathBuf>,
    /// vpk `--signTemplate` (Windows), e.g. a signtool/Artifact Signing command with `{{file}}`.
    pub(crate) sign_template: Option<String>,
    pub(crate) channel: Option<String>,
    pub(crate) release_notes: Option<PathBuf>,
}

fn vpk() -> Result<(PathBuf, Vec<(String, String)>), String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_default();
    let local = home.join(".dotnet/tools/vpk");
    let mut env = vec![
        ("DOTNET_CLI_TELEMETRY_OPTOUT".to_owned(), "1".to_owned()),
        ("DOTNET_NOLOGO".to_owned(), "1".to_owned()),
    ];
    if local.is_file() {
        if std::env::var_os("DOTNET_ROOT").is_none() {
            env.push((
                "DOTNET_ROOT".to_owned(),
                home.join(".dotnet").display().to_string(),
            ));
        }
        return Ok((local, env));
    }
    // CI: `dotnet tool install -g vpk` puts it on PATH.
    Ok((PathBuf::from("vpk"), env))
}

fn run(cmd: &mut Command) -> Result<(), String> {
    eprintln!("+ {cmd:?}");
    let s = cmd
        .status()
        .map_err(|e| format!("cannot run {cmd:?}: {e}"))?;
    if s.success() {
        Ok(())
    } else {
        Err(format!("{cmd:?} failed: {s}"))
    }
}

pub(crate) fn run_dist(repo: &Path, opt: &Options) -> Result<(), String> {
    if !opt.no_build && opt.bin_dir.is_none() {
        run(Command::new(repo.join("scripts/build-windows.sh")).current_dir(repo))?;
    }
    let bin = opt
        .bin_dir
        .clone()
        .unwrap_or_else(|| repo.join("dist/windows"));
    let out = opt
        .out
        .clone()
        .unwrap_or_else(|| repo.join("dist/windows/pkg"));
    let stage = out.join("stage");
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).map_err(|e| format!("{}: {e}", stage.display()))?;
    for exe in EXES {
        let src = bin.join(exe);
        std::fs::copy(&src, stage.join(exe)).map_err(|e| format!("{}: {e}", src.display()))?;
    }
    std::fs::copy(repo.join("LICENSE"), stage.join("LICENSE.txt"))
        .map_err(|e| format!("LICENSE: {e}"))?;

    let version = env!("CARGO_PKG_VERSION");
    let channel = opt
        .channel
        .clone()
        .unwrap_or_else(|| detent_update::CHANNEL.to_owned());
    let (vpk, env) = vpk()?;
    let mut cmd = Command::new(vpk);
    cmd.envs(env);
    if !cfg!(windows) {
        cmd.arg("[win]"); // vpk's cross-OS directive
    }
    cmd.args(["pack", "--yes", "--skip-updates"])
        .args(["--packId", detent_update::PACKAGE_ID])
        .args(["--packVersion", version])
        .arg("--packDir")
        .arg(&stage)
        .args(["--mainExe", "detent-app.exe"])
        .args(["--packTitle", "Detent"])
        .args(["--packAuthors", "The Detent project"])
        .arg("--icon")
        .arg(repo.join("assets/icon/detent.ico"))
        .args(["--channel", &channel])
        .arg("--outputDir")
        .arg(&out)
        // We apply full packages only (the helper verifies one file).
        .args(["--delta", "None"])
        // No portable zip: running from a user folder would elevate the
        // helper from a user-writable place.
        .arg("--noPortable")
        // detent_update::startup() implements the hook contract itself.
        .arg("--skipVeloAppCheck")
        .args(["--shortcuts", "StartMenuRoot"]);
    if let Some(notes) = &opt.release_notes {
        cmd.arg("--releaseNotes").arg(notes);
    }
    if cfg!(windows) {
        cmd.args(["--msi", "--instLocation", "PerMachine"]);
        if let Some(t) = &opt.sign_template {
            cmd.args(["--signTemplate", t, "--signParallel", "1"]);
        }
    } else {
        cmd.arg("--noInst");
        if opt.sign_template.is_some() {
            return Err("--sign-template is only supported on Windows (CI)".into());
        }
    }
    run(&mut cmd)?;

    // Never ship the per-user Setup.exe (see module docs).
    if let Ok(rd) = std::fs::read_dir(&out) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.ends_with("-Setup.exe") || name.ends_with("-Portable.zip") {
                let _ = std::fs::remove_file(e.path());
                eprintln!("removed {name} (per-user install; Detent ships the per-machine MSI)");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&stage);
    eprintln!(
        "\nvpk {VPK_VERSION} output in {}:\n  next: cargo xtask sign-feed {}/releases.{channel}.json --key <secret key>",
        out.display(),
        out.display()
    );
    Ok(())
}
