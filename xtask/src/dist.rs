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
//!
//! `--version` replaces the package version (the workspace's by default).
//! CI's test builds use it to mark their MSI as a prerelease of the last
//! release (`0.2.1-ci.17`); see docs/RELEASING.md, "Test builds".

use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// The vpk version this tree is tested with (`dotnet tool install vpk --version …`).
pub(crate) const VPK_VERSION: &str = "1.2.161";

const EXES: &[&str] = &["detent-app.exe", "detent.exe", "detent-helper.exe"];

/// Licence texts shipped next to the binaries (repo path → package path):
/// the GPL for Detent itself, and the SIL OFL 1.1 for each font family
/// embedded in `detent-app.exe` (the OFL requires its text to travel with
/// the fonts).
const LICENCES: &[(&str, &str)] = &[
    ("LICENSE", "LICENSE.txt"),
    (
        "crates/app/assets/fonts/OFL-BricolageGrotesque.txt",
        "licenses/OFL-BricolageGrotesque.txt",
    ),
    (
        "crates/app/assets/fonts/OFL-InstrumentSans.txt",
        "licenses/OFL-InstrumentSans.txt",
    ),
];

#[derive(Debug, Default)]
pub(crate) struct Options {
    pub(crate) no_build: bool,
    /// Where the three .exe files are (default `dist/windows`).
    pub(crate) bin_dir: Option<PathBuf>,
    pub(crate) out: Option<PathBuf>,
    /// vpk `--signTemplate` (Windows), e.g. a signtool/Artifact Signing command with `{{file}}`.
    pub(crate) sign_template: Option<String>,
    /// vpk `--azureTrustedSignFile` (Windows): Artifact Signing metadata JSON.
    pub(crate) azure_sign_file: Option<PathBuf>,
    pub(crate) channel: Option<String>,
    pub(crate) release_notes: Option<PathBuf>,
    /// Package version instead of the workspace's (CI test builds).
    pub(crate) version: Option<String>,
}

/// The package version: `requested` if given (a SemVer 2 version without
/// build metadata, which NuGet and the feed would drop), else the workspace's.
fn pack_version(requested: Option<&str>) -> Result<String, String> {
    let Some(v) = requested else {
        return Ok(env!("CARGO_PKG_VERSION").to_owned());
    };
    let parsed = semver::Version::parse(v).map_err(|e| format!("--version {v:?}: {e}"))?;
    if !parsed.build.is_empty() {
        return Err(format!("--version {v:?}: no build metadata (+...), please"));
    }
    Ok(parsed.to_string())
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
    for (src, dst) in LICENCES {
        let to = stage.join(dst);
        if let Some(dir) = to.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::copy(repo.join(src), &to).map_err(|e| format!("{src}: {e}"))?;
    }

    let version = pack_version(opt.version.as_deref())?;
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
        .args(["--packVersion", &version])
        .arg("--packDir")
        .arg(&stage)
        .args(["--mainExe", "detent-app.exe"])
        // x64 only for now (PLAN §1); without it vpk assumes x86.
        .args(["--runtime", "win-x64"])
        .args(["--packTitle", "Detent"])
        .args(["--packAuthors", "The Detent project"])
        .arg("--icon")
        .arg(repo.join("assets/icon/detent.ico"))
        .args(["--channel", &channel])
        .arg("--outputDir")
        .arg(&out)
        // We apply full packages only (the helper verifies one file).
        .args(["--delta", "None"])
        // detent_update::startup() implements the hook contract itself.
        .arg("--skipVeloAppCheck")
        .args(["--shortcuts", "StartMenuRoot"]);
    if let Some(notes) = &opt.release_notes {
        cmd.arg("--releaseNotes").arg(notes);
    }
    // vpk refuses --noPortable together with --noInst, so Linux skips the
    // installer and Windows the portable zip; whatever per-user artefact is
    // left (portable zip, Setup.exe) is deleted below: running from a user
    // folder would elevate the helper from a user-writable place.
    if cfg!(windows) {
        cmd.args(["--noPortable", "--msi", "--instLocation", "PerMachine"]);
        if let Some(t) = &opt.sign_template {
            cmd.args(["--signTemplate", t, "--signParallel", "1"]);
        }
        if let Some(f) = &opt.azure_sign_file {
            cmd.arg("--azureTrustedSignFile").arg(f);
        }
    } else {
        cmd.arg("--noInst");
        if opt.sign_template.is_some() || opt.azure_sign_file.is_some() {
            return Err("signing during pack is only supported on Windows (CI)".into());
        }
    }
    let packed = run(&mut cmd);
    let _ = std::fs::remove_dir_all(&stage);
    packed?;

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
    // The legacy `RELEASES` index is for old Squirrel clients; ours reads
    // the JSON feed only, and a second index would go stale after
    // `refresh-feed`.
    let _ = std::fs::remove_file(out.join("RELEASES"));
    prune_assets(&out.join(format!("assets.{channel}.json")))?;
    eprintln!(
        "\nvpk {VPK_VERSION} output in {}:\n  next: cargo xtask sign-feed {}/releases.{channel}.json --key <secret key>",
        out.display(),
        out.display()
    );
    Ok(())
}

/// Drops entries for files we deleted from vpk's `assets.<channel>.json`.
fn prune_assets(path: &Path) -> Result<(), String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Ok(());
    };
    let dir = path.parent().ok_or("assets file has no folder")?;
    let mut json: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let list = json
        .as_array_mut()
        .ok_or_else(|| format!("{}: not a list", path.display()))?;
    list.retain(|a| {
        a.get("RelativeFileName")
            .and_then(|v| v.as_str())
            .is_some_and(|n| dir.join(n).is_file())
    });
    let out = serde_json::to_string(&json).map_err(|e| e.to_string())?;
    std::fs::write(path, out).map_err(|e| format!("{}: {e}", path.display()))
}

/// `refresh-feed FEED`: recomputes `Size`, `SHA1` and `SHA256` of every asset
/// whose package sits next to the feed. Needed when packages were changed
/// after `vpk pack` (SignPath signs the executables inside the .nupkg).
/// Sign the feed afterwards.
pub(crate) fn refresh_feed(feed: &Path) -> Result<(), String> {
    use sha1::Sha1;
    use sha2::{Digest, Sha256};
    let dir = feed.parent().ok_or("feed has no folder")?;
    let text = std::fs::read_to_string(feed).map_err(|e| format!("{}: {e}", feed.display()))?;
    let mut json: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let assets = json
        .get_mut("Assets")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("feed has no Assets")?;
    for a in assets {
        let Some(name) = a
            .get("FileName")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
        else {
            continue;
        };
        if name.is_empty()
            || name.contains(['/', '\\', ':'])
            || name.starts_with('.')
            || name.chars().any(char::is_control)
        {
            return Err(format!("unexpected file name {name:?}"));
        }
        let Ok(bytes) = std::fs::read(dir.join(&name)) else {
            eprintln!("skipping {name}: not in {}", dir.display());
            continue;
        };
        let hex = |d: &[u8]| d.iter().map(|b| format!("{b:02X}")).collect::<String>();
        a["Size"] = serde_json::json!(bytes.len());
        a["SHA1"] = serde_json::json!(hex(&Sha1::digest(&bytes)));
        a["SHA256"] = serde_json::json!(hex(&Sha256::digest(&bytes)));
        eprintln!("refreshed {name}");
    }
    let out = serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?;
    std::fs::write(feed, out).map_err(|e| format!("{}: {e}", feed.display()))
}

#[cfg(test)]
mod tests {
    use super::pack_version;

    #[test]
    fn pack_version_defaults_to_the_workspace_and_checks_overrides() {
        assert_eq!(pack_version(None).unwrap(), env!("CARGO_PKG_VERSION"));
        assert_eq!(pack_version(Some("0.2.1-ci.17")).unwrap(), "0.2.1-ci.17");
        assert!(pack_version(Some("0.2")).is_err());
        assert!(pack_version(Some("0.2.1-ci.1+abc")).is_err());
        assert!(pack_version(Some("v0.2.2")).is_err());
    }
}
