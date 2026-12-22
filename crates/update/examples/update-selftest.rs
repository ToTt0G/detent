//! Dry-run checks of the update code paths on a real Windows PC, without
//! installing anything (scripts/win-tests/pkg.ps1 drives it). Each command
//! prints one `PASS`/`FAIL` line and exits 0/1.
//!
//! ```text
//! update-selftest signer  <file>                         # who signed it (verified)
//! update-selftest pin     <file> <subject CN> <issuer CN prefix>
//! update-selftest feed    <releases.win.json> <.minisig> # compiled-in keys
//! update-selftest package <nupkg> <feed> <sig> [--current X.Y.Z]
//! update-selftest github  <X.Y.Z> [<nupkg>]              # the helper's GitHub check (no key)
//! update-selftest hook    <arg>                          # is it a Velopack hook?
//! update-selftest input   <path>                         # would the helper open it as an input?
//! ```

#![allow(clippy::print_stdout, reason = "a test tool prints its verdict")]

use std::{path::Path, process::ExitCode};

use detent_update::{PublisherPolicy, apply, authenticode, feed, trust::PublisherIdentity};

fn verdict(name: &str, r: Result<String, String>) -> ExitCode {
    match r {
        Ok(msg) => {
            println!("PASS {name}: {msg}");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            println!("FAIL {name}: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn leak(s: &str) -> &'static str {
    Box::leak(s.to_owned().into_boxed_str())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();
    match a(0) {
        "signer" => verdict(
            "signer",
            authenticode::verified_signer(Path::new(a(1))).map(|s| format!("{s:?}")),
        ),
        "pin" => {
            let policy = PublisherPolicy::pinned(
                vec![PublisherIdentity {
                    subject_cn: leak(a(2)),
                    subject_o: None,
                    issuer_cn_prefix: leak(a(3)),
                }],
                vec![],
            );
            verdict(
                "pin",
                policy
                    .check(Path::new(a(1)), a(1))
                    .map(|()| format!("{} is signed by {:?} via {:?}*", a(1), a(2), a(3)))
                    .map_err(|e| e.to_string()),
            )
        }
        "feed" => {
            let r = (|| {
                let data = std::fs::read(a(1)).map_err(|e| e.to_string())?;
                let sig = std::fs::read_to_string(a(2)).map_err(|e| e.to_string())?;
                let keys = detent_update::trust::feed_keys()?;
                let facts = feed::verify_feed(&data, &sig, &keys, detent_update::CHANNEL, 0)
                    .map_err(|e| e.to_string())?;
                let rel =
                    feed::releases(&data, detent_update::PACKAGE_ID).map_err(|e| e.to_string())?;
                Ok(format!("{facts:?}, {} release(s)", rel.len()))
            })();
            verdict("feed", r)
        }
        "package" => {
            let current = if a(4) == "--current" { a(5) } else { "0.0.0" };
            let r = (|| {
                let current = semver::Version::parse(current).map_err(|e| e.to_string())?;
                let scratch =
                    std::env::temp_dir().join(format!("detent-selftest-{}", std::process::id()));
                let policy = PublisherPolicy::for_this_build();
                let out = apply::verify_bundle(
                    Path::new(a(1)),
                    Path::new(a(2)),
                    Path::new(a(3)),
                    &current,
                    &policy,
                    &scratch,
                );
                let _ = std::fs::remove_dir_all(&scratch);
                out.map(|r| {
                    format!(
                        "{} {} verified (authenticode required: {})",
                        r.file_name,
                        r.version,
                        policy.requires_authenticode()
                    )
                })
                .map_err(|e| e.to_string())
            })();
            verdict("package", r)
        }
        "github" => {
            let r = (|| {
                let version = semver::Version::parse(a(1)).map_err(|e| e.to_string())?;
                // Exactly the elevated helper's agent and check.
                let http =
                    detent_update::fetch::Http::elevated(detent_update::fetch::SHORT_TIMEOUT);
                let release = detent_update::github::fetch_release(
                    &http,
                    &version,
                    detent_update::CHANNEL,
                    detent_update::PACKAGE_ID,
                )
                .map_err(|e| format!("{e} ({e:?})"))?;
                if !a(2).is_empty() {
                    detent_update::package::check_hash(Path::new(a(2)), &release)
                        .map_err(|e| e.to_string())?;
                }
                Ok(format!(
                    "{} {} sha256 {} ({} bytes){}",
                    release.file_name,
                    release.version,
                    release.sha256,
                    release.size,
                    if a(2).is_empty() {
                        ""
                    } else {
                        "; the package matches"
                    }
                ))
            })();
            verdict("github", r)
        }
        "input" => verdict(
            "input",
            apply::selftest_open_input(Path::new(a(1)))
                .map(|n| format!("{} opened as a local disk file ({n} bytes)", a(1)))
                .map_err(|e| e.to_string()),
        ),
        "hook" => {
            let is = detent_update::is_velopack_hook(Some(std::ffi::OsStr::new(a(1))));
            verdict("hook", Ok(format!("{:?} is a Velopack hook: {is}", a(1))))
        }
        _ => {
            eprintln!("usage: see the doc comment in crates/update/examples/update-selftest.rs");
            ExitCode::from(2)
        }
    }
}
