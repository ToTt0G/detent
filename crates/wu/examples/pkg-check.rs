//! `pkg-check`: read-only checks of the pieces the helper uses to install
//! driver packages. Never installs or changes anything; needs no admin.
//!
//! ```text
//! pkg-check facts                 Windows build, chassis types, manufacturer
//! pkg-check extensions            devices with extension INFs (raw ids + parsed)
//! pkg-check verify <file.inf>     WinVerifyTrust of the INF and every file it
//!                                 names against its own catalog; prints the
//!                                 signer class from the certificate
//! ```
//!
//! Build: `cargo xwin build --target x86_64-pc-windows-msvc -p detent-wu --example pkg-check`

#![allow(clippy::print_stdout, clippy::print_stderr, reason = "a CLI probe")]

use futures::executor::block_on;
use serde_json::json;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("facts") => match block_on(detent_wu::system::system_facts()) {
            Ok(f) => {
                println!(
                    "{}",
                    json!({
                        "build": f.build,
                        "chassis_types": f.chassis_types,
                        "laptop": f.laptop(),
                        "manufacturer": f.manufacturer,
                    })
                );
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Some("extensions") => {
            let raw = block_on(detent_wu::diag::raw_extension_config_ids());
            let devices = block_on(detent_wu::diag::raw_devices());
            match (raw, devices) {
                (Ok(raw), Ok(devices)) => {
                    let parsed: Vec<_> = devices
                        .iter()
                        .filter(|d| !d.extensions.is_empty())
                        .map(|d| {
                            json!({
                                "instance_id": d.instance_id,
                                "name": d.friendly_name.as_ref().or(d.device_desc.as_ref()),
                                "function_driver": {
                                    "inf": d.inf_name, "provider": d.driver_provider,
                                    "version": d.driver_version,
                                },
                                "extensions": d.extensions,
                            })
                        })
                        .collect();
                    let raw: Vec<_> = raw
                        .iter()
                        .map(|(id, l)| json!({"instance_id": id, "config_ids": l}))
                        .collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"raw": raw, "parsed": parsed}))
                            .unwrap_or_default()
                    );
                    0
                }
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Some("verify") if args.len() == 2 => {
            let inf = std::path::PathBuf::from(&args[1]);
            match detent_wu::inf::package_members(&inf) {
                Err(e) => {
                    println!("{}", json!({"ok": false, "stage": "members", "error": e}));
                    1
                }
                Ok(p) => {
                    let (cat, n, missing) = (p.catalog.clone(), p.members.len(), p.missing);
                    // Checked one by one: the helper deletes those that fail.
                    let unused: Vec<_> = p
                        .unused
                        .into_iter()
                        .map(|f| {
                            let r = block_on(detent_wu::helper::verify_package_signature(
                                cat.clone(),
                                vec![f.clone()],
                            ));
                            json!({"file": f, "signed": r.is_ok()})
                        })
                        .collect();
                    match block_on(detent_wu::helper::verify_package_signature(
                        cat.clone(),
                        p.members,
                    )) {
                        Ok(signer) => {
                            println!(
                                "{}",
                                json!({"ok": true, "catalog": cat, "members": n,
                                       "unused": unused, "missing": missing,
                                       "signer": signer})
                            );
                            0
                        }
                        Err(e) => {
                            println!(
                                "{}",
                                json!({"ok": false, "stage": "signature", "catalog": cat,
                                       "members": n, "unused": unused, "error": e.message})
                            );
                            1
                        }
                    }
                }
            }
        }
        _ => {
            eprintln!("usage: pkg-check facts | extensions | verify <file.inf>");
            2
        }
    };
    std::process::exit(code);
}
