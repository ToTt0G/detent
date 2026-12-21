//! `wu-probe`: prints this PC's device inventory and Windows Update driver
//! candidates as JSON. Read-only: it never downloads, installs or changes
//! anything, and needs no admin rights.
//!
//! ```text
//! wu-probe [--no-wu] [--raw] [--cancel-after-ms N]
//!   --no-wu              inventory only (no Windows Update search)
//!   --raw                also print the raw SetupAPI and WUA records
//!                        (the format of crates/wu/tests/fixtures/)
//!   --cancel-after-ms N  also start a second search and drop it after N ms,
//!                        then check a fresh search still works
//! ```
//!
//! Build: `cargo xwin build --target x86_64-pc-windows-msvc -p detent-wu --example wu-probe`

#![allow(clippy::print_stdout, reason = "a CLI probe")]

#[cfg(not(windows))]
fn main() {
    eprintln!("wu-probe needs Windows");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    std::process::exit(probe::run());
}

#[cfg(windows)]
mod probe {
    use std::time::{Duration, Instant};

    use detent_core::{Category, Inventory, Source, source::Failure};
    use detent_wu::{DeviceInventory, WindowsUpdateSource, diag, helper, parse};
    use futures::{StreamExt, executor::block_on};
    use serde_json::{Value, json};

    fn ms(since: Instant) -> u64 {
        u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn err(f: &Failure) -> Value {
        serde_json::to_value(f).unwrap_or(Value::Null)
    }

    pub(super) fn run() -> i32 {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let no_wu = args.iter().any(|a| a == "--no-wu");
        let raw = args.iter().any(|a| a == "--raw");
        let cancel_after = args
            .iter()
            .position(|a| a == "--cancel-after-ms")
            .and_then(|i| args.get(i + 1))
            .and_then(|v| v.parse::<u64>().ok());
        let mut out = serde_json::Map::new();
        let mut ok = true;

        // Inventory.
        let t = Instant::now();
        let devices = match block_on(DeviceInventory.devices()) {
            Ok(d) => d,
            Err(f) => {
                out.insert("inventory_error".into(), err(&f));
                println!("{}", Value::Object(out));
                return 1;
            }
        };
        let with_driver = devices.iter().filter(|d| d.installed.is_some()).count();
        let with_problem = devices.iter().filter(|d| d.problem_code.is_some()).count();
        out.insert(
            "inventory".into(),
            json!({
                "elapsed_ms": ms(t),
                "devices": devices.len(),
                "with_driver": with_driver,
                "with_problem": with_problem,
                "items": devices,
            }),
        );
        if raw {
            match block_on(diag::raw_devices()) {
                Ok(r) => {
                    let skipped: Vec<Value> = r
                        .iter()
                        .filter_map(|d| parse::device_from_raw(d).err())
                        .map(|s| json!({"instance_id": s.instance_id, "reason": s.reason}))
                        .collect();
                    out.insert("raw_devices".into(), json!(r));
                    out.insert("skipped_devices".into(), json!(skipped));
                }
                Err(f) => {
                    ok = false;
                    out.insert("raw_devices_error".into(), err(&f));
                }
            }
        }

        // Read-back of one bound driver (the display adapter if there is one),
        // the same call the helper makes after an install.
        // Read back a real GPU: NVIDIA first, then any PCI display adapter
        // (not ROOT\DISPLAY virtual adapters), then any device with a driver.
        let with_driver = || devices.iter().filter(|d| d.installed.is_some());
        let pci_display = |d: &&detent_core::Device| {
            d.category() == Category::Display && d.instance_id.as_str().starts_with("PCI\\")
        };
        if let Some(d) = with_driver()
            .filter(pci_display)
            .find(|d| d.instance_id.as_str().starts_with("PCI\\VEN_10DE&"))
            .or_else(|| with_driver().find(pci_display))
            .or_else(|| with_driver().next())
        {
            let back = block_on(helper::read_bound_driver(d.instance_id.clone()));
            let same = back
                .as_ref()
                .is_ok_and(|b| b.as_ref() == d.installed.as_ref());
            ok &= same;
            out.insert(
                "readback".into(),
                json!({
                    "device": d.instance_id,
                    "matches_inventory": same,
                    "driver": back.as_ref().ok(),
                    "error": back.as_ref().err().map(err),
                }),
            );
        }

        // An instance id Windows doesn't know reads as "not present"
        // (SetupAPI reports ERROR_NO_SUCH_DEVINST as 0xE000020B, not as an
        // HRESULT), never as an error.
        {
            let unknown = detent_core::DeviceInstanceId::new(r"ROOT\DETENT_NO_SUCH_DEVICE\0000")
                .expect("valid id");
            let r = block_on(helper::read_device(unknown));
            let absent = matches!(r, Ok(None));
            ok &= absent;
            out.insert(
                "unknown_device".into(),
                json!({
                    "reads_as_absent": absent,
                    "error": r.as_ref().err().map(err),
                }),
            );
        }

        if !no_wu {
            let source = WindowsUpdateSource::default();
            let t = Instant::now();
            let results: Vec<_> = block_on(source.scan(&devices).collect());
            let (cands, errs): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
            let cands: Vec<_> = cands.into_iter().filter_map(Result::ok).collect();
            let errs: Vec<Value> = errs
                .iter()
                .filter_map(|e| e.as_ref().err())
                .map(err)
                .collect();
            ok &= errs.is_empty();
            out.insert(
                "windows_update".into(),
                json!({
                    "elapsed_ms": ms(t),
                    "candidates": cands,
                    "errors": errs,
                }),
            );
            if raw {
                match block_on(diag::raw_driver_updates()) {
                    Ok(u) => {
                        let unmatched: Vec<&str> = u
                            .iter()
                            .filter(|x| parse::candidates_for(x, &devices).is_err())
                            .map(|x| x.title.as_str())
                            .collect();
                        out.insert("raw_driver_updates".into(), json!(u));
                        out.insert("unmatched_updates".into(), json!(unmatched));
                    }
                    Err(f) => {
                        ok = false;
                        out.insert("raw_driver_updates_error".into(), err(&f));
                    }
                }
            }
        }

        if let Some(after) = cancel_after {
            let source = WindowsUpdateSource::default();
            let t = Instant::now();
            let mut stream = source.scan(&devices);
            let finished_early = block_on(async {
                let timeout = futures_timeout(Duration::from_millis(after));
                matches!(
                    futures::future::select(stream.next(), timeout).await,
                    futures::future::Either::Left(_)
                )
            });
            drop(stream);
            // The worker aborts the search once it sees the stream is gone;
            // a fresh full search must still work afterwards.
            let t2 = Instant::now();
            let again = block_on(diag::raw_driver_updates());
            ok &= again.is_ok();
            out.insert(
                "cancel_test".into(),
                json!({
                    "dropped_after_ms": ms(t),
                    "search_finished_before_drop": finished_early,
                    "next_search_ms": ms(t2),
                    "next_search_updates": again.as_ref().ok().map(Vec::len),
                    "next_search_error": again.as_ref().err().map(err),
                }),
            );
        }

        println!(
            "{}",
            serde_json::to_string_pretty(&Value::Object(out)).unwrap_or_default()
        );
        i32::from(!ok)
    }

    /// A timer future without a runtime: a thread that sleeps, then wakes.
    fn futures_timeout(d: Duration) -> futures::channel::oneshot::Receiver<()> {
        let (tx, rx) = futures::channel::oneshot::channel();
        std::thread::spawn(move || {
            std::thread::sleep(d);
            let _ = tx.send(());
        });
        rx
    }
}
