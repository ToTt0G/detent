//! `pipe_probe.exe`: a test client for `detent-helper.exe --fake
//! --test-unelevated` on Windows (see `scripts/win-tests/helper.ps1`). It must
//! sit next to `detent-helper.exe`: the helper only admits clients from its
//! own directory.
//!
//! ```text
//! pipe_probe ensure        start the test helper if needed (no UAC in test mode)
//! pipe_probe status        print the helper's status
//! pipe_probe install       run the fake "Update all" batch; retry each failed item once
//! pipe_probe rollback      roll back the last device the fake journal shows
//! pipe_probe undo-entry    undo the fake journal's last undoable entry (one window)
//! pipe_probe identity      who serves the test pipe (owner, integrity; expect NOT elevated)
//! pipe_probe bad-frames    send malformed frames; expect errors and closed connections
//! ```
//!
//! Output lines start with `OK`, `EVENT`, `FINISHED`, `ERROR` or `FAIL`.

#[cfg(windows)]
fn main() {
    std::process::exit(win::main());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("pipe_probe is a Windows test client");
    std::process::exit(2);
}

#[cfg(windows)]
#[allow(clippy::print_stdout, reason = "a test client that reports on stdout")]
mod win {
    use std::sync::Arc;

    use detent_core::{
        batch::{Selection, SkipSet, plan},
        fake::FakeScenario,
        journal::Journal,
        pipeline::ItemState,
        policy::{self, Blocklist, PolicyOptions},
        runner::{BatchEvent, Control},
        source::BatchRunner,
    };
    use detent_ipc::{
        ClientKind, ClientMessage, HelperMessage, Request,
        client::{HelperClient, PipeConnector},
        read_frame, write_frame,
    };
    use futures::StreamExt;

    fn client() -> HelperClient {
        let c = PipeConnector::test_unelevated().unwrap_or_else(|e| {
            println!("FAIL no connector: {e}");
            std::process::exit(1)
        });
        HelperClient::new(Arc::new(c), ClientKind::Cli)
    }

    pub(super) fn main() -> i32 {
        let cmd = std::env::args().nth(1).unwrap_or_default();
        match cmd.as_str() {
            "ensure" => match client().ensure_running() {
                Ok(()) => {
                    println!("OK running");
                    0
                }
                Err(e) => {
                    println!("ERROR {e}");
                    1
                }
            },
            "status" => match client().status() {
                Ok(s) => {
                    println!("OK {s:?}");
                    0
                }
                Err(e) => {
                    println!("ERROR {e}");
                    1
                }
            },
            "install" => install(),
            "rollback" => rollback(),
            "undo-entry" => undo_entry(),
            "identity" => identity(),
            "bad-frames" => bad_frames(),
            _ => {
                println!(
                    "FAIL usage: pipe_probe ensure|status|install|rollback|undo-entry|identity|bad-frames"
                );
                2
            }
        }
    }

    fn install() -> i32 {
        let s = FakeScenario::prototype();
        let offers = policy::evaluate_all(
            &s.devices,
            s.candidates,
            &Blocklist::default(),
            PolicyOptions::default(),
        )
        .offered;
        let p = plan(&offers, &Selection::All, &SkipSet::default());
        println!("OK plan {} drivers", p.items.len());
        let (fut, mut handle) = client().run(p);
        let ctl = handle.control.clone();
        futures::executor::block_on(async move {
            let mut retried = std::collections::HashSet::new();
            let mut code = 1;
            let drive = async {
                while let Some(ev) = handle.events.next().await {
                    match &ev {
                        BatchEvent::Started { items } => println!("EVENT started {}", items.len()),
                        BatchEvent::Item(v) => {
                            println!("EVENT item {} {:?}", v.id, short(&v.state));
                        }
                        BatchEvent::RestorePoint(r) => println!("EVENT restore-point {r:?}"),
                        BatchEvent::Rejected { action, error } => {
                            println!("EVENT rejected {action:?}: {error}");
                        }
                        BatchEvent::Progress { .. } => {}
                        BatchEvent::Idle(r) => {
                            let failed: Vec<_> = r
                                .items
                                .iter()
                                .filter(|i| {
                                    matches!(
                                        i.state,
                                        ItemState::Failed {
                                            retryable: true,
                                            ..
                                        }
                                    )
                                })
                                .collect();
                            if let Some(ItemState::Failed { message, .. }) =
                                failed.first().map(|i| &i.state)
                            {
                                println!("EVENT idle failed={} first={message:?}", failed.len());
                            }
                            let again: Vec<_> =
                                failed.iter().filter(|i| !retried.contains(&i.id)).collect();
                            if !again.is_empty() && !failed.iter().any(|i| is_decline(&i.state)) {
                                for i in again {
                                    retried.insert(i.id.clone());
                                    let _ = ctl.unbounded_send(Control::Retry(i.id.clone()));
                                }
                            } else {
                                let _ = ctl.unbounded_send(Control::Close);
                            }
                        }
                        BatchEvent::Finished(r) => {
                            let s = r.summary;
                            println!(
                                "FINISHED done={} failed={} cancelled={} reboot={}",
                                s.done, s.failed, s.cancelled, s.reboot_required
                            );
                            code = 0;
                        }
                    }
                }
            };
            futures::join!(fut, drive);
            code
        })
    }

    fn is_decline(s: &ItemState) -> bool {
        matches!(s, ItemState::Failed { message, .. } if message.contains("chose Cancel"))
    }

    fn short(s: &ItemState) -> String {
        match s {
            ItemState::Downloading { .. } => "downloading".into(),
            ItemState::Failed { message, .. } => format!("failed: {message}"),
            other => format!("{other:?}"),
        }
    }

    fn identity() -> i32 {
        match raw() {
            Ok(f) => {
                let id = detent_ipc::pipe::server_identity(&f);
                println!(
                    "OK identity pid={} owner={} integrity={} elevated={}",
                    id.pid,
                    id.owner_sid.as_deref().unwrap_or("?"),
                    id.integrity_rid
                        .map_or_else(|| "?".to_owned(), |r| format!("0x{r:X}")),
                    id.is_elevated()
                );
                0
            }
            Err(e) => {
                println!("FAIL connect: {e}");
                1
            }
        }
    }

    fn undo_entry() -> i32 {
        let path = std::env::temp_dir()
            .join("detent-helper-fake")
            .join("journal.json");
        let Some(entry) = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| Journal::from_json(&t).ok())
            .and_then(|j| j.last_undoable())
        else {
            println!(
                "FAIL nothing to undo in the fake journal at {}",
                path.display()
            );
            return 1;
        };
        match client().rollback_entry(entry) {
            Ok(results) => {
                for r in &results {
                    println!("OK undo {} {:?}", r.device_instance_id, r.result);
                }
                println!("OK undo-entry {entry}: {} device(s)", results.len());
                0
            }
            Err(e) => {
                println!("ERROR {e}");
                1
            }
        }
    }

    fn rollback() -> i32 {
        let path = std::env::temp_dir()
            .join("detent-helper-fake")
            .join("journal.json");
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                println!("FAIL no fake journal at {}: {e}", path.display());
                return 1;
            }
        };
        let j = match Journal::from_json(&text) {
            Ok(j) => j,
            Err(e) => {
                println!("FAIL journal: {e}");
                return 1;
            }
        };
        let Some(entry) = j.last_undoable() else {
            println!("FAIL nothing to undo in the fake journal");
            return 1;
        };
        let target = &j.undo_targets(entry)[0];
        println!("OK rolling back {} from entry {entry}", target.device_name);
        match client().rollback(target.device.clone()) {
            Ok(o) => {
                println!("OK rollback {:?} reboot={}", o.method, o.reboot_required);
                0
            }
            Err(e) => {
                println!("ERROR {e}");
                1
            }
        }
    }

    fn raw() -> Result<std::fs::File, String> {
        let session = detent_ipc::pipe::current_session_id().map_err(|e| e.to_string())?;
        detent_ipc::pipe::connect(
            &detent_ipc::pipe::test_pipe_name(session),
            std::time::Duration::from_secs(5),
        )
        .map_err(|e| e.to_string())
    }

    fn expect_error_then_close(mut f: std::fs::File, what: &str) -> bool {
        let first = read_frame::<HelperMessage>(&mut f);
        let ok = matches!(first, Ok(Some(HelperMessage::Error(_))));
        let closed = !matches!(read_frame::<HelperMessage>(&mut f), Ok(Some(_)));
        if ok && closed {
            println!("OK {what}: error frame, then closed");
        } else {
            println!("FAIL {what}: got {first:?}");
        }
        ok && closed
    }

    fn bad_frames() -> i32 {
        use std::io::Write as _;
        let mut all = true;
        match raw() {
            Ok(mut f) => {
                let _ = write_frame(
                    &mut f,
                    &ClientMessage::Request {
                        id: 1,
                        body: Request::Status,
                    },
                );
                all &= expect_error_then_close(f, "request before hello");
            }
            Err(e) => {
                println!("FAIL connect: {e}");
                return 1;
            }
        }
        if let Ok(mut f) = raw() {
            let _ = f.write_all(&u32::MAX.to_le_bytes());
            all &= expect_error_then_close(f, "oversized frame header");
        }
        if let Ok(mut f) = raw() {
            let hello = ClientMessage::Hello(detent_ipc::Hello::new(ClientKind::Cli));
            let _ = write_frame(&mut f, &hello);
            let _ = read_frame::<HelperMessage>(&mut f);
            let evil = br#"{"type":"request","id":1,"body":{"request":"install","items":[{"kind":"install_pack_driver","manifest_id":"..\\..\\evil.inf"}],"restore_point":true}}"#;
            let _ = f.write_all(&u32::try_from(evil.len()).unwrap_or(0).to_le_bytes());
            let _ = f.write_all(evil);
            all &= expect_error_then_close(f, "path smuggled as a manifest id");
        }
        i32::from(!all)
    }
}
