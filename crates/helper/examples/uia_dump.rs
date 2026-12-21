//! `uia_dump.exe`: inspects Detent's confirmation window through native UI
//! Automation (UIA3, the API Narrator and other screen readers use) and
//! prints what each element exposes. Optionally invokes a button by name
//! through `InvokePattern`, the way assistive technology does.
//!
//! ```text
//! uia_dump [--title Detent] [--pid <process id>] [--invoke <button name>] [--wait <seconds>]
//! ```
//!
//! `--pid` only accepts a window owned by that process (the test helper), so
//! another Detent window that happens to be open (the app has the same
//! title) is never inspected or pressed by mistake.
//!
//! Exit codes: 0 found (and invoked, if asked), 1 window not found,
//! 2 element not found, 3 the element has no InvokePattern / invoke failed.
//! It can only see and press the test helper's window (medium integrity,
//! `--fake --test-unelevated`); the real, elevated helper is protected by
//! UIPI from exactly this program. Screen readers run with UIAccess and
//! are not limited that way.

#![allow(clippy::print_stdout, clippy::print_stderr, reason = "a test tool")]
#![allow(unsafe_code, reason = "UI Automation COM calls; see SAFETY comments")]

#[cfg(not(windows))]
fn main() {
    eprintln!("uia_dump needs Windows");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    std::process::exit(win::run());
}

#[cfg(windows)]
mod win {
    use std::time::{Duration, Instant};

    use windows::{
        Win32::{
            System::Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
            },
            UI::Accessibility::{
                CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationInvokePattern,
                IUIAutomationLegacyIAccessiblePattern, TreeScope_Children, TreeScope_Descendants,
                UIA_InvokePatternId, UIA_LegacyIAccessiblePatternId,
            },
        },
        core::BSTR,
    };

    fn s(b: windows::core::Result<BSTR>) -> String {
        b.map(|b| String::from_utf16_lossy(&b)).unwrap_or_default()
    }

    fn arg(args: &[String], name: &str) -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    }

    /// (Invoke available, MSAA role, MSAA default action).
    fn patterns(e: &IUIAutomationElement) -> (bool, u32, String) {
        // SAFETY: valid element on this (MTA) thread.
        unsafe {
            let invoke = e
                .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
                .is_ok();
            let legacy = e
                .GetCurrentPatternAs::<IUIAutomationLegacyIAccessiblePattern>(
                    UIA_LegacyIAccessiblePatternId,
                )
                .ok();
            let role = legacy
                .as_ref()
                .and_then(|l| l.CurrentRole().ok())
                .unwrap_or(0);
            let action = legacy
                .map(|l| s(l.CurrentDefaultAction()))
                .unwrap_or_default();
            (invoke, role, action)
        }
    }

    pub(super) fn run() -> i32 {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let title = arg(&args, "--title").unwrap_or_else(|| "Detent".into());
        let pid = arg(&args, "--pid").and_then(|s| s.parse::<i32>().ok());
        let invoke = arg(&args, "--invoke");
        let wait = arg(&args, "--wait")
            .and_then(|s| s.parse().ok())
            .unwrap_or(30u64);
        // SAFETY: (whole block) COM initialized for this thread first; every
        // interface is used on this thread only.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let uia: IUIAutomation =
                match CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) {
                    Ok(u) => u,
                    Err(e) => {
                        eprintln!("CUIAutomation: {e}");
                        return 1;
                    }
                };
            let Ok(root) = uia.GetRootElement() else {
                return 1;
            };
            let Ok(all) = uia.CreateTrueCondition() else {
                return 1;
            };
            let deadline = Instant::now() + Duration::from_secs(wait);
            let window = loop {
                let found = root.FindAll(TreeScope_Children, &all).ok().and_then(|arr| {
                    (0..arr.Length().unwrap_or(0))
                        .filter_map(|i| arr.GetElement(i).ok())
                        .find(|e| {
                            s(e.CurrentName()) == title
                                && pid.is_none_or(|p| e.CurrentProcessId().ok() == Some(p))
                        })
                });
                if let Some(w) = found {
                    break w;
                }
                if Instant::now() > deadline {
                    eprintln!("no top-level window named {title:?} (pid filter {pid:?})");
                    return 1;
                }
                std::thread::sleep(Duration::from_millis(250));
            };
            println!(
                "WINDOW name={:?} class={:?} pid={}",
                s(window.CurrentName()),
                s(window.CurrentClassName()),
                window.CurrentProcessId().unwrap_or(0)
            );
            let Ok(items) = window.FindAll(TreeScope_Descendants, &all) else {
                return 1;
            };
            let mut target: Option<IUIAutomationElement> = None;
            for i in 0..items.Length().unwrap_or(0) {
                let Ok(e) = items.GetElement(i) else { continue };
                let name = s(e.CurrentName());
                let ctype = s(e.CurrentLocalizedControlType());
                let class = s(e.CurrentClassName());
                let focusable = e
                    .CurrentIsKeyboardFocusable()
                    .map(windows::core::BOOL::as_bool)
                    .unwrap_or(false);
                let (inv, role, action) = patterns(&e);
                println!(
                    "ELEMENT type={ctype:?} id={} name={name:?} class={class:?} invoke={inv} focusable={focusable} msaa_role={role} msaa_action={action:?}",
                    e.CurrentControlType().map(|t| t.0).unwrap_or(0),
                );
                if invoke.as_deref() == Some(name.as_str()) && target.is_none() {
                    target = Some(e);
                }
            }
            let Some(name) = invoke else { return 0 };
            let Some(t) = target else {
                println!("INVOKE {name:?}: no such element");
                return 2;
            };
            match t
                .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
                .and_then(|p| p.Invoke())
            {
                Ok(()) => {
                    println!("INVOKED {name:?}");
                    0
                }
                Err(e) => {
                    println!("INVOKE {name:?}: failed ({e})");
                    3
                }
            }
        }
    }
}
