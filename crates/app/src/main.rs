//! detent-app.exe: the desktop app ("Detent" in the Start menu; not
//! Detent.exe, which would collide with the CLI detent.exe on
//! case-insensitive NTFS). One window, one dial (docs/design/SPEC.md).
//!
//! The UI is custom-drawn with GPUI primitives. State and logic live in
//! `detent-core`; [`backend`] picks where data comes from: this PC (the
//! default on Windows: real devices, every driver source, the elevated
//! helper) or in-process fakes.
//!
//! Dev flags:
//! - `--fake[=prototype|30|300|N]`: fake data instead of this PC (always
//!   fakes off Windows).
//! - `--state <name>`: open on a still of one screen, with fake data unless
//!   `--real` is given (the prototype's hash states: idle, scanning,
//!   results, detail, installing, queue, done, restart, error, uptodate,
//!   settings, history, appupdate, list, group, skip, pair; and Settings' update
//!   button: settings-uptodate, settings-get, settings-update,
//!   settings-not-updated).
//! - `--real`: this PC even with `--state`.
//! - `--reduced-motion`: behave as if Windows asked for reduced motion.
//! - `--theme=light|dark`: use that scheme instead of following the OS.
//! - `--size WxH`: initial window size in logical px (screenshots).
//! - `--help`: these flags.
//!
//! Started by Windows:
//! - `--notify`: the scheduled task's run: asks the paired driver server
//!   for new drivers, shows one notification and exits, with no window
//!   (`detent_sources::depot::notify`).
//! - `--url <link>`: a `detent://` link (the notification's click, or a
//!   pairing link from the driver server). A pairing link opens Settings
//!   with it ready for Pair.

// GUI subsystem on Windows so no console window flashes up in release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![allow(
    unsafe_code,
    reason = "one Win32 call (reduced motion) in os.rs, with a SAFETY comment"
)]

mod anim;
mod app;
mod backend;
mod chrome;
mod dial;
mod field;
mod fonts;
mod geom;
mod icons;
mod model;
mod os;
mod paint;
mod pair;
mod panels;
mod states;
mod theme;

use gpui::{
    App, AppContext, Bounds, Context, InteractiveElement, IntoElement, ParentElement, Render,
    Styled, TitlebarOptions, Window, WindowBounds, WindowDecorations, WindowOptions, div, px, size,
};
use gpui_platform::application;

use crate::{
    app::{DetentApp, Options},
    backend::{Backend, BackendKind, FakeSet},
    states::DevState,
    theme::Scheme,
};

/// Command-line options.
#[derive(Debug, Clone)]
struct Args {
    /// Chosen with `--fake` / `--real`; otherwise the platform default
    /// (fakes for `--state` stills).
    backend: Option<BackendKind>,
    opts: Options,
    size: (f32, f32),
    /// `--notify`: check the driver server and exit.
    notify: bool,
}

const USAGE: &str = "\
detent-app [options]: Detent's desktop app (this PC by default on Windows)

  --fake[=prototype|30|300|N]  fake data instead of this PC
  --state <name>               open on a still of one screen (fake data
                               unless --real): idle, scanning, results,
                               detail, installing, queue, done, restart,
                               error, uptodate, settings, history,
                               appupdate, list, group, skip, pair,
                               settings-uptodate, settings-get,
                               settings-update, settings-not-updated
  --real                       this PC even with --state
  --reduced-motion             behave as if Windows asked for less motion
  --theme=light|dark           instead of following Windows
  --size WxH                   initial window size in logical px
  --notify                     check the driver server, notify, exit
  --url <detent://…>           open a link (pairing opens Settings, filled in)
  --update-failed              after an update that failed: say so
  -h, --help                   this text";

fn parse_args() -> Result<Args, String> {
    let mut out = Args {
        backend: None,
        opts: Options {
            state: None,
            reduced_motion: false,
            scheme: None,
            pair_link: None,
            update_failed: false,
        },
        size: (960.0, 640.0),
        notify: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if a == "--help" || a == "-h" {
            #[allow(clippy::print_stdout, reason = "--help")]
            {
                println!("{USAGE}");
            }
            std::process::exit(0);
        } else if a == "--fake" {
            out.backend = Some(BackendKind::Fake(FakeSet::Prototype));
        } else if let Some(v) = a.strip_prefix("--fake=") {
            let set = FakeSet::parse(v).ok_or_else(|| format!("unknown fake data set: {v}"))?;
            out.backend = Some(BackendKind::Fake(set));
        } else if a == "--real" {
            out.backend = Some(if cfg!(windows) {
                BackendKind::Real
            } else {
                BackendKind::default_for_platform()
            });
        } else if a == "--state" || a.starts_with("--state=") {
            let v = match a.strip_prefix("--state=") {
                Some(v) => v.to_owned(),
                None => it.next().ok_or("--state needs a name")?,
            };
            out.opts.state =
                Some(DevState::parse(&v).ok_or_else(|| format!("unknown state: {v}"))?);
        } else if a == detent_sources::depot::desktop::NOTIFY_ARG {
            out.notify = true;
        } else if a == "--url" || a.starts_with("--url=") {
            let v = match a.strip_prefix("--url=") {
                Some(v) => v.to_owned(),
                None => it.next().ok_or("--url needs a link")?,
            };
            // Only pairing links carry anything; `detent://open` just opens.
            out.opts.pair_link = detent_sources::depot::PairLink::parse(&v)
                .is_ok()
                .then_some(v);
        } else if a == detent_update::APP_FAILED_FLAG {
            out.opts.update_failed = true;
            if let Some(why) = detent_update::Updater::last_apply_error() {
                eprintln!("detent-app: the update failed: {why}");
            }
        } else if a == "--reduced-motion" {
            out.opts.reduced_motion = true;
        } else if let Some(v) = a.strip_prefix("--theme=") {
            out.opts.scheme = Some(match v {
                "light" => Scheme::Light,
                "dark" => Scheme::Dark,
                _ => return Err(format!("unknown theme: {v}")),
            });
        } else if a == "--size" || a.starts_with("--size=") {
            let v = match a.strip_prefix("--size=") {
                Some(v) => v.to_owned(),
                None => it.next().ok_or("--size needs WxH")?,
            };
            let (w, h) = v.split_once('x').ok_or("--size needs WxH")?;
            let w: f32 = w.parse().map_err(|_| "bad width")?;
            let h: f32 = h.parse().map_err(|_| "bad height")?;
            out.size = (w.max(760.0), h.max(520.0));
        } else {
            return Err(format!("unknown argument: {a}"));
        }
    }
    Ok(out)
}

impl Render for DetentApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        self.frame(window, cx);
        self.toolbar_focus(window);
        let t = self.theme;
        let bar = self.render_titlebar(cx);
        let stage = self.render_stage(window, cx);
        let veil = self.render_veil();
        div()
            .id("root")
            .track_focus(&self.focus.root)
            .capture_key_down(
                cx.listener(|this, _: &gpui::KeyDownEvent, _, _| this.key_seen = true),
            )
            .on_key_down(cx.listener(app::DetentApp::key_root))
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(t.bg)
            .text_color(t.ink)
            .font_family(fonts::TEXT)
            .font_features(fonts::features())
            // CSS `line-height: normal` for Instrument Sans (hhea and typo
            // metrics: 970 + 250 over 1000 units); GPUI's default is 1.618.
            .line_height(gpui::relative(1.22))
            .child(bar)
            .child(stage)
            .children(veil)
    }
}

/// `--notify`: the scheduled task's run. No window; 0 when it checked (or
/// nothing is paired), 1 on failure.
fn notify() -> i32 {
    use detent_core::source::Inventory as _;
    use detent_sources::depot::{desktop, notify};
    let (settings, problem) = detent_sources::Settings::load_default();
    if let Some(p) = problem {
        eprintln!("detent-app: settings: {p}");
        return 1;
    }
    if !settings.depot.as_ref().is_some_and(|d| d.notify) {
        return 0;
    }
    let Some(state) = notify::state_path() else {
        return 1;
    };
    let devices = match futures::executor::block_on(detent_wu::DeviceInventory.devices()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("detent-app: devices: {}", e.message);
            return 1;
        }
    };
    let target = detent_sources::target::this_pc();
    let facts = detent_wu::system::system_facts_blocking();
    let _ = desktop::register_app_id();
    match notify::run(
        &settings,
        &devices,
        &target,
        &facts,
        &state,
        &desktop::show_toast,
    ) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("detent-app: notify: {e}");
            1
        }
    }
}

fn main() {
    // Velopack's install/update/uninstall hooks exit here; sets the
    // AppUserModelID the Start-menu shortcut uses (taskbar grouping).
    detent_update::startup();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("detent-app: {e}");
            std::process::exit(2);
        }
    };
    if args.notify {
        std::process::exit(notify());
    }
    if cfg!(windows)
        && args.backend.is_none_or(|b| b == BackendKind::Real)
        && args.opts.state.is_none()
    {
        // Per user: `detent://` links open this exe; the notification's
        // sender has a name even for a copy outside the installer.
        if let Ok(exe) = std::env::current_exe()
            && let Err(e) = detent_sources::depot::desktop::register_url_scheme(&exe)
        {
            eprintln!("detent-app: detent:// links: {e}");
        }
        let _ = detent_sources::depot::desktop::register_app_id();
    }
    application().run(move |cx: &mut App| {
        if let Err(e) = fonts::register(cx) {
            eprintln!("detent-app: fonts: {e}");
        }
        let bounds = Bounds::centered(None, size(px(args.size.0), px(args.size.1)), cx);
        let kind = args.backend.unwrap_or(if args.opts.state.is_some() {
            BackendKind::Fake(FakeSet::Prototype)
        } else {
            BackendKind::default_for_platform()
        });
        let backend = Backend::new(kind);
        let opts = args.opts.clone();
        let opened = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Detent".into()),
                    appears_transparent: true,
                    traffic_light_position: None,
                }),
                focus: true,
                window_min_size: Some(size(px(760.0), px(520.0))),
                window_decorations: Some(WindowDecorations::Client),
                app_id: Some("detent".into()),
                ..Default::default()
            },
            move |window, cx| {
                // Also set after creation: the taskbar and Alt+Tab read it.
                window.set_window_title("Detent");
                cx.new(|cx| DetentApp::new(backend, &opts, window, cx))
            },
        );
        cx.spawn(async move |cx| {
            if let Err(e) = opened.await {
                eprintln!("detent-app: window: {e}");
                cx.update(|cx| cx.quit());
            }
        })
        .detach();
        cx.on_window_closed(|cx, _| cx.quit()).detach();
    });
}
