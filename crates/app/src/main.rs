//! detent-app.exe: the desktop app ("Detent" in the Start menu; not Detent.exe,
//! which would collide with the CLI detent.exe on case-insensitive NTFS). Renders only; all state and logic live in
//! `detent-core` (see docs/WORKPLAN.md, "app").
//!
//! For now this is the GPUI cross-build proof: one window, one ring arc.

// GUI subsystem on Windows so no console window flashes up in release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
// The app may call into Win32 for window chrome later; every block needs a SAFETY comment.
#![allow(
    unsafe_code,
    reason = "Win32 interop for window chrome; see SAFETY comments"
)]

mod ring;

use detent_core::fake::FakeScenario;
use gpui::{
    App, Bounds, Context, Render, SharedString, Window, WindowBounds, WindowOptions, div,
    prelude::*, px, rgb, size,
};
use gpui_platform::application;

struct HelloRing {
    progress: f32,
    caption: SharedString,
}

impl Render for HelloRing {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<'_, Self>) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap_4()
            .bg(rgb(0x0012_1417))
            .text_color(rgb(0x00e8_eaed))
            .child(ring::ring(self.progress, 220.0, 18.0))
            .child(self.caption.clone())
    }
}

fn main() {
    application().run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(420.), px(420.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                focus: true,
                ..Default::default()
            },
            |_, cx| {
                cx.new(|_| HelloRing {
                    progress: 0.68,
                    caption: format!(
                        "Detent {}  ·  {} updates (fake data)",
                        env!("CARGO_PKG_VERSION"),
                        FakeScenario::prototype().candidates.len()
                    )
                    .into(),
                })
            },
        )
        .detach_and_log_err(cx);
        cx.on_window_closed(|cx, _| cx.quit()).detach();
        cx.activate(true);
    });
}
