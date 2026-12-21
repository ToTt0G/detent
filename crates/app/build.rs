//! Embeds Windows resources into detent-app.exe: icon and version resource. GPUI embeds the manifest
//! (asInvoker, PerMonitorV2, Common Controls v6), so we add none.
//! See packaging/winres.

fn main() {
    detent_winres::embed(&detent_winres::Exe {
        file_name: "detent-app.exe",
        manifest: detent_winres::Manifest::None,
    });
}
