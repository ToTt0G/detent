//! Embeds Windows resources into detent.exe: icon, version resource and asInvoker manifest.
//! See packaging/winres.

fn main() {
    detent_winres::embed(&detent_winres::Exe {
        file_name: "detent.exe",
        manifest: detent_winres::Manifest::AsInvoker,
    });
}
