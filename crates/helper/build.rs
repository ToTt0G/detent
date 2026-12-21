//! Embeds Windows resources into detent-helper.exe: icon, version resource and requireAdministrator manifest.
//! See packaging/winres.

fn main() {
    detent_winres::embed(&detent_winres::Exe {
        file_name: "detent-helper.exe",
        manifest: detent_winres::Manifest::RequireAdministrator,
    });
}
