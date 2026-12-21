//! Embeds the application icon into detent-app.exe.

fn main() {
    println!("cargo:rerun-if-changed=resources/detent.rc");
    println!("cargo:rerun-if-changed=../../assets/icon/detent.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("resources/detent.rc", embed_resource::NONE)
            .manifest_optional()
            .unwrap_or_else(|e| panic!("embedding the icon failed: {e}"));
    }
}
