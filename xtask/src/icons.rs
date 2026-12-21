//! `cargo xtask icons [--check]`: renders `assets/icon/detent.svg` (and the
//! pixel-tuned 16/32 px variants) to PNGs and packs `detent.ico`.

use std::path::Path;

use resvg::{tiny_skia, usvg};

/// Sizes in the .ico, and which source each is drawn from: the small sizes
/// use the hand-tuned SVGs so the knob and notch stay crisp.
const SIZES: &[(u32, &str)] = &[
    (16, "detent-16.svg"),
    (24, "detent-16.svg"),
    (32, "detent-32.svg"),
    (48, "detent-32.svg"),
    (64, "detent.svg"),
    (128, "detent.svg"),
    (256, "detent.svg"),
];

fn render(svg: &Path, size: u32) -> Result<Vec<u8>, String> {
    let data = std::fs::read(svg).map_err(|e| format!("{}: {e}", svg.display()))?;
    let tree = usvg::Tree::from_data(&data, &usvg::Options::default())
        .map_err(|e| format!("{}: {e}", svg.display()))?;
    let mut pixmap = tiny_skia::Pixmap::new(size, size).ok_or("bad size")?;
    let s = tree.size();
    #[allow(clippy::cast_precision_loss, reason = "icon sizes are tiny")]
    let scale = size as f32 / s.width().max(s.height());
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(scale, scale),
        &mut pixmap.as_mut(),
    );
    pixmap.encode_png().map_err(|e| e.to_string())
}

/// An .ico whose entries are all PNG (fine on Windows Vista and later).
fn ico(pngs: &[(u32, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let count = u16::try_from(pngs.len()).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    out.extend_from_slice(&[0, 0, 1, 0]);
    out.extend_from_slice(&count.to_le_bytes());
    let mut offset = 6 + 16 * u32::from(count);
    for (size, png) in pngs {
        let dim = u8::try_from(*size).unwrap_or(0); // 0 means 256
        let len = u32::try_from(png.len()).map_err(|e| e.to_string())?;
        out.extend_from_slice(&[dim, dim, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += len;
    }
    for (_, png) in pngs {
        out.extend_from_slice(png);
    }
    Ok(out)
}

/// Regenerates (or with `check`, compares against) the committed files.
pub(crate) fn run(repo: &Path, check: bool) -> Result<(), String> {
    let dir = repo.join("assets/icon");
    let mut pngs = Vec::new();
    let mut files: Vec<(std::path::PathBuf, Vec<u8>)> = Vec::new();
    for &(size, src) in SIZES {
        let png = render(&dir.join(src), size)?;
        files.push((dir.join(format!("detent-{size}.png")), png.clone()));
        pngs.push((size, png));
    }
    files.push((dir.join("detent.ico"), ico(&pngs)?));
    let mut stale = Vec::new();
    for (path, bytes) in &files {
        if check {
            if std::fs::read(path).ok().as_deref() != Some(bytes.as_slice()) {
                stale.push(path.display().to_string());
            }
        } else {
            std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            eprintln!("wrote {}", path.display());
        }
    }
    if !stale.is_empty() {
        return Err(format!(
            "out of date (run `cargo xtask icons`): {}",
            stale.join(", ")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    #[test]
    fn ico_header_and_directory() {
        let b = ico(&[(16, vec![1, 2, 3]), (256, vec![4])]).unwrap();
        assert_eq!(&b[..6], &[0, 0, 1, 0, 2, 0]);
        assert_eq!(b[6], 16);
        assert_eq!(b[22], 0, "256 is written as 0");
        assert_eq!(u32::from_le_bytes([b[18], b[19], b[20], b[21]]), 6 + 32);
        assert_eq!(&b[38..], &[1, 2, 3, 4]);
    }

    #[test]
    fn renders_the_real_icon() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let png = render(&repo.join("assets/icon/detent.svg"), 32).unwrap();
        assert_eq!(&png[1..4], b"PNG");
    }
}
