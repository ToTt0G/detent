//! Unpacking a depot **bundle**: a zip of one driver package with
//! [`BUNDLE_MANIFEST`] at its root, downloaded and SHA-256 checked first.
//!
//! The zip is untrusted input (the depot built it from upstream files), so
//! [`unpack`]:
//!
//! - accepts only plain relative names: no absolute or drive paths, no
//!   `..` or `.`, no `\`, `:` (alternate data streams) or other characters
//!   Windows refuses, no device names (`CON`, `NUL`, …), no trailing dots
//!   or spaces, no control or invisible characters;
//! - refuses links, duplicate names (case-insensitive, as on NTFS) and
//!   names longer than Windows' usual limits;
//! - caps the number of entries and the bytes **actually written** (not
//!   what the headers claim), per file and in total, so a zip bomb stops at
//!   the cap;
//! - writes into a new folder only (`create_new` for every file) and
//!   removes it again on any error.
//!
//! [`Manifest`] then reads the manifest and checks that the INF it names
//! is inside the folder.

use std::{
    collections::HashSet,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use detent_depot_proto::{BUNDLE_MANIFEST, BundleManifest};

use super::DepotError;

/// Most entries in a bundle (a display driver folder has a few hundred).
pub const MAX_ENTRIES: usize = 20_000;
/// Most bytes one file may unpack to.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Most bytes a whole bundle may unpack to.
pub const MAX_TOTAL_BYTES: u64 = 6 * 1024 * 1024 * 1024;
/// Largest manifest read.
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

fn unsafe_name(name: &str) -> DepotError {
    DepotError::Verification(format!(
        "The driver bundle holds a file Detent won't unpack: {:?}.",
        detent_core::UntrustedText::new(name).as_str()
    ))
}

/// Whether `c` is one plain file or folder name Windows accepts as is.
fn safe_component(c: &str) -> bool {
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if c.is_empty() || c == "." || c == ".." || c.len() > 255 {
        return false;
    }
    if c.ends_with(['.', ' ']) || c.starts_with(' ') {
        return false;
    }
    if c.chars().any(|ch| {
        ch.is_control()
            || detent_core::is_invisible(ch)
            || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\' | '/')
    }) {
        return false;
    }
    let stem = c.split('.').next().unwrap_or(c);
    !RESERVED.iter().any(|r| stem.eq_ignore_ascii_case(r))
}

/// The relative path for zip entry `name` (forward slashes; a trailing `/`
/// marks a folder), or `None` if it is not a plain relative name.
#[must_use]
pub fn safe_entry_path(name: &str) -> Option<PathBuf> {
    let trimmed = name.strip_suffix('/').unwrap_or(name);
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return None;
    }
    let mut out = PathBuf::new();
    for c in trimmed.split('/') {
        if !safe_component(c) {
            return None;
        }
        out.push(c);
    }
    Some(out)
}

/// Unpacks the zip at `zip_path` into `dest`, which must not exist yet (see
/// the module docs). `cancel` is checked between entries and chunks.
///
/// # Errors
/// An unsafe or oversized entry ([`DepotError::Verification`]), a broken
/// zip, a file error or cancellation. `dest` is removed again.
pub fn unpack(zip_path: &Path, dest: &Path, cancel: &AtomicBool) -> Result<(), DepotError> {
    unpack_limited(zip_path, dest, cancel, Limits::DEFAULT)
}

/// Caps for [`unpack`].
#[derive(Debug, Clone, Copy)]
struct Limits {
    entries: usize,
    file: u64,
    total: u64,
}

impl Limits {
    const DEFAULT: Self = Self {
        entries: MAX_ENTRIES,
        file: MAX_FILE_BYTES,
        total: MAX_TOTAL_BYTES,
    };
}

fn unpack_limited(
    zip_path: &Path,
    dest: &Path,
    cancel: &AtomicBool,
    limits: Limits,
) -> Result<(), DepotError> {
    fs::create_dir(dest).map_err(|e| DepotError::Io(format!("{}: {e}", dest.display())))?;
    let r = unpack_into(zip_path, dest, cancel, limits);
    if r.is_err() {
        let _ = fs::remove_dir_all(dest);
    }
    r
}

fn unpack_into(
    zip_path: &Path,
    dest: &Path,
    cancel: &AtomicBool,
    limits: Limits,
) -> Result<(), DepotError> {
    let io = |p: &Path, e: std::io::Error| DepotError::Io(format!("{}: {e}", p.display()));
    let file = fs::File::open(zip_path).map_err(|e| io(zip_path, e))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| {
        DepotError::Verification(format!("The driver bundle is not a valid zip: {e}."))
    })?;
    if zip.len() > limits.entries {
        return Err(DepotError::Verification(format!(
            "The driver bundle has {} files, more than Detent unpacks.",
            zip.len()
        )));
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    for i in 0..zip.len() {
        if cancel.load(Ordering::Relaxed) {
            return Err(DepotError::Cancelled);
        }
        let mut entry = zip
            .by_index(i)
            .map_err(|e| DepotError::Verification(format!("The driver bundle is damaged: {e}.")))?;
        let name = String::from_utf8_lossy(entry.name_raw()).into_owned();
        let rel = safe_entry_path(&name).ok_or_else(|| unsafe_name(&name))?;
        if entry.is_symlink() {
            return Err(unsafe_name(&name));
        }
        let key = rel.to_string_lossy().to_lowercase();
        if !seen.insert(key) {
            return Err(DepotError::Verification(format!(
                "The driver bundle names {:?} twice.",
                detent_core::UntrustedText::new(&name).as_str()
            )));
        }
        let path = dest.join(&rel);
        if entry.is_dir() {
            fs::create_dir_all(&path).map_err(|e| io(&path, e))?;
            continue;
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
        }
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| io(&path, e))?;
        let mut written = 0u64;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(DepotError::Cancelled);
            }
            let n = entry.read(&mut buf).map_err(|e| {
                DepotError::Verification(format!("The driver bundle is damaged: {e}."))
            })?;
            if n == 0 {
                break;
            }
            written += n as u64;
            total += n as u64;
            if written > limits.file || total > limits.total {
                return Err(DepotError::Verification(
                    "The driver bundle unpacks to more than Detent allows.".into(),
                ));
            }
            out.write_all(&buf[..n]).map_err(|e| io(&path, e))?;
        }
    }
    Ok(())
}

/// A bundle's manifest, checked against the unpacked folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// What the manifest says.
    pub manifest: BundleManifest,
    /// The INF's path relative to the folder, with `\` separators (as
    /// `detent_sdio::verify::Claim::inf` takes it).
    pub inf: String,
    /// Every INF the bundle names, in the same form: [`Self::inf`] first,
    /// then the rest of the manifest's `infs`, each once. The PC installs
    /// the first that lists the device's hardware id for this system.
    pub infs: Vec<String>,
}

/// The most INFs one bundle may name.
const MAX_INFS: usize = 256;

/// `name` as a safe relative `.inf` path with `\` separators.
fn inf_path(name: &str) -> Result<String, DepotError> {
    let rel = safe_entry_path(name)
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("inf")))
        .ok_or_else(|| {
            DepotError::Verification("The driver bundle's manifest names no INF file.".into())
        })?;
    Ok(rel
        .iter()
        .map(|c| c.to_string_lossy())
        .collect::<Vec<_>>()
        .join("\\"))
}

impl Manifest {
    /// Reads [`BUNDLE_MANIFEST`] from the unpacked `dir`.
    ///
    /// # Errors
    /// No manifest, or one that is too big, malformed, or names an unsafe
    /// path or something other than an `.inf` file.
    pub fn read(dir: &Path) -> Result<Self, DepotError> {
        let path = dir.join(BUNDLE_MANIFEST);
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| DepotError::Verification("The driver bundle has no manifest.".into()))?;
        if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
            return Err(DepotError::Verification(
                "The driver bundle's manifest is not usable.".into(),
            ));
        }
        let mut text = String::new();
        fs::File::open(&path)
            .and_then(|f| f.take(MAX_MANIFEST_BYTES).read_to_string(&mut text))
            .map_err(|e| DepotError::Io(format!("{}: {e}", path.display())))?;
        let manifest: BundleManifest = serde_json::from_str(&text).map_err(|e| {
            DepotError::Verification(format!("The driver bundle's manifest is malformed: {e}."))
        })?;
        if manifest.infs.len() > MAX_INFS {
            return Err(DepotError::Verification(
                "The driver bundle's manifest names too many INF files.".into(),
            ));
        }
        let inf = inf_path(&manifest.inf)?;
        let mut infs = vec![inf.clone()];
        for name in &manifest.infs {
            let p = inf_path(name)?;
            if !infs.iter().any(|q| q.eq_ignore_ascii_case(&p)) {
                infs.push(p);
            }
        }
        Ok(Self {
            manifest,
            inf,
            infs,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Cursor;

    use detent_depot_proto::{Provenance, UpstreamKind};
    use zip::write::SimpleFileOptions;

    use super::*;

    /// A zip of `files` (name, bytes).
    pub(crate) fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (name, bytes) in files {
            if name.ends_with('/') {
                w.add_directory(*name, opts).unwrap();
            } else {
                w.start_file(*name, opts).unwrap();
                w.write_all(bytes).unwrap();
            }
        }
        w.finish().unwrap().into_inner()
    }

    pub(crate) fn manifest_json(offer: &str, inf: &str) -> Vec<u8> {
        manifest_json_infs(offer, inf, &[])
    }

    /// A manifest naming `inf` and, as its `infs` list, `infs`.
    pub(crate) fn manifest_json_infs(offer: &str, inf: &str, infs: &[&str]) -> Vec<u8> {
        serde_json::to_vec(&BundleManifest {
            offer_id: offer.into(),
            upstream: UpstreamKind::Sdio,
            inf: inf.into(),
            infs: infs.iter().map(|&i| i.to_owned()).collect(),
            provenance: Provenance {
                source: "test".into(),
                upstream_sha256: None,
                fetched_at: "2026-12-21T00:00:00Z".into(),
            },
        })
        .unwrap()
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("detent-bundle-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn try_unpack(dir: &Path, files: &[(&str, &[u8])]) -> Result<(), DepotError> {
        let z = dir.join("b.zip");
        fs::write(&z, zip_of(files)).unwrap();
        let out = dir.join("out");
        let _ = fs::remove_dir_all(&out);
        unpack(&z, &out, &AtomicBool::new(false))
    }

    #[test]
    fn names_must_be_plain_and_relative() {
        for ok in ["a.inf", "x64/net.sys", "Intel Wi-Fi/x64/", "a.b.c"] {
            assert!(safe_entry_path(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "/abs",
            "../x",
            "a/../b",
            "a/./b",
            "C:/x",
            "c:x",
            "a\\b",
            "a//b",
            "con.txt",
            "x/NUL",
            "lpt1",
            "dot.",
            "space ",
            " lead",
            "a:ads",
            "q?",
            "x\u{202e}y",
            "x\ny",
        ] {
            assert!(safe_entry_path(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn unpacks_a_good_bundle_and_reads_its_manifest() {
        let d = scratch("good");
        let m = manifest_json("sdio:p/x.inf", "intel/x64/netwtw.inf");
        try_unpack(
            &d,
            &[
                ("detent-bundle.json", &m),
                ("intel/", b""),
                ("intel/x64/netwtw.inf", b"[Version]"),
                ("intel/x64/netwtw.cat", b"cat"),
            ],
        )
        .unwrap();
        let out = d.join("out");
        assert_eq!(fs::read(out.join("intel/x64/netwtw.cat")).unwrap(), b"cat");
        let man = Manifest::read(&out).unwrap();
        assert_eq!(man.inf, r"intel\x64\netwtw.inf");
        assert_eq!(man.manifest.offer_id, "sdio:p/x.inf");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn refuses_traversal_duplicates_and_cleans_up() {
        let d = scratch("bad");
        for files in [
            vec![("ok.txt", &b"1"[..]), ("../evil.dll", b"x")],
            vec![("a/b.inf", b"1"), ("A/B.INF", b"2")],
            vec![("aux/x.sys", b"1")],
        ] {
            let e = try_unpack(&d, &files).unwrap_err();
            assert!(matches!(e, DepotError::Verification(_)), "{e:?}");
            assert!(!d.join("out").exists(), "the folder is removed again");
        }
        assert!(!d.parent().unwrap().join("evil.dll").exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_zip_bomb_stops_at_the_cap_and_cancel_stops() {
        let d = scratch("bomb");
        // Highly compressible: the header's size is not what is checked.
        let big = vec![0u8; 3 * 1024 * 1024];
        let z = d.join("b.zip");
        fs::write(&z, zip_of(&[("big.bin", &big)])).unwrap();
        assert!(fs::metadata(&z).unwrap().len() < 64 * 1024);
        let small = Limits {
            entries: 10,
            file: 1024 * 1024,
            total: 8 * 1024 * 1024,
        };
        let go = AtomicBool::new(false);
        let e = unpack_limited(&z, &d.join("out"), &go, small).unwrap_err();
        assert!(
            matches!(e, DepotError::Verification(ref m) if m.contains("more than")),
            "{e:?}"
        );
        assert!(!d.join("out").exists());
        let few = Limits {
            entries: 0,
            ..small
        };
        assert!(unpack_limited(&z, &d.join("out"), &go, few).is_err());
        let cancel = AtomicBool::new(true);
        assert_eq!(
            unpack(&z, &d.join("out"), &cancel).unwrap_err(),
            DepotError::Cancelled
        );
        assert!(!d.join("out").exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn manifests_must_name_a_safe_inf() {
        let d = scratch("man");
        for (inf, ok) in [
            ("a/b.inf", true),
            ("a/b.sys", false),
            ("../b.inf", false),
            ("C:/b.inf", false),
        ] {
            let dir = d.join("m");
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(BUNDLE_MANIFEST), manifest_json("x", inf)).unwrap();
            assert_eq!(Manifest::read(&dir).is_ok(), ok, "{inf}");
        }
        let empty = d.join("none");
        fs::create_dir_all(&empty).unwrap();
        assert!(Manifest::read(&empty).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn every_listed_inf_is_checked_and_listed_once() {
        let d = scratch("infs");
        fs::create_dir_all(&d).unwrap();
        let read = |inf: &str, infs: &[&str]| {
            fs::write(d.join(BUNDLE_MANIFEST), manifest_json_infs("x", inf, infs)).unwrap();
            Manifest::read(&d)
        };
        assert_eq!(read("a/b.inf", &[]).unwrap().infs, [r"a\b.inf"]);
        assert_eq!(
            read("a/b.inf", &["a/b.inf", "c/d.inf", "A/B.INF", "c/e.inf"])
                .unwrap()
                .infs,
            [r"a\b.inf", r"c\d.inf", r"c\e.inf"]
        );
        // One bad entry spoils the manifest.
        assert!(read("a/b.inf", &["a/b.inf", "../d.inf"]).is_err());
        assert!(read("a/b.inf", &["c/d.sys"]).is_err());
        let many: Vec<String> = (0..=MAX_INFS).map(|i| format!("i{i}.inf")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(read("a/b.inf", &many).is_err());
        fs::remove_dir_all(&d).unwrap();
    }
}
