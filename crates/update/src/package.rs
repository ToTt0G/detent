//! The downloaded Velopack package (`.nupkg`, a zip): hash check against the
//! signed feed, and extracting every executable in it so its Authenticode
//! signature can be checked before anything is applied.

use std::{
    fs::File,
    io::{BufReader, Read, Write},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::{UpdateError, feed::Release};

/// Zip-bomb limits: entries and total uncompressed bytes we are willing to read.
const MAX_ENTRIES: usize = 4096;
const MAX_UNCOMPRESSED: u64 = 2 * 1024 * 1024 * 1024;

/// Executables that must be in every Detent package (Velopack puts the app
/// files under `lib/app/`).
pub const REQUIRED_FILES: &[&str] = &[
    "lib/app/detent-app.exe",
    "lib/app/detent-helper.exe",
    "lib/app/detent.exe",
];

/// File types Windows will run or load. Anything starting with `MZ` is
/// treated as an executable too, whatever its name.
const PE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "ocx", "cpl", "scr", "node", "efi", "com", "mui", "drv",
];

/// Script, installer, and loader-redirection extensions that cannot carry an
/// Authenticode PE signature and must never ship inside a Detent `.nupkg`.
const FORBIDDEN_EXTENSIONS: &[&str] = &[
    "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "msi",
    "msp", "msu", "lnk", "pif", "reg", "inf", "local",
];

const RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn valid_zip_entry_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.ends_with('/') {
        return false;
    }
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.len() > 255 {
            return false;
        }
        if part.ends_with(['.', ' ']) || part.starts_with(' ') {
            return false;
        }
        if part
            .chars()
            .any(|c| c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        {
            return false;
        }
        let stem = part.split('.').next().unwrap_or(part).to_ascii_lowercase();
        if RESERVED_NAMES.contains(&stem.as_str()) {
            return false;
        }
    }
    true
}

fn is_forbidden_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            FORBIDDEN_EXTENSIONS
                .iter()
                .any(|f| e.eq_ignore_ascii_case(f))
        })
}

/// SHA-256 (lowercase hex) and size of a file.
pub fn sha256_file(path: &Path) -> Result<(String, u64), UpdateError> {
    let f = File::open(path).map_err(|e| UpdateError::io(path, e))?;
    let mut r = BufReader::new(f);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut n_total = 0u64;
    loop {
        let n = r.read(&mut buf).map_err(|e| UpdateError::io(path, e))?;
        if n == 0 {
            break;
        }
        n_total += n as u64;
        h.update(&buf[..n]);
    }
    Ok((hex(&h.finalize()), n_total))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The file at `path` has exactly the size and SHA-256 the signed feed lists.
pub fn check_hash(path: &Path, release: &Release) -> Result<(), UpdateError> {
    let (sha, size) = sha256_file(path)?;
    if size != release.size {
        return Err(UpdateError::PackageMismatch(format!(
            "size {size}, the release says {}",
            release.size
        )));
    }
    if sha != release.sha256 {
        return Err(UpdateError::PackageMismatch(format!(
            "SHA-256 {sha}, the release says {}",
            release.sha256
        )));
    }
    Ok(())
}

fn is_pe_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| PE_EXTENSIONS.iter().any(|p| e.eq_ignore_ascii_case(p)))
}

/// Extracts every executable in the package at `pkg` into `scratch` (which
/// should be empty and private) and calls `verify(path, name_in_package)` on
/// each. Fails on the first file that `verify` rejects, if a required file is
/// missing, or if the zip is malformed, contains unsafe/duplicate/script
/// entries, or is too large. Returns how many files were verified.
pub fn verify_executables(
    pkg: &Path,
    scratch: &Path,
    verify: &mut dyn FnMut(&Path, &str) -> Result<(), UpdateError>,
) -> Result<usize, UpdateError> {
    use std::collections::HashSet;
    let bad = |e: &dyn std::fmt::Display| UpdateError::BadPackage(e.to_string());
    let f = File::open(pkg).map_err(|e| UpdateError::io(pkg, e))?;
    let mut zip = zip::ZipArchive::new(BufReader::new(f)).map_err(|e| bad(&e))?;
    if zip.len() > MAX_ENTRIES {
        return Err(bad(&format!("{} entries", zip.len())));
    }
    std::fs::create_dir_all(scratch).map_err(|e| UpdateError::io(scratch, e))?;
    let mut declared_total = 0u64;
    let mut actual_total = 0u64;
    let mut verified = 0usize;
    let mut seen_required = vec![false; REQUIRED_FILES.len()];
    let mut seen_names: HashSet<String> = HashSet::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| bad(&e))?;
        if entry.is_symlink() {
            return Err(bad(&"archive contains a symbolic link"));
        }
        let name = entry.name().map_err(|e| bad(&e))?.replace('\\', "/");
        if entry.is_dir() {
            let trimmed = name.trim_end_matches('/');
            if !trimmed.is_empty() && !valid_zip_entry_name(trimmed) {
                return Err(bad(&format!("unsafe directory name {name:?}")));
            }
            continue;
        }
        if !valid_zip_entry_name(&name) {
            return Err(bad(&format!("unsafe file name {name:?}")));
        }
        if !seen_names.insert(name.to_ascii_lowercase()) {
            return Err(bad(&format!("duplicate entry {name:?}")));
        }
        if is_forbidden_name(&name) {
            return Err(bad(&format!("unexpected script or loader file {name:?}")));
        }
        let declared_size = entry.size();
        declared_total = declared_total.saturating_add(declared_size);
        if declared_total > MAX_UNCOMPRESSED {
            return Err(bad(&"uncompressed size too large"));
        }
        // Read the first bytes to catch executables with innocent names.
        let mut head = [0u8; 2];
        let got = read_up_to(&mut entry, &mut head).map_err(|e| bad(&e))?;
        let is_pe = is_pe_name(&name) || (got == 2 && head == *b"MZ");
        if !is_pe {
            actual_total = actual_total.saturating_add(got as u64);
            if actual_total > MAX_UNCOMPRESSED {
                return Err(bad(&"uncompressed size too large"));
            }
            continue;
        }
        let expected_rest = declared_size
            .checked_sub(got as u64)
            .ok_or_else(|| bad(&format!("{name}: decompressed data exceeds declared size")))?;
        // Our own file name: nothing from the zip reaches the path.
        let ext = if is_pe_name(&name) {
            Path::new(&name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("bin")
        } else {
            "bin"
        };
        let out_path: PathBuf = scratch.join(format!("pe-{i}.{}", ext.to_ascii_lowercase()));
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)
            .map_err(|e| UpdateError::io(&out_path, e))?;
        out.write_all(&head[..got])
            .map_err(|e| UpdateError::io(&out_path, e))?;
        let budget = MAX_UNCOMPRESSED.saturating_sub(actual_total.saturating_add(got as u64));
        let cap = expected_rest.min(budget);
        let copied = std::io::copy(&mut (&mut entry).take(cap.saturating_add(1)), &mut out)
            .map_err(|e| UpdateError::io(&out_path, e))?;
        actual_total = actual_total
            .saturating_add(got as u64)
            .saturating_add(copied);
        if actual_total > MAX_UNCOMPRESSED {
            return Err(bad(&"uncompressed size too large"));
        }
        if copied != expected_rest {
            return Err(bad(&format!(
                "{name}: decompressed size does not match header"
            )));
        }
        // Confirm EOF so the zip reader always finishes CRC-32 verification.
        let mut extra = [0u8; 1];
        if entry.read(&mut extra).map_err(|e| bad(&e))? != 0 {
            return Err(bad(&format!("{name}: trailing decompressed bytes")));
        }
        out.sync_all().map_err(|e| UpdateError::io(&out_path, e))?;
        drop(out);
        verify(&out_path, &name)?;
        verified += 1;
        if let Some(k) = REQUIRED_FILES
            .iter()
            .position(|r| r.eq_ignore_ascii_case(&name))
        {
            seen_required[k] = true;
        }
    }
    if let Some(k) = seen_required.iter().position(|s| !s) {
        return Err(bad(&format!("{} is missing", REQUIRED_FILES[k])));
    }
    Ok(verified)
}

fn read_up_to(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;
    use zip::write::SimpleFileOptions;

    /// A fake package: the required exes, a dll, an MZ file with a text name
    /// and a plain file.
    pub(crate) fn make_pkg(path: &Path) {
        let mut z = zip::ZipWriter::new(File::create(path).unwrap());
        let o = SimpleFileOptions::default();
        for name in REQUIRED_FILES
            .iter()
            .chain(&["lib/app/x.dll", "Squirrel.exe"])
        {
            z.start_file(*name, o).unwrap();
            z.write_all(b"MZ fake pe").unwrap();
        }
        z.start_file("lib/app/readme.txt", o).unwrap();
        z.write_all(b"MZ sneaky").unwrap();
        z.start_file("lib/app/notes.md", o).unwrap();
        z.write_all(b"hello").unwrap();
        z.finish().unwrap();
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("detent-pkg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn verifies_every_executable() {
        let d = tmp("all");
        let pkg = d.join("p.nupkg");
        make_pkg(&pkg);
        let mut names = Vec::new();
        let n = verify_executables(&pkg, &d.join("x"), &mut |p, name| {
            assert!(p.starts_with(d.join("x")));
            names.push(name.to_owned());
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 6, "{names:?}");
        assert!(names.contains(&"lib/app/readme.txt".to_owned()));
        assert!(!names.contains(&"lib/app/notes.md".to_owned()));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn one_bad_signature_fails_all() {
        let d = tmp("bad");
        let pkg = d.join("p.nupkg");
        make_pkg(&pkg);
        let r = verify_executables(&pkg, &d.join("x"), &mut |_, name| {
            if name.ends_with("x.dll") {
                Err(UpdateError::Publisher {
                    file: name.into(),
                    reason: "nope".into(),
                })
            } else {
                Ok(())
            }
        });
        assert!(matches!(r, Err(UpdateError::Publisher { .. })));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_required_file_fails() {
        let d = tmp("missing");
        let pkg = d.join("p.nupkg");
        let mut z = zip::ZipWriter::new(File::create(&pkg).unwrap());
        z.start_file("lib/app/detent-app.exe", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"MZ").unwrap();
        z.finish().unwrap();
        let r = verify_executables(&pkg, &d.join("x"), &mut |_, _| Ok(()));
        assert!(matches!(r, Err(UpdateError::BadPackage(_))));
        assert!(verify_executables(&d.join("nope"), &d.join("x"), &mut |_, _| Ok(())).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rejects_traversal_duplicates_and_scripts() {
        for bad_name in [
            "../evil.txt",
            "lib/app/../../evil.txt",
            "/abs.txt",
            "lib/app/evil.ps1",
            "lib/app/evil.bat",
            "lib/app/detent-helper.exe.local",
            "lib/app/con.txt",
        ] {
            let d = tmp("bad-entry");
            let pkg = d.join("p.nupkg");
            let mut z = zip::ZipWriter::new(File::create(&pkg).unwrap());
            let o = SimpleFileOptions::default();
            for req in REQUIRED_FILES {
                z.start_file(*req, o).unwrap();
                z.write_all(b"MZ fake").unwrap();
            }
            z.start_file(bad_name, o).unwrap();
            z.write_all(b"hello").unwrap();
            z.finish().unwrap();
            let r = verify_executables(&pkg, &d.join("x"), &mut |_, _| Ok(()));
            assert!(
                matches!(r, Err(UpdateError::BadPackage(_))),
                "{bad_name}: {r:?}"
            );
            let _ = std::fs::remove_dir_all(&d);
        }

        // Case-insensitive duplicate entry must be rejected.
        let d = tmp("dup-entry");
        let pkg = d.join("p.nupkg");
        let mut z = zip::ZipWriter::new(File::create(&pkg).unwrap());
        let o = SimpleFileOptions::default();
        for req in REQUIRED_FILES {
            z.start_file(*req, o).unwrap();
            z.write_all(b"MZ fake").unwrap();
        }
        z.start_file("LIB/APP/DETENT-HELPER.EXE", o).unwrap();
        z.write_all(b"MZ dup").unwrap();
        z.finish().unwrap();
        let r = verify_executables(&pkg, &d.join("x"), &mut |_, _| Ok(()));
        assert!(matches!(r, Err(UpdateError::BadPackage(_))), "{r:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
