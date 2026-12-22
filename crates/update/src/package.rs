//! The downloaded Velopack package (`.nupkg`, a zip): hash check against its
//! release, extracting every executable in it so its Authenticode signature
//! can be checked before anything is applied, and unpacking the files it
//! installs.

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

/// `(index, name, contents, size)` of one file in a package.
type OnFile<'a> = dyn FnMut(usize, &str, &mut dyn Read, u64) -> Result<(), UpdateError> + 'a;

/// Calls `f(index, name, contents, size)` for every file in the package at
/// `pkg`, in order. Refuses the package when it has too many entries, is too
/// large unpacked, or has a link or an unsafe, repeated or script name: no
/// name that reaches `f` can lead out of a folder it is joined to.
fn each_file(pkg: &Path, f: &mut OnFile<'_>) -> Result<(), UpdateError> {
    use std::collections::HashSet;
    let bad = |e: &dyn std::fmt::Display| UpdateError::BadPackage(e.to_string());
    let file = File::open(pkg).map_err(|e| UpdateError::io(pkg, e))?;
    let mut zip = zip::ZipArchive::new(BufReader::new(file)).map_err(|e| bad(&e))?;
    if zip.len() > MAX_ENTRIES {
        return Err(bad(&format!("{} entries", zip.len())));
    }
    let mut total = 0u64;
    let mut seen: HashSet<String> = HashSet::new();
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
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(bad(&format!("duplicate entry {name:?}")));
        }
        if is_forbidden_name(&name) {
            return Err(bad(&format!("unexpected script or loader file {name:?}")));
        }
        // What is written is held to the declared size ([`write_exact`]),
        // so this bounds it too.
        let size = entry.size();
        total = total.saturating_add(size);
        if total > MAX_UNCOMPRESSED {
            return Err(bad(&"uncompressed size too large"));
        }
        f(i, &name, &mut entry, size)?;
    }
    Ok(())
}

/// Writes `contents` to the new file `path` and flushes it to disk. It must
/// be exactly `size` bytes; reading to its end also checks its CRC-32.
/// Returns its SHA-256 (lowercase hex).
fn write_exact(
    path: &Path,
    name: &str,
    contents: &mut dyn Read,
    size: u64,
) -> Result<String, UpdateError> {
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| UpdateError::io(path, e))?;
    let mut contents = contents.take(size.saturating_add(1));
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        let n = contents
            .read(&mut buf)
            .map_err(|e| UpdateError::BadPackage(format!("{name}: {e}")))?;
        if n == 0 {
            break;
        }
        written += n as u64;
        hash.update(&buf[..n]);
        out.write_all(&buf[..n])
            .map_err(|e| UpdateError::io(path, e))?;
    }
    if written != size {
        return Err(UpdateError::BadPackage(format!(
            "{name}: decompressed size does not match header"
        )));
    }
    out.sync_all().map_err(|e| UpdateError::io(path, e))?;
    Ok(hex(&hash.finalize()))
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
    std::fs::create_dir_all(scratch).map_err(|e| UpdateError::io(scratch, e))?;
    let mut verified = 0usize;
    let mut seen_required = vec![false; REQUIRED_FILES.len()];
    each_file(pkg, &mut |i, name, contents, size| {
        // Read the first bytes to catch executables with innocent names.
        let mut head = [0u8; 2];
        let got = read_up_to(contents, &mut head)
            .map_err(|e| UpdateError::BadPackage(format!("{name}: {e}")))?;
        if !is_pe_name(name) && !(got == 2 && head == *b"MZ") {
            return Ok(());
        }
        // Our own file name: nothing from the zip reaches the path.
        let ext = if is_pe_name(name) {
            Path::new(name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("bin")
        } else {
            "bin"
        };
        let out_path: PathBuf = scratch.join(format!("pe-{i}.{}", ext.to_ascii_lowercase()));
        write_exact(&out_path, name, &mut (&head[..got]).chain(contents), size)?;
        verify(&out_path, name)?;
        verified += 1;
        if let Some(k) = REQUIRED_FILES
            .iter()
            .position(|r| r.eq_ignore_ascii_case(name))
        {
            seen_required[k] = true;
        }
        Ok(())
    })?;
    if let Some(k) = seen_required.iter().position(|s| !s) {
        return Err(UpdateError::BadPackage(format!(
            "{} is missing",
            REQUIRED_FILES[k]
        )));
    }
    Ok(verified)
}

/// Where the app's files are in a package.
const APP_PREFIX: &str = "lib/app/";
/// Velopack's own two programs, and where its MSI puts them: next to
/// `current`, not in it. Everything else goes into `current`.
const ROOT_FILES: &[(&str, &str)] = &[
    ("Squirrel.exe", "Update.exe"),
    ("Detent_ExecutionStub.exe", "Detent.exe"),
];
/// Installed files a package must bring (paths below the install root).
pub(crate) const INSTALLED_FILES: &[&str] = &[
    "current/detent-app.exe",
    "current/detent-helper.exe",
    "current/detent.exe",
    "current/sq.version",
    "Update.exe",
    "Detent.exe",
];

/// Where the package's file `name` is installed, below the install root;
/// `None` for the package's own metadata.
fn installed_path(name: &str) -> Result<Option<String>, UpdateError> {
    let Some(rel) = name.strip_prefix(APP_PREFIX) else {
        return Ok(None);
    };
    if let Some((_, to)) = ROOT_FILES.iter().find(|(from, _)| *from == rel) {
        return Ok(Some((*to).to_owned()));
    }
    // Velopack would install any other stub next to `current` as well.
    if rel.to_ascii_lowercase().ends_with("_executionstub.exe") {
        return Err(UpdateError::BadPackage(format!("unexpected stub {name:?}")));
    }
    Ok(Some(format!("current/{rel}")))
}

/// Unpacks the files the package installs into the empty folder `dest`, laid
/// out as Velopack's MSI lays them out below the install root. Every file is
/// flushed to disk. Returns each one's path (with `/`) and SHA-256. Refuses
/// what [`verify_executables`] refuses, and a package without all of
/// [`INSTALLED_FILES`].
pub(crate) fn unpack(pkg: &Path, dest: &Path) -> Result<Vec<(String, String)>, UpdateError> {
    let mut files: Vec<(String, String)> = Vec::new();
    each_file(pkg, &mut |_, name, contents, size| {
        let Some(rel) = installed_path(name)? else {
            return Ok(());
        };
        let to = dest.join(&rel);
        if let Some(dir) = to.parent() {
            std::fs::create_dir_all(dir).map_err(|e| UpdateError::io(dir, e))?;
        }
        let sha256 = write_exact(&to, name, contents, size)?;
        files.push((rel, sha256));
        Ok(())
    })?;
    for want in INSTALLED_FILES {
        if !files.iter().any(|(p, _)| p == want) {
            return Err(UpdateError::BadPackage(format!("no file for {want}")));
        }
    }
    Ok(files)
}

fn read_up_to(r: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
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

    /// A package with these files.
    pub(crate) fn zip_of(path: &Path, files: &[(&str, &[u8])]) {
        let mut z = zip::ZipWriter::new(File::create(path).unwrap());
        for (name, contents) in files {
            z.start_file(*name, SimpleFileOptions::default()).unwrap();
            z.write_all(contents).unwrap();
        }
        z.finish().unwrap();
    }

    /// The files of a package as vpk lays them out, each saying `version`.
    pub(crate) fn detent_files(version: &str) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = [
            "Detent.nuspec",
            "setup.ico",
            "lib/app/Detent_ExecutionStub.exe",
            "lib/app/detent-app.exe",
            "lib/app/detent-helper.exe",
            "lib/app/detent.exe",
            "lib/app/sq.version",
        ]
        .iter()
        .map(|n| ((*n).to_owned(), format!("MZ {n} {version}").into_bytes()))
        .collect();
        // The same in every version.
        files.push(("lib/app/LICENSE.txt".into(), b"GPL".to_vec()));
        files.push(("lib/app/licenses/OFL.txt".into(), b"OFL".to_vec()));
        files.push(("lib/app/Squirrel.exe".into(), b"MZ updater".to_vec()));
        files
    }

    pub(crate) fn detent_pkg(path: &Path, files: &[(String, Vec<u8>)]) {
        let files: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_slice()))
            .collect();
        zip_of(path, &files);
    }

    #[test]
    fn unpacks_as_the_msi_lays_files_out() {
        let d = tmp("unpack");
        let pkg = d.join("p.nupkg");
        detent_pkg(&pkg, &detent_files("1"));
        let mut files = unpack(&pkg, &d.join("x")).unwrap();
        files.sort();
        let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "Detent.exe",
                "Update.exe",
                "current/LICENSE.txt",
                "current/detent-app.exe",
                "current/detent-helper.exe",
                "current/detent.exe",
                "current/licenses/OFL.txt",
                "current/sq.version",
            ]
        );
        for (name, sha) in &files {
            assert_eq!(sha256_file(&d.join("x").join(name)).unwrap().0, *sha);
        }
        assert_eq!(
            std::fs::read(d.join("x/Update.exe")).unwrap(),
            b"MZ updater"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unpack_refuses_other_layouts() {
        let d = tmp("layout");
        let pkg = d.join("p.nupkg");
        // Anything missing.
        for skip in 0..detent_files("1").len() {
            let mut files = detent_files("1");
            let (gone, _) = files.remove(skip);
            detent_pkg(&pkg, &files);
            let dest = d.join(format!("x{skip}"));
            let needed = gone.starts_with(APP_PREFIX)
                && !gone.contains("icense")
                && !gone.contains("LICENSE");
            assert_eq!(unpack(&pkg, &dest).is_err(), needed, "{gone}");
        }
        for extra in [
            "lib/app/../../../evil.dll",
            "lib/app/x.dll:ads",
            "lib/app/Other_ExecutionStub.exe",
            "lib/app/DETENT.EXE",
            "C:/evil.dll",
        ] {
            let mut files = detent_files("1");
            files.push((extra.to_owned(), b"MZ".to_vec()));
            detent_pkg(&pkg, &files);
            let r = unpack(&pkg, &d.join("bad"));
            assert!(
                matches!(r, Err(UpdateError::BadPackage(_))),
                "{extra}: {r:?}"
            );
            assert!(!d.join("evil.dll").exists());
            let _ = std::fs::remove_dir_all(d.join("bad"));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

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
