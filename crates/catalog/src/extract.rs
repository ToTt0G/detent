// SPDX-License-Identifier: GPL-3.0-or-later

//! Extracting downloaded packages: a catalog `.cab`, or the `Display.Driver`
//! folder of NVIDIA's self-extracting 7z installer.
//!
//! Archives are untrusted. Entry names are checked component by component
//! (no `..`, roots, drive letters, alternate data streams, reserved device
//! names, characters Windows would rewrite) and files are written only below
//! a fresh destination folder with `create_new`. Total size and file count
//! are capped before and while writing.

use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use sevenz_rust2::{ArchiveReader, EntryDecision, Password};

use crate::error::SourceError;

/// Most bytes we write for one driver (GPU drivers are around 1.5 GiB).
pub const MAX_EXTRACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Most files we write for one driver.
pub const MAX_EXTRACT_FILES: usize = 20_000;
/// Most bytes decoded from an installer's archive to reach the driver
/// folder (the folder plus whatever shares its solid blocks).
pub const MAX_DECODED_BYTES: u64 = 2 * MAX_EXTRACT_BYTES;
/// Per-dictionary memory limit for the 7z decoder, in KiB.
const DECODER_MEMORY_LIMIT_KB: usize = 1536 * 1024;
/// How far into NVIDIA's EXE we look for the 7z archive (it starts after
/// the ~1 MiB self-extractor stub).
const SFX_SEARCH_BYTES: u64 = 16 * 1024 * 1024;

/// Whether `c` is a path component we are willing to create on Windows.
fn safe_component(c: &str) -> bool {
    if c.is_empty() || c == "." || c == ".." || c.len() > 255 {
        return false;
    }
    if c.ends_with(['.', ' ']) || c.starts_with(' ') {
        return false;
    }
    if c.chars()
        .any(|ch| ch.is_control() || matches!(ch, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return false;
    }
    !detent_sdio::extract::is_dos_device(c.split('.').next().unwrap_or(c))
}

/// `name` (with `/` or `\`) as a relative path of safe components, or `None`.
#[must_use]
pub fn safe_relative(name: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in name.split(['/', '\\']) {
        if !safe_component(c) {
            return None;
        }
        out.push(c);
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

/// Writes extracted entries below a fresh folder, keeping the caps.
struct Writer<'a> {
    dest: &'a Path,
    files: usize,
    bytes: u64,
    total: u64,
    progress: &'a dyn Fn(u64, u64),
    cancel: &'a AtomicBool,
}

impl Writer<'_> {
    fn write(&mut self, name: &str, r: &mut dyn Read) -> Result<(), SourceError> {
        let rel = safe_relative(name).ok_or_else(|| {
            SourceError::Verification(format!("unsafe file name {name:?} in archive"))
        })?;
        self.files += 1;
        if self.files > MAX_EXTRACT_FILES {
            return Err(SourceError::Verification(
                "archive holds too many files".into(),
            ));
        }
        let path = self.dest.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| SourceError::io(parent, e))?;
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| SourceError::io(&path, e))?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(SourceError::Cancelled);
            }
            let n = r.read(&mut buf).map_err(|e| SourceError::Archive {
                path: path.clone(),
                message: e.to_string(),
            })?;
            if n == 0 {
                return Ok(());
            }
            self.bytes += n as u64;
            if self.bytes > MAX_EXTRACT_BYTES {
                return Err(SourceError::TooLarge {
                    what: "extracted driver",
                    limit: MAX_EXTRACT_BYTES,
                });
            }
            f.write_all(&buf[..n])
                .map_err(|e| SourceError::io(&path, e))?;
            (self.progress)(self.bytes, self.total.max(self.bytes));
        }
    }
}

/// Runs `f` into a fresh `dest` (replacing an older one); removes `dest`
/// again if `f` fails.
fn into_fresh_dir(
    dest: &Path,
    f: impl FnOnce(&Path) -> Result<(), SourceError>,
) -> Result<(), SourceError> {
    if fs::symlink_metadata(dest).is_ok() {
        // `remove_dir_all` removes a link itself, never its target.
        fs::remove_dir_all(dest).map_err(|e| SourceError::io(dest, e))?;
    }
    fs::create_dir_all(dest).map_err(|e| SourceError::io(dest, e))?;
    let r = f(dest);
    if r.is_err() {
        let _ = fs::remove_dir_all(dest);
    }
    r
}

/// Extracts every file of the cabinet `cab` into a fresh `dest`.
pub fn extract_cab(
    cab: &Path,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<usize, SourceError> {
    let bad = |e: &dyn std::fmt::Display| SourceError::Archive {
        path: cab.to_owned(),
        message: e.to_string(),
    };
    let file = fs::File::open(cab).map_err(|e| SourceError::io(cab, e))?;
    let mut cabinet = cab::Cabinet::new(io::BufReader::new(file)).map_err(|e| bad(&e))?;
    let mut names = Vec::new();
    let mut total = 0u64;
    for folder in cabinet.folder_entries() {
        for entry in folder.file_entries() {
            names.push(entry.name().to_owned());
            total += u64::from(entry.uncompressed_size());
        }
    }
    if names.len() > MAX_EXTRACT_FILES || total > MAX_EXTRACT_BYTES {
        return Err(bad(&"cabinet is implausibly large"));
    }
    if names.is_empty() {
        return Err(bad(&"cabinet is empty"));
    }
    let count = names.len();
    into_fresh_dir(dest, |dest| {
        let mut w = Writer {
            dest,
            files: 0,
            bytes: 0,
            total,
            progress,
            cancel,
        };
        for name in &names {
            let mut r = cabinet.read_file(name).map_err(|e| bad(&e))?;
            w.write(name, &mut r)?;
        }
        Ok(())
    })?;
    Ok(count)
}

/// A reader over `inner` that starts at `base` (the 7z archive inside an EXE).
#[derive(Debug)]
pub struct OffsetReader<R> {
    inner: R,
    base: u64,
}

impl<R: Seek> OffsetReader<R> {
    /// The bytes of `inner` from `base` on.
    pub fn new(mut inner: R, base: u64) -> io::Result<Self> {
        inner.seek(SeekFrom::Start(base))?;
        Ok(Self { inner, base })
    }
}

impl<R: Read> Read for OffsetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<R: Seek> Seek for OffsetReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let abs = match pos {
            SeekFrom::Start(n) => self.inner.seek(SeekFrom::Start(self.base + n))?,
            other => self.inner.seek(other)?,
        };
        abs.checked_sub(self.base)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before archive start"))
    }
}

/// The 7z signature.
const SEVENZ_MAGIC: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];

/// CRC-32 (IEEE), as 7z's start header uses.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Where the 7z archive starts inside a self-extracting EXE: the first
/// signature whose start-header CRC is right and whose next header lies
/// inside the file.
pub fn find_7z(r: &mut (impl Read + Seek), file_len: u64) -> Result<Option<u64>, io::Error> {
    r.seek(SeekFrom::Start(0))?;
    let mut head = Vec::new();
    r.by_ref().take(SFX_SEARCH_BYTES).read_to_end(&mut head)?;
    Ok(find_7z_in(&head, file_len))
}

fn find_7z_in(head: &[u8], file_len: u64) -> Option<u64> {
    let mut at = 0;
    while let Some(i) = head[at..]
        .windows(SEVENZ_MAGIC.len())
        .position(|w| w == SEVENZ_MAGIC)
        .map(|p| p + at)
    {
        at = i + 1;
        let Some(h) = head.get(i..i + 32) else { break };
        let stored = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
        if h[6] != 0 || crc32(&h[12..32]) != stored {
            continue;
        }
        let next_off = u64::from_le_bytes(h[12..20].try_into().ok()?);
        let next_len = u64::from_le_bytes(h[20..28].try_into().ok()?);
        let end = (i as u64 + 32)
            .checked_add(next_off)
            .and_then(|v| v.checked_add(next_len));
        if end.is_some_and(|e| e <= file_len) {
            return Some(i as u64);
        }
    }
    None
}

fn norm(s: &str) -> String {
    s.replace('\\', "/").to_ascii_lowercase()
}

/// Extracts the files under `folder/` (case-insensitive) of the 7z archive
/// embedded in the self-extracting `exe` into a fresh `dest`, keeping their
/// paths. Returns the number of files written.
pub fn extract_sfx_folder(
    exe: &Path,
    folder: &str,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<usize, SourceError> {
    let bad = |e: &dyn std::fmt::Display| SourceError::Archive {
        path: exe.to_owned(),
        message: e.to_string(),
    };
    let mut file = io::BufReader::new(fs::File::open(exe).map_err(|e| SourceError::io(exe, e))?);
    let len = fs::metadata(exe)
        .map_err(|e| SourceError::io(exe, e))?
        .len();
    let base = find_7z(&mut file, len)
        .map_err(|e| SourceError::io(exe, e))?
        .ok_or_else(|| bad(&"no 7-Zip archive inside (not a self-extracting installer)"))?;
    let reader = OffsetReader::new(file, base).map_err(|e| SourceError::io(exe, e))?;
    let mut archive =
        ArchiveReader::new_with_memory_limit(reader, Password::empty(), DECODER_MEMORY_LIMIT_KB)
            .map_err(|e| bad(&e))?;
    let prefix = format!("{}/", norm(folder).trim_end_matches('/'));

    // Which entries we want, which blocks hold them, how much they are.
    let (wanted, blocks, total) = {
        let a = archive.archive();
        let mut wanted = BTreeSet::new();
        let mut blocks = BTreeSet::new();
        let mut total = 0u64;
        for (i, e) in a.files.iter().enumerate() {
            if e.is_directory() || !norm(e.name()).starts_with(&prefix) {
                continue;
            }
            if safe_relative(e.name()).is_none() {
                return Err(SourceError::Verification(format!(
                    "unsafe file name {:?} in archive",
                    e.name()
                )));
            }
            wanted.insert(e.name().to_owned());
            total = total.saturating_add(e.size());
            if let Some(&Some(b)) = a.stream_map.file_block_index.get(i) {
                blocks.insert(b);
            }
        }
        (wanted, blocks, total)
    };
    if wanted.is_empty() {
        return Err(bad(&format!("the installer has no {folder} folder")));
    }
    if wanted.len() > MAX_EXTRACT_FILES || total > MAX_EXTRACT_BYTES {
        return Err(bad(&"driver folder is implausibly large"));
    }
    // Everything in a block we decode is decompressed, wanted or not: cap
    // it too, so a small archive can't declare a huge entry in front of the
    // driver files and keep the helper decoding for hours.
    let decoded = {
        let a = archive.archive();
        a.files
            .iter()
            .enumerate()
            .filter(|(i, _)| {
                a.stream_map
                    .file_block_index
                    .get(*i)
                    .copied()
                    .flatten()
                    .is_some_and(|b| blocks.contains(&b))
            })
            .fold(0u64, |n, (_, e)| n.saturating_add(e.size()))
    };
    if decoded > MAX_DECODED_BYTES {
        return Err(bad(
            &"the driver folder's archive blocks are implausibly large",
        ));
    }
    // Whether an entry's block holds something we want, by entry name. The
    // callback is not called once per archive entry in order (a skipped
    // block's other entries, and empty entries, are visited differently),
    // so a running counter would describe the wrong entry.
    let needed_by_name: std::collections::HashMap<String, bool> = {
        let a = archive.archive();
        let mut m = std::collections::HashMap::new();
        for (i, e) in a.files.iter().enumerate() {
            let needed = a
                .stream_map
                .file_block_index
                .get(i)
                .copied()
                .flatten()
                .is_some_and(|b| blocks.contains(&b));
            *m.entry(e.name().to_owned()).or_insert(false) |= needed;
        }
        m
    };
    let count = wanted.len();
    into_fresh_dir(dest, |dest| {
        let mut w = Writer {
            dest,
            files: 0,
            bytes: 0,
            total,
            progress,
            cancel,
        };
        let mut failure = None;
        let mut left = count;
        let r = archive.for_each_entries_with_decision(|entry, reader| {
            if left == 0 {
                return Ok(EntryDecision::Stop);
            }
            if cancel.load(Ordering::Relaxed) {
                failure = Some(SourceError::Cancelled);
                return Ok(EntryDecision::Stop);
            }
            if entry.is_directory() || !wanted.contains(entry.name()) {
                // Blocks holding nothing we want are skipped, not decoded.
                if !needed_by_name.get(entry.name()).copied().unwrap_or(false) {
                    return Ok(EntryDecision::SkipBlock);
                }
                // Decoded only to reach the files after it: read it here, so
                // cancelling works in the middle of a large one.
                let mut buf = [0u8; 64 * 1024];
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        failure = Some(SourceError::Cancelled);
                        return Ok(EntryDecision::Stop);
                    }
                    if reader.read(&mut buf)? == 0 {
                        return Ok(EntryDecision::Continue);
                    }
                }
            }
            match w.write(entry.name(), reader) {
                Ok(()) => {
                    left -= 1;
                    Ok(EntryDecision::Continue)
                }
                Err(e) => {
                    failure = Some(e);
                    Ok(EntryDecision::Stop)
                }
            }
        });
        if let Some(f) = failure {
            return Err(f);
        }
        r.map_err(|e| bad(&e))?;
        if left != 0 {
            return Err(bad(
                &"the installer ended before all driver files were read",
            ));
        }
        Ok(())
    })?;
    Ok(count)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A fresh, empty folder under the system temp dir.
    pub(crate) fn temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::AtomicU32;
        static N: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!(
            "detent-catalog-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn unsafe_names_rejected() {
        for bad in [
            "../x",
            "a/../b",
            "/abs",
            "C:/x",
            "a:b",
            "con.txt",
            "a/nul",
            "x.",
            "a\u{1}b",
            "",
            "a//b",
            "COM0",
            "lpt0.dat",
            "com\u{00B9}",
            "LPT\u{00B3}.x",
            "conin$",
            "CONOUT$.log",
            "nul .txt",
            "Aux.tar.gz",
        ] {
            assert!(safe_relative(bad).is_none(), "{bad:?}");
        }
        for good in ["com10", "console.inf", "nul_x.sys", "lpt", "comx"] {
            assert!(safe_relative(good).is_some(), "{good:?}");
        }
        assert_eq!(
            safe_relative(r"Display.Driver\nv_dispi.inf").unwrap(),
            Path::new("Display.Driver").join("nv_dispi.inf")
        );
    }

    #[test]
    fn crc_matches_reference() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    /// A 7z archive (built with sevenz-rust2's encoder) behind a fake stub.
    pub(crate) fn sfx(dir: &Path, files: &[(&str, &[u8])]) -> PathBuf {
        use sevenz_rust2::{ArchiveEntry, ArchiveWriter, SourceReader};
        let archive = dir.join("a.7z");
        let mut w = ArchiveWriter::create(&archive).unwrap();
        // Solid, with the wanted folder in the middle of the block.
        let entries: Vec<_> = files
            .iter()
            .map(|(n, _)| ArchiveEntry::new_file(n))
            .collect();
        let readers: Vec<_> = files.iter().map(|(_, d)| SourceReader::new(*d)).collect();
        w.push_archive_entries(entries, readers).unwrap();
        w.finish().unwrap();
        // A stub that even contains a fake signature with a bad CRC.
        let mut exe = b"MZ\x90\0stub".to_vec();
        exe.extend_from_slice(&SEVENZ_MAGIC);
        exe.extend_from_slice(&[0; 40]);
        exe.extend(std::iter::repeat_n(0xCCu8, 5000));
        exe.extend(fs::read(&archive).unwrap());
        exe.extend_from_slice(b"trailing signature blob");
        let path = dir.join("installer.exe");
        fs::write(&path, exe).unwrap();
        path
    }

    #[test]
    fn sfx_folder_extracts_only_that_folder() {
        let dir = temp_dir("sfx");
        let exe = sfx(
            &dir,
            &[
                ("Display.Driver/nv_dispi.inf", b"[Version]\r\n"),
                ("Display.Driver/sub/x.dll", b"MZ dll"),
                ("HDAudio/hd.inf", b"[Version]\r\n"),
                ("setup.exe", b"MZ setup"),
            ],
        );
        let dest = dir.join("out");
        let n = extract_sfx_folder(
            &exe,
            "display.driver",
            &dest,
            &|_, _| {},
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(n, 2);
        assert!(dest.join("Display.Driver/nv_dispi.inf").is_file());
        assert_eq!(
            fs::read(dest.join("Display.Driver/sub/x.dll")).unwrap(),
            b"MZ dll"
        );
        assert!(!dest.join("HDAudio").exists());
        assert!(!dest.join("setup.exe").exists());
        // A missing folder is an error and leaves nothing behind.
        let err = extract_sfx_folder(
            &exe,
            "Nope",
            &dir.join("o2"),
            &|_, _| {},
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(err.to_string().contains("no Nope folder"), "{err}");
        assert!(!dir.join("o2").exists());
        // Not an SFX at all.
        fs::write(dir.join("plain.exe"), b"MZ nothing here").unwrap();
        assert!(
            extract_sfx_folder(
                &dir.join("plain.exe"),
                "x",
                &dir.join("o3"),
                &|_, _| {},
                &AtomicBool::new(false)
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn cab_round_trip() {
        let dir = temp_dir("cab");
        let cab = dir.join("t.cab");
        let mut b = cab::CabinetBuilder::new();
        {
            let f = b.add_folder(cab::CompressionType::MsZip);
            f.add_file("x64\\drv.inf");
            f.add_file("x64\\drv.cat");
        }
        let mut w = b.build(fs::File::create(&cab).unwrap()).unwrap();
        while let Some(mut fw) = w.next_file().unwrap() {
            let data: &[u8] = if fw.file_name().ends_with("inf") {
                b"inf"
            } else {
                b"cat"
            };
            fw.write_all(data).unwrap();
        }
        w.finish().unwrap();
        let dest = dir.join("out");
        assert_eq!(
            extract_cab(&cab, &dest, &|_, _| {}, &AtomicBool::new(false)).unwrap(),
            2
        );
        assert_eq!(fs::read(dest.join("x64").join("drv.inf")).unwrap(), b"inf");
        // Unsafe names are refused.
        let evil = dir.join("evil.cab");
        let mut b = cab::CabinetBuilder::new();
        b.add_folder(cab::CompressionType::None)
            .add_file("..\\evil.inf");
        let mut w = b.build(fs::File::create(&evil).unwrap()).unwrap();
        while let Some(mut fw) = w.next_file().unwrap() {
            fw.write_all(b"x").unwrap();
        }
        w.finish().unwrap();
        assert!(extract_cab(&evil, &dir.join("o2"), &|_, _| {}, &AtomicBool::new(false)).is_err());
        assert!(!dir.join("evil.inf").exists());
        let _ = fs::remove_dir_all(dir);
    }
}
