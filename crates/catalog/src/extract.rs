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
    collections::{BTreeSet, HashSet},
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use sevenz_rust2::{Archive, BlockDecoder, Password};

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
pub(crate) struct Writer<'a> {
    pub(crate) dest: &'a Path,
    pub(crate) files: usize,
    pub(crate) bytes: u64,
    pub(crate) total: u64,
    pub(crate) progress: &'a dyn Fn(u64, u64),
    pub(crate) cancel: &'a AtomicBool,
}

impl Writer<'_> {
    pub(crate) fn write_exact(
        &mut self,
        name: &str,
        r: &mut dyn Read,
        expected: u64,
        actual_decoded: &mut u64,
    ) -> Result<(), SourceError> {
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
        let mut written: u64 = 0;
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(SourceError::Cancelled);
            }
            let n = r.read(&mut buf).map_err(|e| SourceError::Archive {
                path: path.clone(),
                message: e.to_string(),
            })?;
            if n == 0 {
                break;
            }
            written = written.saturating_add(n as u64);
            *actual_decoded = actual_decoded.saturating_add(n as u64);
            self.bytes = self.bytes.saturating_add(n as u64);
            if written > expected || *actual_decoded > MAX_DECODED_BYTES {
                return Err(SourceError::Verification(format!(
                    "{name}: more data than the archive declares"
                )));
            }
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
        if written != expected {
            return Err(SourceError::Verification(format!(
                "{name}: truncated in archive"
            )));
        }
        Ok(())
    }
}

/// Runs `f` into a fresh `dest` (replacing an older one); removes `dest`
/// again if `f` fails.
pub(crate) fn into_fresh_dir(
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
    crate::cab_extract::extract_cab(cab, dest, progress, cancel)
}

/// Extracts the files of the cabinet `cab` whose name `select` accepts (it
/// sees the name with `/` separators, lower case) into a fresh `dest`.
/// Overlapping entries are refused only among the selected files, so one
/// file can be read from a cabinet that stores others overlapping (WiX
/// Burn's UX container does). Returns the number of files written.
pub fn extract_cab_matching(
    cab: &Path,
    select: &dyn Fn(&str) -> bool,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<usize, SourceError> {
    crate::cab_extract::extract_cab_matching(cab, select, dest, progress, cancel)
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
            SeekFrom::Start(n) => {
                let target = self.base.checked_add(n).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "archive seek overflow")
                })?;
                self.inner.seek(SeekFrom::Start(target))?
            }
            other => self.inner.seek(other)?,
        };
        abs.checked_sub(self.base)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before archive start"))
    }
}

/// The 7z signature.
pub(crate) const SEVENZ_MAGIC: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];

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
        if sevenz_header_fits(h, i as u64, file_len) {
            return Some(i as u64);
        }
    }
    None
}

/// Whether the 32-byte 7z start header `h`, found at `at` in a file of
/// `file_len` bytes, has the right CRC and a next header inside the file.
pub(crate) fn sevenz_header_fits(h: &[u8], at: u64, file_len: u64) -> bool {
    let Some(h) = h.get(..32) else { return false };
    if h[..6] != SEVENZ_MAGIC || h[6] != 0 {
        return false;
    }
    let stored = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
    if crc32(&h[12..32]) != stored {
        return false;
    }
    let field = |r: std::ops::Range<usize>| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&h[r]);
        u64::from_le_bytes(b)
    };
    let end = (at + 32)
        .checked_add(field(12..20))
        .and_then(|v| v.checked_add(field(20..28)));
    end.is_some_and(|e| e <= file_len)
}

pub(crate) fn norm(s: &str) -> String {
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
    let prefix = format!("{}/", norm(folder).trim_end_matches('/'));
    extract_sfx_matching(
        exe,
        &|name| name.starts_with(&prefix),
        &format!("{folder} folder"),
        dest,
        progress,
        cancel,
    )
}

/// Finds a 7z archive's start in an EXE of the given length.
pub(crate) type Locate7z = fn(&mut io::BufReader<fs::File>, u64) -> io::Result<Option<u64>>;

/// The 7z archive embedded in the self-extracting `exe`, opened.
fn open_sfx(exe: &Path) -> Result<(Archive, OffsetReader<io::BufReader<fs::File>>), SourceError> {
    open_7z_in(exe, find_7z)
}

/// The 7z archive inside `exe` that `locate` finds, opened.
fn open_7z_in(
    exe: &Path,
    locate: Locate7z,
) -> Result<(Archive, OffsetReader<io::BufReader<fs::File>>), SourceError> {
    let bad = |e: &dyn std::fmt::Display| SourceError::Archive {
        path: exe.to_owned(),
        message: e.to_string(),
    };
    let mut file = io::BufReader::new(fs::File::open(exe).map_err(|e| SourceError::io(exe, e))?);
    let len = fs::metadata(exe)
        .map_err(|e| SourceError::io(exe, e))?
        .len();
    let base = locate(&mut file, len)
        .map_err(|e| SourceError::io(exe, e))?
        .ok_or_else(|| bad(&"no 7-Zip archive inside (not a self-extracting installer)"))?;
    let mut reader = OffsetReader::new(file, base).map_err(|e| SourceError::io(exe, e))?;
    let archive =
        Archive::read_with_memory_limit(&mut reader, &Password::empty(), DECODER_MEMORY_LIMIT_KB)
            .map_err(|e| bad(&e))?;
    Ok((archive, reader))
}

/// The file names (as stored, not normalised) and sizes in the 7z archive
/// embedded in the self-extracting `exe`, without decoding any data. Names
/// are untrusted; check them with [`safe_relative`] before use.
pub fn list_sfx(exe: &Path) -> Result<Vec<(String, u64)>, SourceError> {
    let (archive, _) = open_sfx(exe)?;
    Ok(archive
        .files
        .iter()
        .filter(|e| !e.is_directory())
        .map(|e| (e.name().to_owned(), e.size()))
        .collect())
}

/// Extracts the files of the 7z archive embedded in the self-extracting
/// `exe` whose name `select` accepts (it sees the name with `/` separators,
/// lower case) into a fresh `dest`, keeping their paths. `what` names the
/// selection in the error when nothing matches. Returns the number of
/// files written.
pub fn extract_sfx_matching(
    exe: &Path,
    select: &dyn Fn(&str) -> bool,
    what: &str,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<usize, SourceError> {
    extract_7z_matching(exe, find_7z, select, what, dest, progress, cancel)
}

/// [`extract_sfx_matching`] for the 7z archive `locate` finds in `exe`.
pub(crate) fn extract_7z_matching(
    exe: &Path,
    locate: Locate7z,
    select: &dyn Fn(&str) -> bool,
    what: &str,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<usize, SourceError> {
    let bad = |e: &dyn std::fmt::Display| SourceError::Archive {
        path: exe.to_owned(),
        message: e.to_string(),
    };
    let (archive, mut reader) = open_7z_in(exe, locate)?;
    let password = Password::empty();

    // Identify wanted entries by exact archive index (not by entry name, so a
    // duplicate name in an unrelated solid block can never trick us into
    // decoding that block).
    let mut wanted = BTreeSet::new();
    let mut seen_names = HashSet::new();
    let mut blocks = BTreeSet::new();
    let mut total = 0u64;
    for (i, e) in archive.files.iter().enumerate() {
        if e.is_directory() || !select(&norm(e.name())) {
            continue;
        }
        if archive.is_file_encrypted(i) {
            return Err(bad(&"encrypted entries are not supported"));
        }
        if safe_relative(e.name()).is_none() {
            return Err(SourceError::Verification(format!(
                "unsafe file name {:?} in archive",
                e.name()
            )));
        }
        if !seen_names.insert(norm(e.name())) {
            return Err(SourceError::Verification(format!(
                "duplicate file name {:?} in archive",
                e.name()
            )));
        }
        wanted.insert(i);
        total = total.saturating_add(e.size());
        if let Some(&Some(b)) = archive.stream_map.file_block_index.get(i) {
            blocks.insert(b);
        }
    }
    if wanted.is_empty() {
        return Err(bad(&format!("the installer has no {what}")));
    }
    if wanted.len() > MAX_EXTRACT_FILES || total > MAX_EXTRACT_BYTES {
        return Err(bad(&"driver folder is implausibly large"));
    }

    // Everything in a block up to the last wanted entry in that block must be
    // decompressed: cap that before decoding any block.
    let mut decoded: u64 = 0;
    for &b in &blocks {
        let last = wanted
            .iter()
            .copied()
            .filter(|&i| archive.stream_map.file_block_index.get(i) == Some(&Some(b)))
            .max();
        let first = archive.stream_map.block_first_file_index.get(b).copied();
        if let (Some(first), Some(last)) = (first, last) {
            for e in archive.files.get(first..=last).unwrap_or_default() {
                decoded = decoded.saturating_add(e.size());
            }
        }
    }
    if decoded > MAX_DECODED_BYTES {
        return Err(bad(
            &"the driver folder's archive blocks are implausibly large",
        ));
    }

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
        let mut actual_decoded: u64 = 0;
        // Streamless (0-byte) wanted entries have no block.
        for &i in &wanted {
            let e = &archive.files[i];
            if !e.has_stream() {
                w.write_exact(e.name(), &mut io::empty(), 0, &mut actual_decoded)?;
            }
        }
        for b in blocks {
            let first = archive.stream_map.block_first_file_index[b];
            let last = wanted
                .iter()
                .copied()
                .filter(|&i| archive.stream_map.file_block_index.get(i) == Some(&Some(b)))
                .max()
                .unwrap_or(first);
            let mut failure: Option<SourceError> = None;
            let mut index = first;
            BlockDecoder::new(1, b, &archive, &password, &mut reader)
                .for_each_entries(&mut |entry, entry_reader| {
                    let i = index;
                    index += 1;
                    if cancel.load(Ordering::Relaxed) {
                        failure = Some(SourceError::Cancelled);
                        return Ok(false);
                    }
                    if !wanted.contains(&i) && entry.has_stream() && i < last {
                        let mut buf = [0u8; 64 * 1024];
                        loop {
                            if cancel.load(Ordering::Relaxed) {
                                failure = Some(SourceError::Cancelled);
                                return Ok(false);
                            }
                            let n = entry_reader.read(&mut buf)?;
                            if n == 0 {
                                break;
                            }
                            actual_decoded = actual_decoded.saturating_add(n as u64);
                            if actual_decoded > MAX_DECODED_BYTES {
                                failure = Some(bad(
                                    &"the driver folder's archive blocks are implausibly large",
                                ));
                                return Ok(false);
                            }
                        }
                    }
                    if wanted.contains(&i)
                        && entry.has_stream()
                        && let Err(e) = w.write_exact(
                            entry.name(),
                            entry_reader,
                            entry.size(),
                            &mut actual_decoded,
                        )
                    {
                        failure = Some(e);
                        return Ok(false);
                    }
                    Ok(i < last)
                })
                .map_err(|e| failure.take().unwrap_or_else(|| bad(&e)))?;
            if let Some(f) = failure {
                return Err(f);
            }
        }
        if w.files != count {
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

    #[test]
    fn cab_mszip_multi_block_round_trip() {
        let n_files = 50usize;
        let dir = temp_dir("cab-multi-block");
        let cab = dir.join("big.cab");
        let mut b = cab::CabinetBuilder::new();
        {
            let f = b.add_folder(cab::CompressionType::MsZip);
            for i in 0..n_files {
                f.add_file(format!("files\\f{i:04}.bin"));
            }
        }
        let payload: Vec<u8> = (0..32 * 1024usize)
            .map(|k| u8::try_from(((k / 16) ^ (k % 251)) & 0xFF).unwrap())
            .collect();
        let mut w = b.build(fs::File::create(&cab).unwrap()).unwrap();
        let mut idx = 0u16;
        while let Some(mut fw) = w.next_file().unwrap() {
            let mut data = payload.clone();
            let [lo, hi] = idx.to_le_bytes();
            data[0] = lo;
            data[1] = hi;
            fw.write_all(&data).unwrap();
            idx += 1;
        }
        w.finish().unwrap();
        let dest = dir.join("out");
        let count = extract_cab(&cab, &dest, &|_, _| {}, &AtomicBool::new(false)).unwrap();
        assert_eq!(count, n_files);
        // Verify first and last file contents across multi-block MSZIP dictionary carryover.
        let first = fs::read(dest.join("files/f0000.bin")).unwrap();
        let last = fs::read(dest.join(format!("files/f{:04}.bin", n_files - 1))).unwrap();
        let [last_lo, last_hi] = u16::try_from(n_files - 1).unwrap().to_le_bytes();
        assert_eq!(first.len(), 32 * 1024);
        assert_eq!(first[0], 0);
        assert_eq!(first[2..], payload[2..]);
        assert_eq!(last.len(), 32 * 1024);
        assert_eq!(last[0], last_lo);
        assert_eq!(last[1], last_hi);
        assert_eq!(last[2..], payload[2..]);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn cab_lzx_and_malformed_offsets() {
        let dir = temp_dir("cab-lzx");
        // Valid 2-file LZX cabinet (from the MS-CAB test vector).
        let lzx: &[u8] = b"\x4d\x53\x43\x46\x00\x00\x00\x00\x97\x00\x00\x00\x00\x00\x00\
            \x00\x2c\x00\x00\x00\x00\x00\x00\x00\x03\x01\x01\x00\x02\x00\
            \x00\x00\x2d\x05\x00\x00\x5b\x00\x00\x00\x01\x00\x03\x13\x0f\
            \x00\x00\x00\x00\x00\x00\x00\x00\x00\x21\x53\x0d\xb2\x20\x00\
            \x68\x69\x2e\x74\x78\x74\x00\x10\x00\x00\x00\x0f\x00\x00\x00\
            \x00\x00\x21\x53\x0b\xb2\x20\x00\x62\x79\x65\x2e\x74\x78\x74\
            \x00\x5c\xef\x2a\xc7\x34\x00\x1f\x00\x5b\x80\x80\x8d\x00\x30\
            \xf0\x01\x10\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x48\
            \x65\x6c\x6c\x6f\x2c\x20\x77\x6f\x72\x6c\x64\x21\x0d\x0a\x53\
            \x65\x65\x20\x79\x6f\x75\x20\x6c\x61\x74\x65\x72\x21\x0d\x0a\
            \x00";
        let lzx_path = dir.join("lzx.cab");
        fs::write(&lzx_path, lzx).unwrap();
        let out = dir.join("lzx-out");
        assert_eq!(
            extract_cab(&lzx_path, &out, &|_, _| {}, &AtomicBool::new(false)).unwrap(),
            2
        );
        assert_eq!(fs::read(out.join("hi.txt")).unwrap(), b"Hello, world!\r\n");
        assert_eq!(
            fs::read(out.join("bye.txt")).unwrap(),
            b"See you later!\r\n"
        );

        // Crafted CAB where uncompressed_offset exceeds the folder's decoded
        // data must return Err (cab-0.6 panicked with index out of bounds).
        let mut oob = lzx.to_vec();
        // Second CFFILE's uncompressed_offset sits at byte 71..75.
        oob[71..75].copy_from_slice(&0x0010_0000u32.to_le_bytes());
        let oob_path = dir.join("oob.cab");
        fs::write(&oob_path, &oob).unwrap();
        assert!(
            extract_cab(
                &oob_path,
                &dir.join("oob-out"),
                &|_, _| {},
                &AtomicBool::new(false)
            )
            .is_err()
        );

        // Overlapping file ranges inside a folder are rejected.
        let mut ov = lzx.to_vec();
        ov[71..75].copy_from_slice(&0u32.to_le_bytes());
        let ov_path = dir.join("overlap.cab");
        fs::write(&ov_path, &ov).unwrap();
        assert!(
            extract_cab(
                &ov_path,
                &dir.join("ov-out"),
                &|_, _| {},
                &AtomicBool::new(false)
            )
            .is_err()
        );
        // Selecting one of the overlapping files reads it alone.
        assert_eq!(
            extract_cab_matching(
                &ov_path,
                &|n| n == "bye.txt",
                &dir.join("ov-one"),
                &|_, _| {},
                &AtomicBool::new(false)
            )
            .unwrap(),
            1
        );
        assert_eq!(
            fs::read(dir.join("ov-one").join("bye.txt")).unwrap(),
            // 16 bytes from offset 0, where the crafted entry now points.
            b"Hello, world!\r\nS"
        );
        assert!(!dir.join("ov-one").join("hi.txt").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn sfx_handles_empty_files_and_ignores_unneeded_blocks_with_duplicate_names() {
        use sevenz_rust2::{ArchiveEntry, ArchiveWriter, SourceReader};
        let dir = temp_dir("sfx-blocks");
        let archive = dir.join("a.7z");
        let mut w = ArchiveWriter::create(&archive).unwrap();
        // Block 0: unneeded file named "junk.bin" (not in Display.Driver).
        w.push_archive_entry(ArchiveEntry::new_file("junk.bin"), Some(&b"block0"[..]))
            .unwrap();
        // Block 1 (solid): empty file in Display.Driver + duplicate "junk.bin" + real INF.
        w.push_archive_entries(
            vec![
                ArchiveEntry::new_file("junk.bin"),
                ArchiveEntry::new_file("Display.Driver/empty.txt"),
                ArchiveEntry::new_file("Display.Driver/nv_dispi.inf"),
            ],
            vec![
                SourceReader::new(&b"b1"[..]),
                SourceReader::new(&b""[..]),
                SourceReader::new(&b"[Version]\r\n"[..]),
            ],
        )
        .unwrap();
        w.finish().unwrap();
        let mut exe = b"MZ\x90\0stub".to_vec();
        exe.extend(fs::read(&archive).unwrap());
        let exe_path = dir.join("inst.exe");
        fs::write(&exe_path, exe).unwrap();

        let dest = dir.join("out");
        let n = extract_sfx_folder(
            &exe_path,
            "Display.Driver",
            &dest,
            &|_, _| {},
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            fs::read(dest.join("Display.Driver/empty.txt")).unwrap(),
            b""
        );
        assert_eq!(
            fs::read(dest.join("Display.Driver/nv_dispi.inf")).unwrap(),
            b"[Version]\r\n"
        );
        assert!(!dest.join("junk.bin").exists());

        // OffsetReader::seek rejects u64 overflow instead of panicking.
        let mut r = OffsetReader::new(io::Cursor::new(vec![0u8; 16]), 8).unwrap();
        assert!(r.seek(SeekFrom::Start(u64::MAX)).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}
