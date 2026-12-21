// SPDX-License-Identifier: GPL-3.0-or-later

//! Driver files inside OEM installers, read without running them:
//!
//! - **Dell Update Packages** are signed EXEs with a 7z archive appended.
//!   The stub before it can hold other 7z signatures (even small valid
//!   archives), so the payload is the **last** signature whose start header
//!   checks out and whose next header lies inside the file
//!   ([`find_appended_7z`], [`extract_appended_7z`]).
//! - **HP SoftPaqs** are EXEs with an MSCF cabinet inside. Any other `MSCF`
//!   bytes in the stub fail the header checks or claim more bytes than the
//!   file has; of the plausible cabinets the largest is the payload
//!   ([`find_embedded_cab`], [`extract_embedded_cab`]).
//! - **Inno Setup** installers (Lenovo's driver packages) are read with the
//!   `inno` crate's parser; the files they would install are written below
//!   one folder, with the destination's leading `{constant}` dropped
//!   ([`extract_inno`]).
//!
//! The same rules as [`crate::extract`] apply: entry names are checked
//! component by component, files are created fresh below `dest`, and total
//! size and count are capped. Finding the archive reads the whole EXE once,
//! in chunks.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufReader, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{
    cab_extract::{FILE_SIGNATURE as CAB_MAGIC, MAX_TOTAL_CAB_SIZE, extract_cab_at},
    error::SourceError,
    extract::{
        MAX_EXTRACT_BYTES, MAX_EXTRACT_FILES, SEVENZ_MAGIC, Writer, extract_7z_matching,
        into_fresh_dir, safe_relative, sevenz_header_fits,
    },
};

/// Bytes read per step while looking for an embedded archive.
const SCAN_CHUNK: usize = 4 * 1024 * 1024;
/// Most signature hits looked at in one file (real installers have a few).
const MAX_CANDIDATES: usize = 4096;

/// Offsets of every `magic` in `r` (at most [`MAX_CANDIDATES`]), reading
/// it from the start in chunks.
fn scan(r: &mut (impl Read + Seek), magic: &[u8]) -> io::Result<Vec<u64>> {
    r.seek(SeekFrom::Start(0))?;
    let keep = magic.len() - 1;
    let mut buf = vec![0u8; SCAN_CHUNK + keep];
    let mut carried = 0usize;
    // File offset of buf[0].
    let mut base = 0u64;
    let mut out = Vec::new();
    loop {
        let n = r.read(&mut buf[carried..])?;
        if n == 0 {
            return Ok(out);
        }
        let filled = carried + n;
        let window = &buf[..filled];
        let mut at = 0;
        while let Some(p) = window[at..].windows(magic.len()).position(|w| w == magic) {
            out.push(base + (at + p) as u64);
            if out.len() >= MAX_CANDIDATES {
                return Ok(out);
            }
            at += p + 1;
        }
        // Keep the tail that could start a signature cut by the chunk end.
        let tail = filled.min(keep);
        buf.copy_within(filled - tail..filled, 0);
        base += (filled - tail) as u64;
        carried = tail;
    }
}

/// Reads up to `n` bytes at `at`.
fn read_at(r: &mut (impl Read + Seek), at: u64, n: usize) -> io::Result<Vec<u8>> {
    r.seek(SeekFrom::Start(at))?;
    let mut buf = Vec::with_capacity(n);
    r.by_ref().take(n as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Where the 7z archive appended to a Dell Update Package starts: the last
/// valid 7z start header in the file.
pub fn find_appended_7z(r: &mut (impl Read + Seek), file_len: u64) -> io::Result<Option<u64>> {
    let hits = scan(r, &SEVENZ_MAGIC)?;
    for at in hits.into_iter().rev() {
        if sevenz_header_fits(&read_at(r, at, 32)?, at, file_len) {
            return Ok(Some(at));
        }
    }
    Ok(None)
}

/// The size a plausible cabinet header `h` at `at` claims, if it fits in a
/// file of `file_len` bytes.
fn cab_header_size(h: &[u8], at: u64, file_len: u64) -> Option<u64> {
    let h = h.get(..36)?;
    let u32_at = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let u16_at = |i: usize| u16::from_le_bytes([h[i], h[i + 1]]);
    let size = u32_at(8);
    let plausible = h[..4] == CAB_MAGIC
        && u32_at(4) == 0
        && u32_at(12) == 0
        && u32_at(20) == 0
        && size > 36
        && size <= MAX_TOTAL_CAB_SIZE
        && u32_at(16) < size
        && h[25] == 1
        && h[24] <= 3
        && u16_at(26) > 0
        && u16_at(28) > 0;
    (plausible && at.checked_add(u64::from(size))? <= file_len).then_some(u64::from(size))
}

/// Where the cabinet inside an HP SoftPaq starts, and its size: the largest
/// plausible cabinet header whose size fits in the file.
pub fn find_embedded_cab(
    r: &mut (impl Read + Seek),
    file_len: u64,
) -> io::Result<Option<(u64, u64)>> {
    let mut best: Option<(u64, u64)> = None;
    for at in scan(r, &CAB_MAGIC)? {
        if let Some(size) = cab_header_size(&read_at(r, at, 36)?, at, file_len)
            && best.is_none_or(|(_, b)| size > b)
        {
            best = Some((at, size));
        }
    }
    Ok(best)
}

/// Extracts every file of the 7z archive appended to the Dell Update
/// Package `exe` into a fresh `dest`. Returns the number of files written.
pub fn extract_appended_7z(
    exe: &Path,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<usize, SourceError> {
    extract_7z_matching(
        exe,
        find_appended_7z,
        &|_| true,
        "files",
        dest,
        progress,
        cancel,
    )
}

/// Extracts every file of the cabinet inside the HP SoftPaq `exe` into a
/// fresh `dest`. Returns the number of files written.
pub fn extract_embedded_cab(
    exe: &Path,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<usize, SourceError> {
    let mut f = BufReader::new(fs::File::open(exe).map_err(|e| SourceError::io(exe, e))?);
    let len = fs::metadata(exe)
        .map_err(|e| SourceError::io(exe, e))?
        .len();
    let (base, _) = find_embedded_cab(&mut f, len)
        .map_err(|e| SourceError::io(exe, e))?
        .ok_or_else(|| SourceError::Archive {
            path: exe.to_owned(),
            message: "no cabinet inside the installer".into(),
        })?;
    drop(f);
    extract_cab_at(exe, base, &|_| true, dest, progress, cancel)
}

/// What [`extract_inno`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnoFiles {
    /// Files written.
    pub written: usize,
    /// Destinations (as written, `/`-separated) that the installer fills
    /// with different data depending on conditions it would evaluate when
    /// run (e.g. 32- or 64-bit). None of them is written.
    pub ambiguous: Vec<String>,
}

/// Extracts the files the Inno Setup installer `exe` would install into a
/// fresh `dest`, each at its destination with the leading `{constant}`
/// (`{app}`, `{tmp}`, …) dropped. Destinations listed twice for the same
/// stored data are written once; those listed for different data are left
/// out and named in [`InnoFiles::ambiguous`]. The parser runs on vendor
/// data: callers check the installer's published hash first.
pub fn extract_inno(
    exe: &Path,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<InnoFiles, SourceError> {
    let bad = |e: &dyn std::fmt::Display| SourceError::Archive {
        path: exe.to_owned(),
        message: e.to_string(),
    };
    let file = BufReader::new(fs::File::open(exe).map_err(|e| SourceError::io(exe, e))?);
    let mut installer = inno::Inno::new(file).map_err(|e| bad(&e))?;

    // Destination (lower case) → (name, first entry, stored data indices).
    let mut by_dest: BTreeMap<String, (String, usize, BTreeSet<u32>)> = BTreeMap::new();
    for (i, f) in installer.file_entries().iter().enumerate() {
        let Some(name) = f.normalized_destination() else {
            continue;
        };
        if installer
            .file_locations()
            .get(f.location() as usize)
            .is_none()
        {
            // Not stored in the installer (an external or generated file).
            continue;
        }
        by_dest
            .entry(name.to_ascii_lowercase())
            .or_insert_with(|| (name, i, BTreeSet::new()))
            .2
            .insert(f.location());
    }
    let mut wanted: BTreeSet<usize> = BTreeSet::new();
    let mut ambiguous = Vec::new();
    for (name, first, locations) in by_dest.into_values() {
        if locations.len() > 1 {
            ambiguous.push(name);
        } else {
            if safe_relative(&name).is_none() {
                return Err(SourceError::Verification(format!(
                    "unsafe file name {name:?} in installer"
                )));
            }
            wanted.insert(first);
        }
    }
    let total: u64 = installer
        .file_entries()
        .iter()
        .enumerate()
        .filter(|(i, _)| wanted.contains(i))
        .filter_map(|(_, f)| installer.file_locations().get(f.location() as usize))
        .map(inno::entry::FileLocation::uncompressed_size)
        .fold(0u64, u64::saturating_add);
    if wanted.len() > MAX_EXTRACT_FILES || total > MAX_EXTRACT_BYTES {
        return Err(bad(&"the installer's files are implausibly large"));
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
        let mut decoded = 0u64;
        let mut files = installer.streaming_files(|e| wanted.contains(&e.index()));
        while let Some(next) = files.next() {
            if cancel.load(Ordering::Relaxed) {
                return Err(SourceError::Cancelled);
            }
            let (entry, mut reader) = next.map_err(|e| bad(&e))?;
            let name = entry
                .file()
                .normalized_destination()
                .ok_or_else(|| bad(&"a file lost its name"))?;
            let size = entry.file_location().uncompressed_size();
            w.write_exact(&name, &mut reader, size, &mut decoded)?;
        }
        if w.files != count {
            return Err(bad(&"the installer ended before all its files were read"));
        }
        Ok(())
    })?;
    Ok(InnoFiles {
        written: count,
        ambiguous,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use super::*;
    use crate::extract::tests::{sfx, temp_dir};

    #[test]
    fn scan_finds_signatures_across_chunk_edges() {
        let mut data = vec![0u8; SCAN_CHUNK * 2 + 10];
        // One straddling the first chunk boundary, one at the very end.
        let edge = SCAN_CHUNK - 2;
        data[edge..edge + 4].copy_from_slice(b"MSCF");
        let end = data.len() - 4;
        data[end..].copy_from_slice(b"MSCF");
        data[5..9].copy_from_slice(b"MSCF");
        let hits = scan(&mut Cursor::new(&data), b"MSCF").unwrap();
        assert_eq!(hits, vec![5, edge as u64, end as u64]);
    }

    /// `stub` followed by a real 7z archive of `files`.
    fn dup(dir: &Path, stub: &[u8], files: &[(&str, &[u8])]) -> std::path::PathBuf {
        // `sfx` puts a fake stub in front; take its archive bytes.
        let built = fs::read(sfx(dir, files)).unwrap();
        let start = built.windows(6).position(|w| w == SEVENZ_MAGIC).unwrap();
        let mut out = stub.to_vec();
        out.extend_from_slice(&built[start..]);
        let exe = dir.join("dup.exe");
        fs::write(&exe, out).unwrap();
        exe
    }

    #[test]
    fn appended_7z_is_the_last_valid_archive() {
        let dir = temp_dir("dell-7z");
        // A stub that itself holds a small valid archive and a bogus header.
        let inner = dir.join("inner");
        fs::create_dir_all(&inner).unwrap();
        let decoy = fs::read(sfx(&inner, &[("decoy.txt", b"no")])).unwrap();
        let mut stub = b"MZ stub ".to_vec();
        stub.extend_from_slice(&decoy);
        stub.extend_from_slice(&SEVENZ_MAGIC);
        stub.extend_from_slice(&[0u8; 40]);
        let exe = dup(
            &dir,
            &stub,
            &[
                ("Drivers/x64/drv.inf", b"[Version]\n"),
                ("Drivers/x64/drv.cat", b"cat"),
            ],
        );
        let len = fs::metadata(&exe).unwrap().len();
        let at = find_appended_7z(&mut fs::File::open(&exe).unwrap(), len)
            .unwrap()
            .unwrap();
        assert!(at > stub.len() as u64 - 1);
        let out = dir.join("x");
        let n = extract_appended_7z(&exe, &out, &|_, _| {}, &AtomicBool::new(false)).unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            fs::read(out.join("Drivers/x64/drv.inf")).unwrap(),
            b"[Version]\n"
        );
        assert!(!out.join("decoy.txt").exists());
        // No archive at all.
        fs::write(&exe, b"MZ nothing here").unwrap();
        assert!(extract_appended_7z(&exe, &out, &|_, _| {}, &AtomicBool::new(false)).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An uncompressed single-folder cabinet holding `files`.
    pub(crate) fn plain_cab(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cab = cab::CabinetBuilder::new();
        let folder = cab.add_folder(cab::CompressionType::None);
        for (name, _) in files {
            folder.add_file(*name);
        }
        let mut writer = cab.build(Cursor::new(Vec::new())).unwrap();
        let mut i = 0;
        while let Some(mut w) = writer.next_file().unwrap() {
            w.write_all(files[i].1).unwrap();
            i += 1;
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn embedded_cab_is_found_and_extracted() {
        let dir = temp_dir("hp-cab");
        let payload = plain_cab(&[
            ("src/driver/x64/drv.inf", b"[Version]\n"),
            ("src/driver/x64/drv.sys", b"sys"),
        ]);
        let mut exe_bytes = b"MZ stub MSCF garbage ".to_vec();
        // A header-shaped decoy that claims more bytes than the file has.
        let mut decoy = payload[..36].to_vec();
        decoy[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        exe_bytes.extend_from_slice(&decoy);
        let at = exe_bytes.len() as u64;
        exe_bytes.extend_from_slice(&payload);
        exe_bytes.extend_from_slice(b"trailing signature block");
        let exe = dir.join("sp1.exe");
        fs::write(&exe, &exe_bytes).unwrap();
        let found = find_embedded_cab(&mut fs::File::open(&exe).unwrap(), exe_bytes.len() as u64)
            .unwrap()
            .unwrap();
        assert_eq!(found, (at, payload.len() as u64));
        let out = dir.join("x");
        let n = extract_embedded_cab(&exe, &out, &|_, _| {}, &AtomicBool::new(false)).unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            fs::read(out.join("src/driver/x64/drv.sys")).unwrap(),
            b"sys"
        );
        fs::write(&exe, b"MZ no cabinet").unwrap();
        assert!(extract_embedded_cab(&exe, &out, &|_, _| {}, &AtomicBool::new(false)).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn embedded_cab_names_are_checked() {
        let dir = temp_dir("hp-cab-unsafe");
        let mut exe_bytes = b"MZ".to_vec();
        exe_bytes.extend_from_slice(&plain_cab(&[("../evil.inf", b"x")]));
        let exe = dir.join("sp2.exe");
        fs::write(&exe, &exe_bytes).unwrap();
        let out = dir.join("x");
        assert!(extract_embedded_cab(&exe, &out, &|_, _| {}, &AtomicBool::new(false)).is_err());
        assert!(!dir.join("evil.inf").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn inno_rejects_what_is_not_an_installer() {
        let dir = temp_dir("inno");
        let exe = dir.join("n1.exe");
        fs::write(&exe, b"MZ not an installer").unwrap();
        let out = dir.join("x");
        assert!(extract_inno(&exe, &out, &|_, _| {}, &AtomicBool::new(false)).is_err());
        assert!(!out.exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
