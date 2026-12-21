// SPDX-License-Identifier: GPL-3.0-or-later

//! Extracts one driver's folder from an SDIO driver pack (a 7z archive).
//!
//! SDIO itself extracts `infpath\` (the INF's folder, recursively) with
//! 7-Zip before installing (`install.cpp`); we do the same with
//! `sevenz-rust2`, decoding only the 7z blocks ("folders") that hold those
//! files. In a solid pack a block holds many drivers, and the bytes in front
//! of a file in its block must be decoded to reach it, so the cost is the
//! block prefix up to the last file we need, not the whole pack (see
//! `docs/spikes/S3-sdio-packs.md`).
//!
//! The pack is untrusted. Entry names are checked component by component
//! (no `..`, roots, drive letters, alternate data streams, reserved device
//! names or characters Windows would rewrite) and written only below a fresh
//! destination folder, with `create_new`; sizes are capped.

use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use sevenz_rust2::{Archive, BlockDecoder, Password};

use crate::error::PackError;

/// Most bytes we write for one driver (the largest real driver folders,
/// GPU drivers, are around 1.5 GiB).
pub const MAX_EXTRACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Most files we write for one driver.
pub const MAX_EXTRACT_FILES: usize = 20_000;
/// Per-dictionary memory limit for the 7z decoders, in KiB. SDIO's packs use
/// dictionaries up to a few hundred MiB.
pub const DECODER_MEMORY_LIMIT_KB: usize = 1536 * 1024;

/// What [`extract_folder`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    /// Files written, relative to the destination, in pack order.
    pub files: Vec<PathBuf>,
    /// Bytes written.
    pub bytes: u64,
}

/// Most bytes decoded from a pack to reach one driver folder (the folder
/// plus whatever shares its solid blocks before it).
pub const MAX_DECODED_BYTES: u64 = 2 * MAX_EXTRACT_BYTES;

/// Normalizes a 7z entry name or SDIO INF path for comparison: `/` and `\`
/// alike, ASCII case-insensitive.
fn norm(s: &str) -> String {
    s.replace('/', "\\").to_ascii_lowercase()
}

/// Whether `stem` (a name up to its first `.`) is a DOS device name Win32
/// opens instead of a file: `CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`,
/// `LPT0`–`LPT9` (also with superscript ¹²³), `CONIN$`, `CONOUT$`. Trailing
/// spaces are ignored, as Win32 does (`"nul .txt"` is `NUL`).
#[must_use]
pub fn is_dos_device(stem: &str) -> bool {
    let s = stem.trim_end_matches([' ', '.']).to_lowercase();
    if matches!(
        s.as_str(),
        "con" | "prn" | "aux" | "nul" | "conin$" | "conout$"
    ) {
        return true;
    }
    let Some(rest) = s.strip_prefix("com").or_else(|| s.strip_prefix("lpt")) else {
        return false;
    };
    let mut chars = rest.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('0'..='9' | '\u{00B9}' | '\u{00B2}' | '\u{00B3}'), None)
    )
}

/// Whether `c` is a path component we are willing to create on Windows.
fn safe_component(c: &str) -> bool {
    if c.is_empty() || c == "." || c == ".." || c.len() > 255 {
        return false;
    }
    if c.ends_with(['.', ' ']) {
        return false; // Windows strips these, so two names could alias.
    }
    if c.chars()
        .any(|ch| ch.is_control() || "<>:\"|?*".contains(ch))
    {
        return false;
    }
    !is_dos_device(c.split('.').next().unwrap_or(c))
}

/// Turns a 7z entry name into a relative path, or `None` if unsafe.
pub(crate) fn safe_relative(name: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in name.split(['/', '\\']) {
        if !safe_component(c) {
            return None;
        }
        out.push(c);
    }
    Some(out)
}

/// Extracts every file under `folder` (SDIO's `infpath`, e.g.
/// `realtek\x64\RTS_10.0.1\`) from the pack at `pack` into `dest`, which
/// must not exist yet. `progress(done, total)` is called as bytes are
/// written; `cancel` is checked between chunks. On any error, `dest` is
/// removed again.
pub fn extract_folder(
    pack: &Path,
    folder: &str,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<Extracted, PackError> {
    fs::create_dir(dest).map_err(|e| PackError::io(dest, e))?;
    let result = extract_into(pack, folder, dest, progress, cancel);
    if result.is_err() {
        // Best effort: the caller's staging cleanup also covers this folder.
        let _ = fs::remove_dir_all(dest);
    }
    result
}

fn archive_err(pack: &Path, e: &dyn std::fmt::Display) -> PackError {
    PackError::Archive {
        path: pack.to_owned(),
        message: e.to_string(),
    }
}

fn extract_into(
    pack: &Path,
    folder: &str,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<Extracted, PackError> {
    let mut prefix = norm(folder);
    if !prefix.is_empty() && !prefix.ends_with('\\') {
        prefix.push('\\');
    }
    if prefix.is_empty() || safe_relative(prefix.trim_end_matches('\\')).is_none() {
        return Err(PackError::Mismatch(format!(
            "unsafe driver folder {folder:?} in index"
        )));
    }
    let mut file = fs::File::open(pack).map_err(|e| PackError::io(pack, e))?;
    let password = Password::empty();
    let archive = Archive::read_with_memory_limit(&mut file, &password, DECODER_MEMORY_LIMIT_KB)
        .map_err(|e| archive_err(pack, &e))?;

    // Which entries we want, and which blocks hold them.
    let mut wanted = BTreeSet::new();
    let mut blocks = BTreeSet::new();
    let mut total: u64 = 0;
    for (i, e) in archive.files.iter().enumerate() {
        if e.is_directory() || !norm(e.name()).starts_with(&prefix) {
            continue;
        }
        if archive.is_file_encrypted(i) {
            return Err(archive_err(pack, &"encrypted entries are not supported"));
        }
        if safe_relative(e.name()).is_none() {
            return Err(PackError::Mismatch(format!(
                "unsafe file name {:?} in pack",
                e.name()
            )));
        }
        total = total.saturating_add(e.size());
        wanted.insert(i);
        if let Some(&Some(b)) = archive.stream_map.file_block_index.get(i) {
            blocks.insert(b);
        }
    }
    if wanted.is_empty() {
        return Err(PackError::Mismatch(format!(
            "{}: the index names folder {folder:?}, which the pack doesn't contain",
            pack.display()
        )));
    }
    if wanted.len() > MAX_EXTRACT_FILES || total > MAX_EXTRACT_BYTES {
        return Err(archive_err(pack, &"driver folder is implausibly large"));
    }

    // Everything a block holds up to the last wanted file is decoded,
    // wanted or not: cap that too, so a small pack can't declare a huge
    // entry in front of a driver folder and keep the helper decoding.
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
        return Err(archive_err(
            pack,
            &"the driver folder's archive blocks are implausibly large",
        ));
    }

    let mut out = Extracted {
        files: Vec::new(),
        bytes: 0,
    };
    let mut actual_decoded: u64 = 0;
    // Empty files have no block.
    for &i in &wanted {
        let e = &archive.files[i];
        if !e.has_stream() {
            write_entry(
                dest,
                e.name(),
                &mut std::io::empty(),
                0,
                &mut out,
                &mut actual_decoded,
                total,
                progress,
                cancel,
            )?;
        }
    }
    for b in blocks {
        let first = archive.stream_map.block_first_file_index[b];
        // The last file of this block we need: stop decoding after it.
        let last = wanted
            .iter()
            .copied()
            .filter(|&i| archive.stream_map.file_block_index.get(i) == Some(&Some(b)))
            .max()
            .unwrap_or(first);
        let mut failure: Option<PackError> = None;
        let mut index = first;
        BlockDecoder::new(1, b, &archive, &password, &mut file)
            .for_each_entries(&mut |entry, reader| {
                // `entries()` of a block are `files[first..]` in order.
                let i = index;
                index += 1;
                if cancel.load(Ordering::Relaxed) {
                    failure = Some(PackError::Cancelled);
                    return Ok(false);
                }
                if !wanted.contains(&i) && entry.has_stream() && i < last {
                    // Decoded only to reach the files after it: read it
                    // here, so cancelling and runtime byte limits work in
                    // the middle of a large one.
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        if cancel.load(Ordering::Relaxed) {
                            failure = Some(PackError::Cancelled);
                            return Ok(false);
                        }
                        let n = reader.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        actual_decoded = actual_decoded.saturating_add(n as u64);
                        if actual_decoded > MAX_DECODED_BYTES {
                            failure = Some(archive_err(
                                pack,
                                &"the driver folder's archive blocks are implausibly large",
                            ));
                            return Ok(false);
                        }
                    }
                }
                if wanted.contains(&i)
                    && entry.has_stream()
                    && let Err(e) = write_entry(
                        dest,
                        entry.name(),
                        reader,
                        entry.size(),
                        &mut out,
                        &mut actual_decoded,
                        total,
                        progress,
                        cancel,
                    )
                {
                    failure = Some(e);
                    return Ok(false);
                }
                Ok(i < last)
            })
            .map_err(|e| failure.take().unwrap_or_else(|| archive_err(pack, &e)))?;
        if let Some(e) = failure {
            return Err(e);
        }
    }
    // Every wanted file must have been written (one with data but no
    // block, or a block that ended early, is a broken pack).
    if out.files.len() != wanted.len() {
        return Err(archive_err(
            pack,
            &format!(
                "only {} of the folder's {} files could be read",
                out.files.len(),
                wanted.len()
            ),
        ));
    }
    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper sharing the extraction state"
)]
fn write_entry(
    dest: &Path,
    name: &str,
    reader: &mut dyn Read,
    size: u64,
    out: &mut Extracted,
    actual_decoded: &mut u64,
    total: u64,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<(), PackError> {
    let rel = safe_relative(name)
        .ok_or_else(|| PackError::Mismatch(format!("unsafe file name {name:?} in pack")))?;
    let path = dest.join(&rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| PackError::io(parent, e))?;
    }
    // `create_new` never follows or replaces an existing entry (two
    // entries differing only in case collide here on Windows).
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| PackError::io(&path, e))?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut written: u64 = 0;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(PackError::Cancelled);
        }
        let n = reader.read(&mut buf).map_err(|e| PackError::io(&path, e))?;
        if n == 0 {
            break;
        }
        written += n as u64;
        *actual_decoded = actual_decoded.saturating_add(n as u64);
        if written > size
            || out.bytes.saturating_add(n as u64) > MAX_EXTRACT_BYTES
            || *actual_decoded > MAX_DECODED_BYTES
        {
            return Err(PackError::Mismatch(format!(
                "{name}: more data than the pack declares"
            )));
        }
        f.write_all(&buf[..n])
            .map_err(|e| PackError::io(&path, e))?;
        out.bytes += n as u64;
        progress(out.bytes, total);
    }
    if written != size {
        return Err(PackError::Mismatch(format!("{name}: truncated in pack")));
    }
    f.sync_all().map_err(|e| PackError::io(&path, e))?;
    out.files.push(rel);
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a 7z pack at `path` from `(name, contents)`; `solid` puts
    /// every file in one block.
    pub(crate) fn make_pack(path: &Path, files: &[(&str, &[u8])], solid: bool) {
        use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
        let mut w = ArchiveWriter::create(path).unwrap();
        if solid {
            let entries: Vec<_> = files
                .iter()
                .map(|(n, _)| ArchiveEntry::new_file(n))
                .collect();
            let readers: Vec<_> = files
                .iter()
                .map(|(_, d)| sevenz_rust2::SourceReader::new(*d))
                .collect();
            w.push_archive_entries(entries, readers).unwrap();
        } else {
            for (n, d) in files {
                w.push_archive_entry(ArchiveEntry::new_file(n), Some(*d))
                    .unwrap();
            }
        }
        w.finish().unwrap();
    }

    pub(crate) fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("detent-sdio-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn rejects_unsafe_names() {
        for bad in [
            "..\\x",
            "a/../b",
            "C:\\x",
            "a\\b:stream",
            "a\\CON",
            "a\\nul.txt",
            "a\\b.",
            "a\\b ",
            "",
            "\\abs",
            "a\\\\b",
        ] {
            assert!(safe_relative(bad).is_none(), "{bad:?}");
        }
        assert_eq!(
            safe_relative("realtek/x64\\rts.inf"),
            Some(Path::new("realtek").join("x64").join("rts.inf"))
        );
    }

    #[test]
    fn extracts_only_the_folder() {
        for solid in [true, false] {
            let dir = temp_dir(&format!("extract-{solid}"));
            let pack = dir.join("DP_Test_1.7z");
            make_pack(
                &pack,
                &[
                    ("vendor/a/x.inf", b"inf a"),
                    ("vendor/a/sub/x.sys", b"sys a"),
                    ("vendor/b/y.inf", b"inf b"),
                    ("vendor/ab/z.inf", b"not a"),
                ],
                solid,
            );
            let dest = dir.join("out");
            let seen = std::sync::Mutex::new(0);
            let got = extract_folder(
                &pack,
                "VENDOR\\A\\",
                &dest,
                &|d, t| {
                    assert!(d <= t);
                    *seen.lock().unwrap() = d;
                },
                &AtomicBool::new(false),
            )
            .unwrap();
            assert_eq!(got.bytes, 10);
            assert_eq!(*seen.lock().unwrap(), 10);
            assert_eq!(fs::read(dest.join("vendor/a/x.inf")).unwrap(), b"inf a");
            assert_eq!(fs::read(dest.join("vendor/a/sub/x.sys")).unwrap(), b"sys a");
            assert!(!dest.join("vendor/b").exists());
            assert!(!dest.join("vendor/ab").exists());
            // Missing folder, existing destination, cancellation.
            assert!(matches!(
                extract_folder(
                    &pack,
                    "vendor\\zz\\",
                    &dir.join("o2"),
                    &|_, _| {},
                    &AtomicBool::new(false)
                ),
                Err(PackError::Mismatch(_))
            ));
            assert!(!dir.join("o2").exists());
            assert!(
                extract_folder(
                    &pack,
                    "vendor\\a\\",
                    &dest,
                    &|_, _| {},
                    &AtomicBool::new(false)
                )
                .is_err()
            );
            assert!(matches!(
                extract_folder(
                    &pack,
                    "vendor\\a\\",
                    &dir.join("o3"),
                    &|_, _| {},
                    &AtomicBool::new(true)
                ),
                Err(PackError::Cancelled)
            ));
            assert!(!dir.join("o3").exists());
            assert!(
                extract_folder(
                    &pack,
                    "..\\",
                    &dir.join("o4"),
                    &|_, _| {},
                    &AtomicBool::new(false)
                )
                .is_err()
            );
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn refuses_unsafe_entries() {
        let dir = temp_dir("unsafe");
        let pack = dir.join("DP_Evil_1.7z");
        make_pack(
            &pack,
            &[("vendor/a/x.inf", b"ok"), ("vendor/a/../../evil.txt", b"x")],
            true,
        );
        let r = extract_folder(
            &pack,
            "vendor\\a\\",
            &dir.join("out"),
            &|_, _| {},
            &AtomicBool::new(false),
        );
        assert!(matches!(r, Err(PackError::Mismatch(_))), "{r:?}");
        assert!(!dir.join("evil.txt").exists());
        assert!(!dir.join("out").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn garbage_pack_is_an_error() {
        let dir = temp_dir("garbage");
        let pack = dir.join("DP_Bad_1.7z");
        fs::write(&pack, b"7z\xBC\xAF\x27\x1C garbage").unwrap();
        assert!(matches!(
            extract_folder(
                &pack,
                "a\\",
                &dir.join("out"),
                &|_, _| {},
                &AtomicBool::new(false)
            ),
            Err(PackError::Archive { .. })
        ));
        fs::remove_dir_all(&dir).unwrap();
    }
}
