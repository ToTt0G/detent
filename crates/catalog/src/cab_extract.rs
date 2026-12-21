// SPDX-License-Identifier: GPL-3.0-or-later

//! Sequential per-folder Microsoft Cabinet (`.cab`) extractor.
//!
//! `cab::Cabinet::read_file` creates a fresh `FolderReader` and decompresses
//! from block 0 for every file in a folder (`O(N * S)` on N-file solid driver
//! CABs) and panics if a crafted file entry's `uncompressed_offset` exceeds the
//! folder's decoded blocks. This module parses the CAB headers directly and
//! extracts each folder in a single sequential pass (`O(S)`), supporting
//! uncompressed, MSZIP (32 KiB sliding dictionary across blocks) and LZX
//! (32 KiB–32 MiB windows), verifying CAB block checksums and bounding files,
//! offsets, decompressed bytes and cancellation.

use std::{
    collections::HashSet,
    fs,
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use flate2::{Decompress, FlushDecompress, Status};
use lzxd::{Lzxd, WindowSize};

use crate::{
    error::SourceError,
    extract::{
        MAX_DECODED_BYTES, MAX_EXTRACT_BYTES, MAX_EXTRACT_FILES, OffsetReader, into_fresh_dir,
        norm, safe_relative,
    },
};

pub(crate) const FILE_SIGNATURE: [u8; 4] = *b"MSCF";
pub(crate) const MAX_TOTAL_CAB_SIZE: u32 = 0x7FFF_FFFF;
const MAX_HEADER_RESERVE: usize = 60_000;
const MAX_FILENAME_BYTES: usize = 512;

const FLAG_PREV_CABINET: u16 = 0x0001;
const FLAG_NEXT_CABINET: u16 = 0x0002;
const FLAG_RESERVE_PRESENT: u16 = 0x0004;

const ATTR_NAME_IS_UTF: u16 = 0x0080;

const CTYPE_NONE: u16 = 0;
const CTYPE_MSZIP: u16 = 1;
const CTYPE_QUANTUM: u16 = 2;
const CTYPE_LZX: u16 = 3;

const DEFLATE_MAX_DICT_LEN: usize = 0x8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    None,
    MsZip,
    Lzx(WindowSize),
}

impl Compression {
    fn from_bits(bits: u16) -> Result<Self, String> {
        match bits & 0x000F {
            CTYPE_NONE => Ok(Self::None),
            CTYPE_MSZIP => Ok(Self::MsZip),
            CTYPE_QUANTUM => Err("Quantum cabinet compression is not supported".into()),
            CTYPE_LZX => {
                let win = (bits & 0x1F00) >> 8;
                let size = match win {
                    15 => WindowSize::KB32,
                    16 => WindowSize::KB64,
                    17 => WindowSize::KB128,
                    18 => WindowSize::KB256,
                    19 => WindowSize::KB512,
                    20 => WindowSize::MB1,
                    21 => WindowSize::MB2,
                    22 => WindowSize::MB4,
                    23 => WindowSize::MB8,
                    24 => WindowSize::MB16,
                    25 => WindowSize::MB32,
                    _ => return Err(format!("invalid LZX window bits: {win}")),
                };
                Ok(Self::Lzx(size))
            }
            other => Err(format!("unsupported cabinet compression type: 0x{other:x}")),
        }
    }
}

struct FolderMeta {
    first_data_offset: u32,
    num_blocks: u16,
    compression: Compression,
    files: Vec<FileMeta>,
}

struct FileMeta {
    name: String,
    uncompressed_size: u32,
    uncompressed_offset: u32,
}

/// Microsoft CAB CSUM (32-bit little-endian XOR with big-endian tail bytes).
struct CabChecksum {
    value: u32,
    rem: u32,
    shift: u32,
}

impl CabChecksum {
    fn new() -> Self {
        Self {
            value: 0,
            rem: 0,
            shift: 0,
        }
    }

    fn update(&mut self, buf: &[u8]) {
        for &b in buf {
            self.rem |= u32::from(b) << self.shift;
            if self.shift == 24 {
                self.value ^= self.rem;
                self.rem = 0;
                self.shift = 0;
            } else {
                self.shift += 8;
            }
        }
    }

    fn finish(&self) -> u32 {
        match self.shift {
            8 => self.value ^ self.rem,
            16 => self.value ^ (self.rem >> 8) ^ ((self.rem & 0xFF) << 8),
            24 => self.value ^ (self.rem >> 16) ^ (self.rem & 0xFF00) ^ ((self.rem & 0xFF) << 16),
            _ => self.value,
        }
    }
}

struct MsZip {
    dec: Decompress,
    dict: Vec<u8>,
    dict_chunk: Vec<u8>,
    dict_out: Vec<u8>,
}

impl MsZip {
    fn new() -> Self {
        Self {
            dec: Decompress::new(false),
            dict: Vec::with_capacity(DEFLATE_MAX_DICT_LEN),
            dict_chunk: Vec::with_capacity(DEFLATE_MAX_DICT_LEN + 5),
            dict_out: Vec::with_capacity(DEFLATE_MAX_DICT_LEN),
        }
    }

    fn decompress(
        &mut self,
        data: &[u8],
        expected: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        if data.len() < 2 || data[0] != b'C' || data[1] != b'K' {
            return Err("invalid MSZIP block signature".into());
        }
        self.dec.reset(false);
        if !self.dict.is_empty() {
            let len = u16::try_from(self.dict.len())
                .map_err(|_| "MSZIP dictionary length overflow".to_owned())?;
            self.dict_chunk.clear();
            self.dict_chunk.push(0);
            self.dict_chunk.extend_from_slice(&len.to_le_bytes());
            self.dict_chunk.extend_from_slice(&(!len).to_le_bytes());
            self.dict_chunk.extend_from_slice(&self.dict);
            self.dict_out.clear();
            self.dict_out.reserve(self.dict.len());
            match self.dec.decompress_vec(
                &self.dict_chunk,
                &mut self.dict_out,
                FlushDecompress::Sync,
            ) {
                Ok(Status::Ok) => {}
                Ok(other) => return Err(format!("MSZIP dictionary init returned {other:?}")),
                Err(e) => return Err(format!("MSZIP dictionary init failed: {e}")),
            }
        }
        out.clear();
        // Reserve one extra byte so an oversized deflate stream is detected.
        out.reserve(expected.saturating_add(1));
        self.dec
            .decompress_vec(&data[2..], out, FlushDecompress::Finish)
            .map_err(|e| format!("MSZIP decompression failed: {e}"))?;
        if out.len() != expected {
            return Err(format!(
                "MSZIP block size mismatch (expected {expected}, got {})",
                out.len()
            ));
        }
        if out.len() >= DEFLATE_MAX_DICT_LEN {
            let start = out.len() - DEFLATE_MAX_DICT_LEN;
            self.dict.clear();
            self.dict.extend_from_slice(&out[start..]);
        } else {
            let total = self.dict.len() + out.len();
            if total > DEFLATE_MAX_DICT_LEN {
                self.dict.drain(..(total - DEFLATE_MAX_DICT_LEN));
            }
            self.dict.extend_from_slice(out);
        }
        Ok(())
    }
}

enum Decompressor {
    None,
    MsZip(Box<MsZip>),
    Lzx(Box<Lzxd>),
}

impl Decompressor {
    fn new(c: Compression) -> Self {
        match c {
            Compression::None => Self::None,
            Compression::MsZip => Self::MsZip(Box::new(MsZip::new())),
            Compression::Lzx(w) => Self::Lzx(Box::new(Lzxd::new(w))),
        }
    }

    fn decompress(&mut self, src: &[u8], expected: usize, out: &mut Vec<u8>) -> Result<(), String> {
        match self {
            Self::None => {
                if src.len() != expected {
                    return Err(format!(
                        "uncompressed block size mismatch (compressed {}, uncompressed {expected})",
                        src.len()
                    ));
                }
                out.clear();
                out.extend_from_slice(src);
                Ok(())
            }
            Self::MsZip(m) => m.decompress(src, expected, out),
            Self::Lzx(l) => {
                if expected > lzxd::MAX_CHUNK_SIZE {
                    return Err(format!(
                        "LZX block uncompressed size {expected} exceeds {}",
                        lzxd::MAX_CHUNK_SIZE
                    ));
                }
                out.clear();
                if expected == 0 {
                    return Ok(());
                }
                let decoded = l
                    .decompress_next(src, expected)
                    .map_err(|e| format!("LZX decompression failed: {e}"))?;
                out.extend_from_slice(decoded);
                Ok(())
            }
        }
    }
}

fn read_exact_arr<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_u16_le(r: &mut impl Read) -> io::Result<u16> {
    Ok(u16::from_le_bytes(read_exact_arr::<2>(r)?))
}

fn read_u32_le(r: &mut impl Read) -> io::Result<u32> {
    Ok(u32::from_le_bytes(read_exact_arr::<4>(r)?))
}

fn read_cstring(r: &mut impl Read, is_utf8: bool) -> Result<String, String> {
    let mut bytes = Vec::new();
    let mut b = [0u8; 1];
    loop {
        r.read_exact(&mut b).map_err(|e| e.to_string())?;
        if b[0] == 0 {
            break;
        }
        bytes.push(b[0]);
        if bytes.len() > MAX_FILENAME_BYTES {
            return Err("cabinet file name is too long".into());
        }
    }
    if is_utf8 {
        String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 file name in cabinet: {e}"))
    } else {
        Ok(detent_sdio::verify::decode_cp1252(&bytes))
    }
}

struct ParsedCab {
    data_reserve: usize,
    folders: Vec<FolderMeta>,
    total_files: usize,
    total_bytes: u64,
}

/// Parses the headers of `cab`, keeping the file entries whose normalised
/// name (`/` separators, lower case) `select` accepts. Every entry's name is
/// checked either way; overlaps are refused among the kept ones.
fn parse_cabinet(
    r: &mut (impl Read + Seek),
    cab: &Path,
    select: &dyn Fn(&str) -> bool,
) -> Result<ParsedCab, SourceError> {
    let bad = |msg: &dyn std::fmt::Display| SourceError::Archive {
        path: cab.to_owned(),
        message: msg.to_string(),
    };
    let hdr = read_exact_arr::<36>(r).map_err(|e| bad(&e))?;
    if hdr[0..4] != FILE_SIGNATURE {
        return Err(bad(&"not a cabinet file (invalid file signature)"));
    }
    let total_size = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    if total_size == 0 || total_size > MAX_TOTAL_CAB_SIZE {
        return Err(bad(&"invalid cabinet total size"));
    }
    let first_file_offset = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let minor_ver = hdr[24];
    let major_ver = hdr[25];
    if major_ver != 1 || minor_ver > 3 {
        return Err(bad(&format!(
            "unsupported cabinet version {major_ver}.{minor_ver}"
        )));
    }
    let num_folders = usize::from(u16::from_le_bytes([hdr[26], hdr[27]]));
    let num_files = usize::from(u16::from_le_bytes([hdr[28], hdr[29]]));
    let flags = u16::from_le_bytes([hdr[30], hdr[31]]);
    if flags & (FLAG_PREV_CABINET | FLAG_NEXT_CABINET) != 0 {
        return Err(bad(&"multi-volume cabinets are not supported"));
    }
    if num_files == 0 {
        return Err(bad(&"cabinet is empty"));
    }
    if num_files > MAX_EXTRACT_FILES {
        return Err(bad(&"cabinet is implausibly large"));
    }

    let (folder_reserve, data_reserve) = if flags & FLAG_RESERVE_PRESENT != 0 {
        let header_reserve = usize::from(read_u16_le(r).map_err(|e| bad(&e))?);
        if header_reserve > MAX_HEADER_RESERVE {
            return Err(bad(&"cabinet header reserve is too large"));
        }
        let [fr, dr] = read_exact_arr::<2>(r).map_err(|e| bad(&e))?;
        if header_reserve > 0 {
            let skip = i64::try_from(header_reserve).map_err(|e| bad(&e))?;
            r.seek(SeekFrom::Current(skip)).map_err(|e| bad(&e))?;
        }
        (usize::from(fr), usize::from(dr))
    } else {
        (0, 0)
    };

    let mut folders = Vec::with_capacity(num_folders);
    for _ in 0..num_folders {
        let first_data_offset = read_u32_le(r).map_err(|e| bad(&e))?;
        let num_blocks = read_u16_le(r).map_err(|e| bad(&e))?;
        let comp_bits = read_u16_le(r).map_err(|e| bad(&e))?;
        let compression = Compression::from_bits(comp_bits).map_err(|e| bad(&e))?;
        if folder_reserve > 0 {
            let skip = i64::try_from(folder_reserve).map_err(|e| bad(&e))?;
            r.seek(SeekFrom::Current(skip)).map_err(|e| bad(&e))?;
        }
        folders.push(FolderMeta {
            first_data_offset,
            num_blocks,
            compression,
            files: Vec::new(),
        });
    }

    r.seek(SeekFrom::Start(u64::from(first_file_offset)))
        .map_err(|e| bad(&e))?;
    let mut total_bytes: u64 = 0;
    let mut kept = 0usize;
    let mut seen_names = HashSet::with_capacity(num_files);
    for _ in 0..num_files {
        let uncompressed_size = read_u32_le(r).map_err(|e| bad(&e))?;
        let uncompressed_offset = read_u32_le(r).map_err(|e| bad(&e))?;
        let folder_index = usize::from(read_u16_le(r).map_err(|e| bad(&e))?);
        let _date = read_u16_le(r).map_err(|e| bad(&e))?;
        let _time = read_u16_le(r).map_err(|e| bad(&e))?;
        let attribs = read_u16_le(r).map_err(|e| bad(&e))?;
        let is_utf8 = attribs & ATTR_NAME_IS_UTF != 0;
        let name = read_cstring(r, is_utf8).map_err(|e| bad(&e))?;
        if safe_relative(&name).is_none() {
            return Err(SourceError::Verification(format!(
                "unsafe file name {name:?} in archive"
            )));
        }
        if !seen_names.insert(norm(&name)) {
            return Err(SourceError::Verification(format!(
                "duplicate file name {name:?} in archive"
            )));
        }
        let folder = folders
            .get_mut(folder_index)
            .ok_or_else(|| bad(&"cabinet file entry folder index out of bounds"))?;
        if !select(&norm(&name)) {
            continue;
        }
        kept += 1;
        total_bytes = total_bytes.saturating_add(u64::from(uncompressed_size));
        if total_bytes > MAX_EXTRACT_BYTES {
            return Err(bad(&"cabinet is implausibly large"));
        }
        folder.files.push(FileMeta {
            name,
            uncompressed_size,
            uncompressed_offset,
        });
    }

    // Order files sequentially within each folder and forbid overlapping ranges
    // (which would otherwise allow decompression-bomb amplification or backward
    // re-decompression).
    for folder in &mut folders {
        folder.files.sort_by_key(|f| f.uncompressed_offset);
        let mut prev_end: u64 = 0;
        for f in &folder.files {
            let start = u64::from(f.uncompressed_offset);
            let end = start
                .checked_add(u64::from(f.uncompressed_size))
                .ok_or_else(|| bad(&"cabinet file offset overflow"))?;
            if start < prev_end {
                return Err(bad(&"overlapping file entries in cabinet folder"));
            }
            prev_end = end;
        }
    }

    Ok(ParsedCab {
        data_reserve,
        folders,
        total_files: kept,
        total_bytes,
    })
}

struct FolderStream<'a, R> {
    reader: &'a mut R,
    cab: &'a Path,
    data_reserve: usize,
    blocks_left: u16,
    dec: Decompressor,
    reserve_buf: Vec<u8>,
    comp_buf: Vec<u8>,
    block_buf: Vec<u8>,
    block_pos: usize,
    folder_pos: u64,
    decoded_total: &'a mut u64,
    cancel: &'a AtomicBool,
}

impl<R: Read> FolderStream<'_, R> {
    fn next_block(&mut self) -> Result<(), SourceError> {
        let bad = |msg: &dyn std::fmt::Display| SourceError::Archive {
            path: self.cab.to_owned(),
            message: msg.to_string(),
        };
        if self.cancel.load(Ordering::Relaxed) {
            return Err(SourceError::Cancelled);
        }
        if self.blocks_left == 0 {
            return Err(bad(&"cabinet folder ended before declared file data"));
        }
        self.blocks_left -= 1;
        let hdr = read_exact_arr::<8>(self.reader).map_err(|e| bad(&e))?;
        let csum = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let cb_data = u16::from_le_bytes([hdr[4], hdr[5]]);
        let cb_uncomp = u16::from_le_bytes([hdr[6], hdr[7]]);

        self.reserve_buf.resize(self.data_reserve, 0);
        if self.data_reserve > 0 {
            self.reader
                .read_exact(&mut self.reserve_buf)
                .map_err(|e| bad(&e))?;
        }
        self.comp_buf.resize(usize::from(cb_data), 0);
        self.reader
            .read_exact(&mut self.comp_buf)
            .map_err(|e| bad(&e))?;

        if csum != 0 {
            let mut c = CabChecksum::new();
            c.update(&self.reserve_buf);
            c.update(&self.comp_buf);
            let actual = c.finish() ^ (u32::from(cb_data) | (u32::from(cb_uncomp) << 16));
            if actual != csum {
                return Err(bad(&format!(
                    "cabinet data block checksum mismatch (expected {csum:08x}, actual {actual:08x})"
                )));
            }
        }

        *self.decoded_total = self.decoded_total.saturating_add(u64::from(cb_uncomp));
        if *self.decoded_total > MAX_DECODED_BYTES {
            return Err(bad(&"cabinet folder data is implausibly large"));
        }

        self.dec
            .decompress(&self.comp_buf, usize::from(cb_uncomp), &mut self.block_buf)
            .map_err(|e| bad(&e))?;
        self.block_pos = 0;
        Ok(())
    }

    fn skip(&mut self, mut count: u64) -> Result<(), SourceError> {
        while count > 0 {
            if self.block_pos >= self.block_buf.len() {
                self.next_block()?;
                continue;
            }
            let avail = (self.block_buf.len() - self.block_pos) as u64;
            let take = avail.min(count);
            self.block_pos += usize::try_from(take).unwrap_or(0);
            self.folder_pos += take;
            count -= take;
        }
        Ok(())
    }

    fn copy_to(
        &mut self,
        mut count: u64,
        out_path: &Path,
        out_file: &mut fs::File,
        written_bytes: &mut u64,
        total_bytes: u64,
        progress: &dyn Fn(u64, u64),
    ) -> Result<(), SourceError> {
        while count > 0 {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(SourceError::Cancelled);
            }
            if self.block_pos >= self.block_buf.len() {
                self.next_block()?;
                continue;
            }
            let avail = self.block_buf.len() - self.block_pos;
            let take = avail.min(usize::try_from(count).unwrap_or(usize::MAX));
            let slice = &self.block_buf[self.block_pos..self.block_pos + take];
            *written_bytes = written_bytes.saturating_add(take as u64);
            if *written_bytes > MAX_EXTRACT_BYTES {
                return Err(SourceError::TooLarge {
                    what: "extracted driver",
                    limit: MAX_EXTRACT_BYTES,
                });
            }
            out_file
                .write_all(slice)
                .map_err(|e| SourceError::io(out_path, e))?;
            self.block_pos += take;
            self.folder_pos += take as u64;
            count -= take as u64;
            progress(*written_bytes, total_bytes.max(*written_bytes));
        }
        Ok(())
    }
}

/// Extracts every file of the cabinet `cab` into a fresh `dest` in a single
/// sequential pass per folder.
pub(crate) fn extract_cab(
    cab: &Path,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<usize, SourceError> {
    extract_cab_matching(cab, &|_| true, dest, progress, cancel)
}

/// Extracts the files of the cabinet `cab` whose normalised name `select`
/// accepts into a fresh `dest`; the others are decoded only as far as a
/// selected file needs, and never written.
pub(crate) fn extract_cab_matching(
    cab: &Path,
    select: &dyn Fn(&str) -> bool,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<usize, SourceError> {
    extract_cab_at(cab, 0, select, dest, progress, cancel)
}

/// [`extract_cab_matching`] for the cabinet that starts `base` bytes into
/// the file `cab` (one embedded in an installer).
pub(crate) fn extract_cab_at(
    cab: &Path,
    base: u64,
    select: &dyn Fn(&str) -> bool,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<usize, SourceError> {
    let file = fs::File::open(cab).map_err(|e| SourceError::io(cab, e))?;
    let mut reader =
        OffsetReader::new(BufReader::new(file), base).map_err(|e| SourceError::io(cab, e))?;
    let parsed = parse_cabinet(&mut reader, cab, select)?;
    let total_files = parsed.total_files;
    let total_bytes = parsed.total_bytes;

    into_fresh_dir(dest, |dest| {
        let mut written_bytes: u64 = 0;
        let mut decoded_total: u64 = 0;
        for folder in &parsed.folders {
            if folder.files.is_empty() {
                continue;
            }
            reader
                .seek(SeekFrom::Start(u64::from(folder.first_data_offset)))
                .map_err(|e| SourceError::Archive {
                    path: cab.to_owned(),
                    message: e.to_string(),
                })?;
            let mut stream = FolderStream {
                reader: &mut reader,
                cab,
                data_reserve: parsed.data_reserve,
                blocks_left: folder.num_blocks,
                dec: Decompressor::new(folder.compression),
                reserve_buf: Vec::new(),
                comp_buf: Vec::new(),
                block_buf: Vec::new(),
                block_pos: 0,
                folder_pos: 0,
                decoded_total: &mut decoded_total,
                cancel,
            };
            for entry in &folder.files {
                let start = u64::from(entry.uncompressed_offset);
                if start > stream.folder_pos {
                    stream.skip(start - stream.folder_pos)?;
                }
                let rel = safe_relative(&entry.name).ok_or_else(|| {
                    SourceError::Verification(format!(
                        "unsafe file name {:?} in archive",
                        entry.name
                    ))
                })?;
                let path = dest.join(rel);
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).map_err(|e| SourceError::io(parent, e))?;
                }
                let mut out_file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|e| SourceError::io(&path, e))?;
                stream.copy_to(
                    u64::from(entry.uncompressed_size),
                    &path,
                    &mut out_file,
                    &mut written_bytes,
                    total_bytes,
                    progress,
                )?;
            }
        }
        Ok(())
    })?;
    Ok(total_files)
}
