//! What Microsoft's file rules look at in a PE file (`.sys`, `.dll`, …):
//! its Authenticode hashes, its version resource and its embedded
//! signature. Files are read in pieces: the hash streams the file once in
//! 64 KiB chunks, and only the headers, the version resource and the
//! certificate table are read whole, each under its own size limit.

use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

use detent_core::version::DriverVersion;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Largest file hashed (the biggest display drivers' `.sys` are ~100 MB).
pub const MAX_FILE: u64 = 512 << 20;
/// Largest headers block read (DOS stub, PE headers and section table).
const MAX_HEADERS: u64 = 64 << 10;
/// Largest version resource read.
const MAX_VERSION: u32 = 256 << 10;
/// Largest resource directory walked.
const MAX_RSRC_DIR: u32 = 4 << 20;
/// Largest certificate table read.
const MAX_CERTS: u32 = 8 << 20;
/// `WIN_CERT_TYPE_PKCS_SIGNED_DATA`.
const WIN_CERT_PKCS: u16 = 2;
/// `RT_VERSION`.
const RT_VERSION: u32 = 16;

/// Why a file could not be read as a PE file.
#[derive(Debug, thiserror::Error)]
pub enum PeError {
    /// Reading failed.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// Too big to check.
    #[error("larger than {} MiB", MAX_FILE >> 20)]
    TooLarge,
    /// Not a well-formed PE file.
    #[error("malformed PE file ({0})")]
    Malformed(&'static str),
}

/// The version resource's fields that file rules use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionInfo {
    /// `VS_FIXEDFILEINFO`'s file version.
    pub file_version: Option<DriverVersion>,
    /// `OriginalFilename` (what a rule's `FileName` means), from every
    /// string table.
    pub original_filename: Vec<String>,
    /// `InternalName`.
    pub internal_name: Vec<String>,
    /// `ProductName`.
    pub product_name: Vec<String>,
    /// `FileDescription`.
    pub file_description: Vec<String>,
}

/// What a PE file says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeFacts {
    /// Authenticode SHA-1.
    pub sha1: Vec<u8>,
    /// Authenticode SHA-256.
    pub sha256: Vec<u8>,
    /// The version resource, if any.
    pub version: Option<VersionInfo>,
    /// Each embedded `PKCS_SIGNED_DATA` blob.
    pub signatures: Vec<Vec<u8>>,
}

/// Whether `path` starts with `MZ` (anything else is not a PE file).
///
/// # Errors
/// Reading failed.
pub fn is_pe(path: &Path) -> io::Result<bool> {
    let mut magic = [0u8; 2];
    let mut f = File::open(path)?;
    match f.read_exact(&mut magic) {
        Ok(()) => Ok(&magic == b"MZ"),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

struct Section {
    va: u32,
    size: u32,
    raw_ptr: u32,
    raw_size: u32,
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, PeError> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(PeError::Malformed("truncated header"))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, PeError> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(PeError::Malformed("truncated header"))
}

fn usize_of(v: u32) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

fn read_at(f: &mut File, at: u64, len: u32) -> Result<Vec<u8>, PeError> {
    let mut buf = vec![0u8; usize_of(len)];
    f.seek(SeekFrom::Start(at))?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Reads `path` as a PE file.
///
/// # Errors
/// Reading failed, the file is too large, or it is not a well-formed PE
/// file.
pub fn read(path: &Path) -> Result<PeFacts, PeError> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    if len > MAX_FILE {
        return Err(PeError::TooLarge);
    }
    let head_len = u32::try_from(len.min(MAX_HEADERS)).unwrap_or(0);
    let head = read_at(&mut f, 0, head_len)?;
    if head.get(..2) != Some(b"MZ") {
        return Err(PeError::Malformed("no MZ header"));
    }
    let pe = usize_of(u32_at(&head, 0x3C)?);
    if head.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err(PeError::Malformed("no PE signature"));
    }
    let coff = pe + 4;
    let n_sections = usize::from(u16_at(&head, coff + 2)?);
    let opt_size = usize::from(u16_at(&head, coff + 16)?);
    let opt = coff + 20;
    let (dirs, n_dirs_at) = match u16_at(&head, opt)? {
        0x10B => (opt + 96, opt + 92),
        0x20B => (opt + 112, opt + 108),
        _ => return Err(PeError::Malformed("unknown optional header")),
    };
    let n_dirs = usize_of(u32_at(&head, n_dirs_at)?);
    if dirs + 8 * n_dirs.min(16) > opt + opt_size {
        return Err(PeError::Malformed(
            "data directories outside the optional header",
        ));
    }
    let dir = |i: usize| -> Result<(u32, u32), PeError> {
        if i < n_dirs {
            Ok((
                u32_at(&head, dirs + 8 * i)?,
                u32_at(&head, dirs + 8 * i + 4)?,
            ))
        } else {
            Ok((0, 0))
        }
    };
    let checksum = opt + 64;
    let security_entry = dirs + 8 * 4;
    let (cert_off, cert_size) = dir(4)?;
    let (rsrc_va, rsrc_size) = dir(2)?;

    let table = opt + opt_size;
    let sections = (0..n_sections)
        .map(|i| {
            let s = table + 40 * i;
            Ok(Section {
                size: u32_at(&head, s + 8)?,
                va: u32_at(&head, s + 12)?,
                raw_size: u32_at(&head, s + 16)?,
                raw_ptr: u32_at(&head, s + 20)?,
            })
        })
        .collect::<Result<Vec<_>, PeError>>()?;

    // Authenticode: everything but the checksum, the security directory
    // entry and the certificate table (which signing appends at the end).
    let certs = if cert_size > 0 {
        let end = u64::from(cert_off) + u64::from(cert_size);
        if end > len || u64::from(cert_off) < (security_entry + 8) as u64 {
            return Err(PeError::Malformed("certificate table outside the file"));
        }
        Some((cert_off, cert_size))
    } else {
        None
    };
    let hashed_end = certs.map_or(len, |(o, _)| u64::from(o));
    let ranges = [
        (0, checksum as u64),
        (checksum as u64 + 4, security_entry as u64),
        (security_entry as u64 + 8, hashed_end),
    ];
    let (sha1, sha256) = hash_ranges(&mut f, &ranges)?;

    let signatures = match certs {
        Some((off, size)) if size <= MAX_CERTS => {
            win_certificates(&read_at(&mut f, u64::from(off), size)?)
        }
        Some(_) => return Err(PeError::Malformed("certificate table too large")),
        None => Vec::new(),
    };

    let version = if rsrc_size == 0 {
        None
    } else {
        version_resource(&mut f, &sections, rsrc_va, rsrc_size)?
            .map(|b| parse_version(&b))
            .transpose()?
    };
    Ok(PeFacts {
        sha1,
        sha256,
        version,
        signatures,
    })
}

fn hash_ranges(f: &mut File, ranges: &[(u64, u64)]) -> Result<(Vec<u8>, Vec<u8>), PeError> {
    let mut s1 = Sha1::new();
    let mut s256 = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    for &(start, end) in ranges {
        if end <= start {
            continue;
        }
        f.seek(SeekFrom::Start(start))?;
        let mut left = end - start;
        while left > 0 {
            let n = usize::try_from(left.min(buf.len() as u64)).unwrap_or(buf.len());
            f.read_exact(&mut buf[..n])?;
            s1.update(&buf[..n]);
            s256.update(&buf[..n]);
            left -= n as u64;
        }
    }
    Ok((s1.finalize().to_vec(), s256.finalize().to_vec()))
}

/// The `PKCS_SIGNED_DATA` blobs of a `WIN_CERTIFICATE` table.
fn win_certificates(table: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 8 <= table.len() {
        let Ok(len) = u32_at(table, at).map(usize_of) else {
            break;
        };
        let Ok(kind) = u16_at(table, at + 6) else {
            break;
        };
        if len < 8 || at + len > table.len() {
            break;
        }
        if kind == WIN_CERT_PKCS {
            out.push(table[at + 8..at + len].to_vec());
        }
        at += (len + 7) & !7;
    }
    out
}

fn rva_to_offset(sections: &[Section], rva: u32, len: u32) -> Option<u64> {
    sections.iter().find_map(|s| {
        let span = s.size.max(s.raw_size);
        let inside =
            rva >= s.va && u64::from(rva) + u64::from(len) <= u64::from(s.va) + u64::from(span);
        let off = rva - s.va.min(rva);
        (inside && off.checked_add(len)? <= s.raw_size)
            .then(|| u64::from(s.raw_ptr) + u64::from(off))
    })
}

/// The first `RT_VERSION` resource's bytes.
fn version_resource(
    f: &mut File,
    sections: &[Section],
    rsrc_va: u32,
    rsrc_size: u32,
) -> Result<Option<Vec<u8>>, PeError> {
    let size = rsrc_size.min(MAX_RSRC_DIR);
    let Some(off) = rva_to_offset(sections, rsrc_va, size) else {
        return Err(PeError::Malformed("resource directory outside its section"));
    };
    let rsrc = read_at(f, off, size)?;
    // Type → name → language → data entry.
    let Some(by_type) = dir_entry(&rsrc, 0, Some(RT_VERSION))? else {
        return Ok(None);
    };
    let Some(by_name) = dir_entry(&rsrc, subdir(by_type)?, None)? else {
        return Ok(None);
    };
    let Some(by_lang) = dir_entry(&rsrc, subdir(by_name)?, None)? else {
        return Ok(None);
    };
    if by_lang & 0x8000_0000 != 0 {
        return Err(PeError::Malformed("resource tree too deep"));
    }
    let entry = usize_of(by_lang);
    let (data_rva, data_size) = (u32_at(&rsrc, entry)?, u32_at(&rsrc, entry + 4)?);
    if data_size > MAX_VERSION {
        return Err(PeError::Malformed("version resource too large"));
    }
    let Some(at) = rva_to_offset(sections, data_rva, data_size) else {
        return Err(PeError::Malformed("version resource outside its section"));
    };
    Ok(Some(read_at(f, at, data_size)?))
}

fn subdir(entry: u32) -> Result<usize, PeError> {
    if entry & 0x8000_0000 == 0 {
        return Err(PeError::Malformed("resource tree too shallow"));
    }
    Ok(usize_of(entry & 0x7FFF_FFFF))
}

/// The `OffsetToData` of the entry with integer id `id` (or the first
/// entry) of the resource directory at `at`.
fn dir_entry(rsrc: &[u8], at: usize, id: Option<u32>) -> Result<Option<u32>, PeError> {
    let named = usize::from(u16_at(rsrc, at + 12)?);
    let ids = usize::from(u16_at(rsrc, at + 14)?);
    for i in 0..named + ids {
        let e = at + 16 + 8 * i;
        let name = u32_at(rsrc, e)?;
        let data = u32_at(rsrc, e + 4)?;
        match id {
            None => return Ok(Some(data)),
            Some(id) if i >= named && name == id => return Ok(Some(data)),
            Some(_) => {}
        }
    }
    Ok(None)
}

/// One `VS_VERSIONINFO`-style block: `(key, value, children, end)`.
fn block(b: &[u8], at: usize) -> Result<(String, &[u8], usize, usize), PeError> {
    let bad = PeError::Malformed("bad version resource");
    let len = usize::from(u16_at(b, at)?);
    let value_len = usize::from(u16_at(b, at + 2)?);
    let is_text = u16_at(b, at + 4)? == 1;
    let end = at + len;
    if len < 6 || end > b.len() {
        return Err(bad);
    }
    let mut p = at + 6;
    let mut key = Vec::new();
    loop {
        let c = u16_at(b, p).map_err(|_| PeError::Malformed("bad version resource"))?;
        p += 2;
        if c == 0 {
            break;
        }
        key.push(c);
    }
    p = (p + 3) & !3;
    let value_bytes = if is_text { value_len * 2 } else { value_len };
    let value_end = (p + value_bytes).min(end);
    let value = b.get(p.min(value_end)..value_end).ok_or(bad)?;
    let children = ((p + value_bytes) + 3) & !3;
    Ok((
        String::from_utf16_lossy(&key),
        value,
        children.min(end),
        end,
    ))
}

fn parse_version(b: &[u8]) -> Result<VersionInfo, PeError> {
    let (key, fixed, mut child, end) = block(b, 0)?;
    if key != "VS_VERSION_INFO" {
        return Err(PeError::Malformed("bad version resource"));
    }
    let mut info = VersionInfo::default();
    if fixed.len() >= 52 && u32_at(fixed, 0)? == 0xFEEF_04BD {
        let (ms, ls) = (u32_at(fixed, 8)?, u32_at(fixed, 12)?);
        let part = |v: u32| u16::try_from(v & 0xFFFF).unwrap_or(0);
        info.file_version = Some(DriverVersion([
            part(ms >> 16),
            part(ms),
            part(ls >> 16),
            part(ls),
        ]));
    }
    while child + 6 <= end {
        let (key, _, mut table, child_end) = block(b, child)?;
        if key == "StringFileInfo" {
            while table + 6 <= child_end {
                let (_, _, mut s, table_end) = block(b, table)?;
                while s + 6 <= table_end {
                    let (name, value, _, s_end) = block(b, s)?;
                    let units: Vec<u16> = value
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|&c| u16::from_le_bytes(c))
                        .take_while(|&c| c != 0)
                        .collect();
                    let value = String::from_utf16_lossy(&units).trim().to_owned();
                    match name.as_str() {
                        "OriginalFilename" => info.original_filename.push(value),
                        "InternalName" => info.internal_name.push(value),
                        "ProductName" => info.product_name.push(value),
                        "FileDescription" => info.file_description.push(value),
                        _ => {}
                    }
                    s = (s_end + 3) & !3;
                }
                table = (table_end + 3) & !3;
            }
        }
        child = (child_end + 3) & !3;
    }
    Ok(info)
}

#[cfg(test)]
pub(crate) mod tests;
