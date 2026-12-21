// SPDX-License-Identifier: GPL-3.0-or-later
//
// Port of the on-disk container of Snappy Driver Installer Origin's `.bin`
// indexes (`Driverpack::loadindex` in `indexing.cpp`, `decode` in
// `common.cpp`). SDIO is Copyright (C) Glenn Delahoy and contributors,
// GPL-3.0-or-later. Layout cross-checked against the sdigo project's
// `docs/COMPATIBILITY.md` (Marc Brooks).

//! The `"SDW"` container around SDIO's index payload.
//!
//! ```text
//! offset 0   "SDW"            magic
//! offset 3   i32 LE           format version: 0x205 (SDIO's VER_INDEX) or 0x204
//! offset 7   u8               Lzma86 mode: 0 = plain LZMA, 1 = x86 BCJ filter applied
//! offset 8   5 bytes          LZMA properties (lc/lp/pb byte, u32 dictionary size)
//! offset 13  u64 LE           uncompressed size
//! offset 21  ...              raw LZMA1 stream
//! ```
//!
//! SDIO writes this with the 7-Zip SDK's `Lzma86_Encode` (the default
//! `COLLECTION_USE_LZMA` flag). Indexes written with `-filtersp` are stored
//! uncompressed; SDIO itself only reads those back with the same flag, and we
//! don't read them at all (they fail the mode check below with a clear error).

use std::io::Read;

use lzma_rust2::{LzmaReader, filter::bcj::BcjReader};

use crate::error::IndexError;

/// SDIO's current index format (`VER_INDEX` in `main.h`).
pub const VER_INDEX: i32 = 0x205;
/// The previous format, which SDIO still accepts (`checkindex`, `loadindex`).
pub const VER_INDEX_OLD: i32 = 0x204;

/// Largest index payload we inflate. The biggest real SDIO index (a ~700 KB
/// `.bin`) inflates to well under 64 MiB; anything claiming more is either
/// corrupt or hostile.
pub const MAX_PAYLOAD: u64 = 256 * 1024 * 1024;

/// Largest LZMA dictionary we accept, in KiB (SDIO uses `1 << 23` = 8 MiB).
const MAX_DICT_KB: u32 = 64 * 1024;

const HEADER_LEN: usize = 3 + 4 + 1 + 5 + 8;

/// Decodes an SDW container and returns its uncompressed payload.
pub fn decode(file: &[u8]) -> Result<Vec<u8>, IndexError> {
    if file.len() < HEADER_LEN {
        return Err(IndexError::Truncated("SDW header"));
    }
    if &file[..3] != b"SDW" {
        return Err(IndexError::BadMagic);
    }
    let version = i32::from_le_bytes([file[3], file[4], file[5], file[6]]);
    // Same condition as `loadindex`: magic and VER_INDEX, or 0x204.
    if version != VER_INDEX && version != VER_INDEX_OLD {
        return Err(IndexError::UnsupportedVersion(version));
    }
    let mode = file[7];
    if mode > 1 {
        return Err(IndexError::Corrupt(
            "unknown Lzma86 mode (uncompressed -filtersp index?)",
        ));
    }
    let lzma = &file[8..];
    let size = u64::from_le_bytes([
        lzma[5], lzma[6], lzma[7], lzma[8], lzma[9], lzma[10], lzma[11], lzma[12],
    ]);
    if size > MAX_PAYLOAD {
        return Err(IndexError::TooLarge(size));
    }
    // `new_mem_limit` reads the 13-byte LZMA-alone header itself and refuses
    // dictionaries over the limit before allocating them.
    let reader = LzmaReader::new_mem_limit(lzma, MAX_DICT_KB, None)
        .map_err(|_| IndexError::Corrupt("bad LZMA header"))?;
    let cap = usize::try_from(size).map_err(|_| IndexError::TooLarge(size))?;
    // The header's size is untrusted: start small and let real data grow
    // it, so a 21-byte file can't reserve the whole limit.
    let mut out = Vec::with_capacity(cap.min(16 * 1024 * 1024));
    let read = if mode == 1 {
        BcjReader::new_x86(reader, 0)
            .take(size)
            .read_to_end(&mut out)
    } else {
        reader.take(size).read_to_end(&mut out)
    };
    read.map_err(|_| IndexError::Corrupt("LZMA stream"))?;
    if out.len() as u64 != size {
        return Err(IndexError::Truncated("LZMA stream"));
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Wraps `payload` the way SDIO's `saveindex` does (mode 0).
    pub(crate) fn encode(payload: &[u8]) -> Vec<u8> {
        use lzma_rust2::{LzmaOptions, LzmaWriter};
        use std::io::Write;

        let mut out = b"SDW".to_vec();
        out.extend_from_slice(&VER_INDEX.to_le_bytes());
        out.push(0);
        let mut opts = LzmaOptions::with_preset(6);
        opts.dict_size = 1 << 23;
        let mut w = LzmaWriter::new_use_header(Vec::new(), &opts, Some(payload.len() as u64))
            .expect("writer");
        w.write_all(payload).expect("write");
        out.extend_from_slice(&w.finish().expect("finish"));
        out
    }

    #[test]
    fn round_trip() {
        let payload: Vec<u8> = (0..10_000u32)
            .flat_map(|i| (i % 251).to_le_bytes())
            .collect();
        assert_eq!(decode(&encode(&payload)).unwrap(), payload);
    }

    #[test]
    fn rejects_bad_headers() {
        assert!(matches!(decode(b"SDW"), Err(IndexError::Truncated(_))));
        let mut f = encode(b"hello");
        f[0] = b'X';
        assert!(matches!(decode(&f), Err(IndexError::BadMagic)));
        let mut f = encode(b"hello");
        f[3] = 0x06;
        assert!(matches!(
            decode(&f),
            Err(IndexError::UnsupportedVersion(0x206))
        ));
        let mut f = encode(b"hello");
        f[7] = 7;
        assert!(matches!(decode(&f), Err(IndexError::Corrupt(_))));
        let mut f = encode(b"hello");
        // Claim a gigantic payload.
        f[8 + 5..8 + 13].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(decode(&f), Err(IndexError::TooLarge(_))));
        let f = encode(&[7u8; 4096]);
        assert!(decode(&f[..f.len() - 4]).is_err());
    }
}
