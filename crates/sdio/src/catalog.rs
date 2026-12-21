// SPDX-License-Identifier: GPL-3.0-or-later
//
// Port of `findosattr` (`indexing.cpp`) from Snappy Driver Installer Origin,
// Copyright (C) Glenn Delahoy and contributors, GPL-3.0-or-later.

//! The one thing SDIO reads from a security catalog (`.cat`): its `OSAttr`
//! attribute, the list of Windows versions the catalog's signature covers
//! (`2:6.1,2:10.0`). Microsoft adds it when it signs a driver (WHQL or
//! attestation); a catalog without one was not signed through Microsoft's
//! driver-signing process.
//!
//! This is a byte scan, not a PKCS#7 parse, and proves nothing about the
//! signature: the helper must still run `WinVerifyTrust` on the catalog and
//! check that the INF's files hash into it before installing anything.

/// Largest catalog we read (real ones are kilobytes to a few MiB).
pub const MAX_CATALOG_SIZE: usize = 64 * 1024 * 1024;

/// `wsprintfA` output limit (1024 bytes with the NUL).
const WSPRINTF_MAX: usize = 1023;

/// `findosattr`: the longest `OSAttr` value in the catalog, converted to
/// ANSI, or `None` if there is none.
#[must_use]
pub fn os_attr(cat: &[u8]) -> Option<Vec<u8>> {
    // "OSAtt" in UTF-16LE.
    const NEEDLE: &[u8; 10] = b"O\0S\0A\0t\0t\0";
    let cat = &cat[..cat.len().min(MAX_CATALOG_SIZE)];
    let mut best: Option<Vec<u8>> = None;
    let mut best_len = 0;
    let mut p = 0;
    while p + 11 < cat.len() {
        if cat[p] == b'O' && cat[p..].starts_with(NEEDLE) {
            // Skip to the value; a stray length byte shifts it by one.
            let ofs = usize::from(matches!(cat.get(p + 19), Some(b'1' | b'2')));
            let start = p + 18 + ofs;
            let wide: Vec<u16> = cat
                .get(start..)
                .unwrap_or_default()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .take_while(|&u| u != 0)
                // Only the first WSPRINTF_MAX characters count: don't
                // collect megabytes per hit (a file of repeated "OSAtt"
                // would be quadratic).
                .take(WSPRINTF_MAX + 1)
                .collect();
            // Compare like with like: the (capped) UTF-16 lengths.
            if best.is_none() || best_len < wide.len() {
                let ansi: Vec<u8> = char::decode_utf16(wide.iter().copied())
                    .map(|c| {
                        c.ok()
                            .and_then(|c| u8::try_from(u32::from(c)).ok())
                            .unwrap_or(b'?')
                    })
                    .take(WSPRINTF_MAX)
                    .collect();
                best_len = wide.len();
                best = Some(ansi);
            }
        }
        p += 1;
    }
    best
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn many_unterminated_attributes_are_fast() {
        // 500 KB of "OSAtt" with no terminator anywhere: 50,000 hits, each
        // read to at most WSPRINTF_MAX characters (not to the end).
        let cat: Vec<u8> = b"O\0S\0A\0t\0t\0".repeat(50_000);
        let t = std::time::Instant::now();
        let v = os_attr(&cat).unwrap();
        assert!(v.len() <= WSPRINTF_MAX);
        assert!(t.elapsed() < std::time::Duration::from_secs(10));
    }

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// Bytes from a real SDIO pack's catalog (`oz776x64.cat`): `OSAttr`
    /// with its last `\0` cut off by the DER that follows, 8 bytes of DER,
    /// then the UTF-16 value 19 bytes after the `O`.
    pub(crate) const PREFIX: &[u8] = b"O\0S\0A\0t\0t\0r\x02\x04\x10\x01\x00\x01\x04\x0e";

    pub(crate) fn catalog(values: &[&str]) -> Vec<u8> {
        let mut c = vec![0x30, 0x82, 0x01, 0x00];
        for v in values {
            c.extend_from_slice(PREFIX);
            c.extend_from_slice(&wide(v));
            c.extend_from_slice(&[0, 0, 0x30, 0x3c]);
        }
        c
    }

    #[test]
    fn finds_the_longest_value() {
        assert_eq!(os_attr(&catalog(&["2:10.0"])).unwrap(), b"2:10.0");
        assert_eq!(
            os_attr(&catalog(&["2:6.1", "2:6.1,2:10.0"])).unwrap(),
            b"2:6.1,2:10.0"
        );
        assert_eq!(os_attr(b"no attributes here"), None);
        assert_eq!(os_attr(&[]), None);
    }

    proptest::proptest! {
        #[test]
        fn never_panics(data in proptest::collection::vec(proptest::num::u8::ANY, 0..2048)) {
            let _ = os_attr(&data);
        }

        #[test]
        fn never_panics_near_the_marker(tail in proptest::collection::vec(proptest::num::u8::ANY, 0..40)) {
            let mut c = wide("OSAttr");
            c.extend_from_slice(&tail);
            let _ = os_attr(&c);
        }
    }
}
