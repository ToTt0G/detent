// SPDX-License-Identifier: GPL-3.0-or-later
//
// Port of Snappy Driver Installer Origin's INF tokenizer (`class Parser`) and
// INF indexer (`Driverpack::indexinf`, `Driverpack::indexinf_ansi`) from
// `indexing.cpp`, and `unicode2ansi` from `common.cpp`. SDIO is Copyright (C)
// Glenn Delahoy and contributors, GPL-3.0-or-later.

//! Reads an INF file exactly the way SDIO's indexer does, producing the same
//! records SDIO stores in its index: `[Version]` fields, `DriverVer`,
//! manufacturers with their models sections and OS decorations, model lines
//! with the install section SDIO resolves for them, `FeatureScore`, and the
//! hardware ids in order.
//!
//! Used by `verify` to re-read the real INF after extraction (the index is
//! untrusted), and by the tests to check that this port reproduces SDIO's
//! own index byte for byte (including SDIO's INF checksum).
//!
//! SDIO's tokenizer has quirks (it lower-cases keys in place, so a later
//! read of the same bytes sees the lower-case text; a quoted field followed
//! by a space ends the line; `%a%%b%` substitutes only `a`). They are kept:
//! the point is to agree with SDIO about what an INF says. Deviations, all
//! where SDIO's C++ reads out of bounds or never terminates, are marked
//! `DEVIATION`.

use std::collections::HashMap;

use crate::{
    index::{MAX_SECTIONS, SdioVersion, field},
    matcher::NTS,
};

/// Upper bound on an INF we parse (the largest real INFs are a few MiB).
pub const MAX_INF_SIZE: usize = 32 * 1024 * 1024;

/// An INF as SDIO's indexer records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfIndex {
    /// SDIO's checksum: the sum of every non-comment byte as a signed char
    /// (`infcrc`). Equal checksums are how SDIO spots duplicate drivers.
    pub crc: i32,
    /// Length of the (ANSI-converted) text (`infsize`).
    pub size: i32,
    /// `[Version]` values, by [`field`] index, as written (after `%string%`
    /// substitution).
    pub fields: [Option<Vec<u8>>; field::COUNT],
    /// `DriverVer` date and version.
    pub version: SdioVersion,
    /// `[Manufacturer]` entries.
    pub manufacturers: Vec<InfManufacturer>,
    /// A `[Version]` key Detent checks (`DriverVer`, `Provider`, `Class*`,
    /// `CatalogFile*`) appears more than once. SDIO keeps the last value,
    /// SetupAPI reads the first, so such an INF can't be verified.
    pub repeated_version_keys: bool,
}

/// One `[Manufacturer]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfManufacturer {
    /// The entry's key, as written.
    pub name: Vec<u8>,
    /// Lower case: the models section, then each OS decoration.
    pub sections: Vec<Vec<u8>>,
    /// Model lines, in file order, across all sections.
    pub models: Vec<InfModel>,
}

/// One model line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfModel {
    /// Index into the manufacturer's `sections` of the section it is in.
    pub sect_pos: usize,
    /// Device description.
    pub desc: Vec<u8>,
    /// Install section as written.
    pub install: Vec<u8>,
    /// Install section SDIO resolved (`{missing}` if none; `$a,b,` if only
    /// OS-decorated variants exist).
    pub install_picked: Vec<u8>,
    /// `FeatureScore` of the install section (`0xFF` if none).
    pub feature: u32,
    /// Hardware id, then compatible ids, upper case.
    pub hwids: Vec<Vec<u8>>,
}

impl InfManufacturer {
    /// `models` or `models.<decoration>`, as `getdrp_drvsectionAtPos` builds it.
    #[must_use]
    pub fn section_name(&self, pos: usize) -> Vec<u8> {
        let mut s = self.sections.first().cloned().unwrap_or_default();
        if pos != 0 {
            s.push(b'.');
            s.extend_from_slice(self.sections.get(pos).map_or(&[][..], Vec::as_slice));
        }
        s
    }
}

/// Reads `raw` (the INF file's bytes) like `Driverpack::indexinf`: UTF-16
/// files (BOM `FF FE`, or a leading NUL) are converted to the ANSI code page
/// first, everything else is taken as ANSI bytes.
#[must_use]
pub fn parse(raw: &[u8]) -> InfIndex {
    let raw = &raw[..raw.len().min(MAX_INF_SIZE)];
    let utf16 = raw.len() > 4 && ((raw[0] == 0xFF && raw[3] == 0) || raw[0] == 0);
    let text = if utf16 {
        unicode_to_ansi(raw)
    } else {
        raw.to_vec()
    };
    Indexer::new(text).run()
}

/// `unicode2ansi`: UTF-16LE (BOM skipped) to the ANSI code page.
///
/// DEVIATION: SDIO uses the indexing machine's code page with Windows'
/// best-fit mapping; we use Windows-1252 (SDIO's packs are indexed on such a
/// machine) and `?` for anything it can't represent. Only non-ASCII text in
/// UTF-16 INFs (descriptions, mostly) can differ.
fn unicode_to_ansi(raw: &[u8]) -> Vec<u8> {
    let start = if raw[0] == 0xFF { 2 } else { 0 };
    char::decode_utf16(
        raw[start..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c)),
    )
    .map(|c| c.map_or(b'?', to_cp1252))
    .collect()
}

/// Windows-1252 characters for bytes `0x80..=0x9F`.
pub(crate) const CP1252_HIGH: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];

fn to_cp1252(c: char) -> u8 {
    let n = u32::from(c);
    if n < 0x80 || (0xA0..=0xFF).contains(&n) {
        return u8::try_from(n).unwrap_or(b'?');
    }
    CP1252_HIGH
        .iter()
        .position(|&h| h == c)
        .and_then(|i| u8::try_from(0x80 + i).ok())
        .unwrap_or(b'?')
}

/// Where a token's bytes live. SDIO's tokens are raw pointers into the INF
/// buffer, into a `[Strings]` value, or into a scratch buffer; case changes
/// through them stick, so we keep the same three homes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Src {
    Buf,
    Str(usize),
    Holder(usize),
}

/// A token: `[beg, end)` in its source. `beg > end` happens (SDIO checks
/// for it), so these are signed.
#[derive(Debug, Clone, Copy)]
struct Tok {
    src: Src,
    beg: isize,
    end: isize,
}

impl Tok {
    const NONE: Self = Self {
        src: Src::Buf,
        beg: 0,
        end: 0,
    };
}

/// The INF text plus `[Strings]` values and substitution results.
struct Store {
    buf: Vec<u8>,
    strings: Vec<Vec<u8>>,
    string_index: HashMap<Vec<u8>, usize>,
    holder: Vec<Vec<u8>>,
    /// Bytes in `holder` so far (see [`MAX_SUBSTITUTED_TOTAL`]).
    holder_bytes: usize,
}

/// DEVIATION (robustness): one `%key%` substitution result is cut at this
/// many bytes, and once all results together reach
/// [`MAX_SUBSTITUTED_TOTAL`], fields are left unsubstituted. Real INFs stay
/// far below both; a crafted one (`%a%` repeated over megabytes with a long
/// `a`) would otherwise allocate terabytes inside the elevated helper.
const MAX_SUBSTITUTED: usize = 64 * 1024;
/// See [`MAX_SUBSTITUTED`].
const MAX_SUBSTITUTED_TOTAL: usize = 64 * 1024 * 1024;

fn idx(i: isize) -> Option<usize> {
    usize::try_from(i).ok()
}

impl Store {
    fn bytes(&self, src: Src) -> &[u8] {
        match src {
            Src::Buf => &self.buf,
            Src::Str(i) => &self.strings[i],
            Src::Holder(i) => &self.holder[i],
        }
    }

    fn bytes_mut(&mut self, src: Src) -> &mut [u8] {
        match src {
            Src::Buf => &mut self.buf,
            Src::Str(i) => &mut self.strings[i],
            Src::Holder(i) => &mut self.holder[i],
        }
    }

    /// The byte at `i`, or 0 past either end (where C would read the next
    /// section's `[`, a terminating NUL, or out of bounds).
    fn at(&self, src: Src, i: isize) -> u8 {
        idx(i)
            .and_then(|i| self.bytes(src).get(i).copied())
            .unwrap_or(0)
    }

    fn range(&self, src: Src, beg: isize, end: isize) -> Option<std::ops::Range<usize>> {
        let (b, e) = (idx(beg)?, idx(end)?);
        let len = self.bytes(src).len();
        (b < e).then_some(b.min(len)..e.min(len))
    }

    /// `readStr`, then copy: the token's bytes, empty if `beg >= end`.
    fn get(&self, t: Tok) -> Vec<u8> {
        self.range(t.src, t.beg, t.end)
            .map(|r| self.bytes(t.src)[r].to_vec())
            .unwrap_or_default()
    }

    fn lower(&mut self, src: Src, beg: isize, end: isize) {
        if let Some(r) = self.range(src, beg, end) {
            self.bytes_mut(src)[r].make_ascii_lowercase();
        }
    }

    fn upper(&mut self, t: Tok) {
        if let Some(r) = self.range(t.src, t.beg, t.end) {
            self.bytes_mut(t.src)[r].make_ascii_uppercase();
        }
    }

    fn lookup(&self, key: &[u8]) -> Option<usize> {
        self.string_index.get(key).copied()
    }

    /// C `atoi` on the NUL-terminated string at `i`: leading white space,
    /// optional sign, digits; saturates like MSVC's.
    fn atoi(&self, src: Src, mut i: isize) -> i32 {
        while matches!(self.at(src, i), b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r') {
            i += 1;
        }
        let neg = match self.at(src, i) {
            b'-' => {
                i += 1;
                true
            }
            b'+' => {
                i += 1;
                false
            }
            _ => false,
        };
        let mut n: i64 = 0;
        while self.at(src, i).is_ascii_digit() {
            n = (n * 10 + i64::from(self.at(src, i) - b'0')).min(1 << 40);
            i += 1;
        }
        let n = if neg { -n } else { n };
        i32::try_from(n).unwrap_or(if neg { i32::MIN } else { i32::MAX })
    }
}

/// `class Parser`: a cursor over one section (`blockBeg..blockEnd`, always
/// in the INF buffer) and the current token (`strBeg..strEnd`).
struct Parser {
    bb: isize,
    be: isize,
    tok: Tok,
}

impl Parser {
    fn new(sect: &Section) -> Self {
        Self {
            bb: sect.beg,
            be: sect.end,
            tok: Tok::NONE,
        }
    }

    /// `parseWhitespace`
    fn whitespace(&mut self, s: &Store, eat_newline: bool) {
        while self.bb < self.be {
            match s.at(Src::Buf, self.bb) {
                b'\n' | b'\r' => {
                    if !eat_newline {
                        return;
                    }
                    self.bb += 1;
                }
                b' ' | b'\t' => self.bb += 1,
                b';' => {
                    self.bb += 1;
                    while self.bb < self.be && !matches!(s.at(Src::Buf, self.bb), b'\n' | b'\r') {
                        self.bb += 1;
                    }
                }
                b'\\'
                    if self.bb + 3 < self.be
                        && s.at(Src::Buf, self.bb + 1) == b'\r'
                        && s.at(Src::Buf, self.bb + 2) == b'\n' =>
                {
                    self.bb += 3;
                }
                _ => return,
            }
        }
    }

    /// `trimtoken` (the token is in the buffer when this runs).
    fn trim(&mut self, s: &Store) {
        let t = &mut self.tok;
        while t.end > t.beg && matches!(s.at(Src::Buf, t.end - 1), b' ' | b'\t') {
            t.end -= 1;
        }
        if s.at(Src::Buf, t.beg) == b'"' {
            t.beg += 1;
        }
        // DEVIATION: C reads before the buffer when `end` is 0.
        if t.end > 0 && s.at(Src::Buf, t.end - 1) == b'"' {
            t.end -= 1;
        }
    }

    /// `subStr`: `%key%` substitution from `[Strings]`.
    fn substitute(&mut self, s: &mut Store) {
        let (beg, end) = (self.tok.beg, self.tok.end);
        // Fast path: the whole token is one `%key%` (or `%key`).
        if s.at(Src::Buf, beg) == b'%' {
            let v = beg + 1;
            let mut len = end - v - 1;
            if s.at(Src::Buf, end - 1) != b'%' {
                len += 1;
            }
            let len = len.max(0);
            s.lower(Src::Buf, v, v + len);
            let key = s.get(Tok {
                src: Src::Buf,
                beg: v,
                end: v + len,
            });
            if let Some(i) = s.lookup(&key) {
                self.tok = Tok {
                    src: Src::Str(i),
                    beg: 0,
                    end: isize::try_from(s.strings[i].len()).unwrap_or(isize::MAX),
                };
                return;
            }
        }
        // General case: substitute every `%key%` found.
        if s.holder_bytes >= MAX_SUBSTITUTED_TOTAL {
            return;
        }
        let mut out = Vec::new();
        let mut found = false;
        let mut v = beg;
        while v < end && out.len() < MAX_SUBSTITUTED {
            while s.at(Src::Buf, v) != b'%' && v < end && out.len() < MAX_SUBSTITUTED {
                out.push(s.at(Src::Buf, v));
                v += 1;
            }
            if out.len() >= MAX_SUBSTITUTED {
                break;
            }
            if s.at(Src::Buf, v) == b'%' {
                let mut p = v + 1;
                while s.at(Src::Buf, p) != b'%' && p < end {
                    p += 1;
                }
                if s.at(Src::Buf, p) == b'%' {
                    s.lower(Src::Buf, v + 1, p);
                    let key = s.get(Tok {
                        src: Src::Buf,
                        beg: v + 1,
                        end: p,
                    });
                    if let Some(i) = s.lookup(&key) {
                        let room = MAX_SUBSTITUTED.saturating_sub(out.len());
                        let val = &s.strings[i];
                        out.extend_from_slice(&val[..val.len().min(room)]);
                        v = p + 1;
                        found = true;
                    }
                }
                if v < end && out.len() < MAX_SUBSTITUTED {
                    out.push(s.at(Src::Buf, v));
                    v += 1;
                }
            }
        }
        if !found {
            return;
        }
        // `textholder.strcpy`: a C string, so it ends at the first NUL.
        if let Some(nul) = out.iter().position(|&b| b == 0) {
            out.truncate(nul);
        }
        out.truncate(MAX_SUBSTITUTED);
        let len = isize::try_from(out.len()).unwrap_or(isize::MAX);
        s.holder_bytes = s.holder_bytes.saturating_add(out.len());
        s.holder.push(out);
        self.tok = Tok {
            src: Src::Holder(s.holder.len() - 1),
            beg: 0,
            end: len,
        };
    }

    /// `parseItem`: the next `key =`; the token is the key.
    fn item(&mut self, s: &mut Store) -> bool {
        self.whitespace(s, true);
        self.tok = Tok {
            src: Src::Buf,
            beg: self.bb,
            end: self.bb,
        };
        let mut p = self.bb;
        while p < self.be - 1 {
            match s.at(Src::Buf, p) {
                b'=' => {
                    self.bb = p;
                    self.tok.end = p;
                    self.trim(s);
                    self.substitute(s);
                    return self.tok.beg <= self.tok.end;
                }
                b'\n' | b'\r' => {
                    self.bb = p;
                    self.whitespace(s, true);
                    p = self.bb;
                    self.tok.beg = self.bb;
                }
                _ => p += 1,
            }
        }
        self.tok = Tok::NONE;
        false
    }

    /// `parseField`: the next `= value` or `, value` on the line.
    fn field(&mut self, s: &mut Store) -> bool {
        if !matches!(s.at(Src::Buf, self.bb), b'=' | b',') {
            return false;
        }
        self.bb += 1;
        self.whitespace(s, false);
        let mut p = self.bb;
        self.tok = Tok {
            src: Src::Buf,
            beg: p,
            end: p,
        };
        if s.at(Src::Buf, p) == b'"' {
            self.tok.beg += 1;
            p += 1;
            while p < self.be {
                if s.at(Src::Buf, p) == b'"' {
                    self.tok.end = p;
                    self.bb = p + 1;
                    self.substitute(s);
                    return self.tok.beg <= self.tok.end;
                }
                p += 1;
            }
        } else {
            while p < self.be {
                if matches!(s.at(Src::Buf, p), b'\n' | b'\r' | b';' | b',') {
                    self.tok.end = p;
                    self.bb = p;
                    self.trim(s);
                    self.substitute(s);
                    if self.tok.beg > self.tok.end {
                        return false;
                    }
                    return self.tok.end != self.tok.beg || s.at(Src::Buf, p) == b',';
                }
                p += 1;
            }
        }
        false
    }

    /// `readNumber`
    fn number(&mut self, s: &Store) -> i32 {
        let n = s.atoi(self.tok.src, self.tok.beg);
        while self.tok.beg < self.tok.end && s.at(self.tok.src, self.tok.beg).is_ascii_digit() {
            self.tok.beg += 1;
        }
        if self.tok.beg < self.tok.end {
            self.tok.beg += 1;
        }
        n
    }

    /// `readDate` (`mm/dd/yyyy`) into `v` via `Version::setDate`.
    fn date(&mut self, s: &Store, v: &mut SdioVersion) {
        while self.tok.beg < self.tok.end && !s.at(self.tok.src, self.tok.beg).is_ascii_digit() {
            self.tok.beg += 1;
        }
        v.m = self.number(s);
        v.d = self.number(s);
        v.y = self.number(s);
        if v.y < 100 {
            v.y += 1900;
        }
    }

    /// `readVersion`
    fn version(&mut self, s: &Store, v: &mut SdioVersion) {
        for part in &mut v.v {
            *part = self.number(s);
        }
    }

    /// `readHex`: two hex digits after any leading `0`/`x` (`FeatureScore`).
    fn hex(&mut self, s: &Store) -> i32 {
        fn digit(c: u8) -> i32 {
            // `toupper(c) - (c <= '9' ? '0' : 'A' - 10)` on a signed char.
            #[expect(clippy::cast_possible_wrap, reason = "C char is signed on MSVC")]
            let sc = i32::from(c as i8);
            let up = if c.is_ascii_lowercase() { sc - 32 } else { sc };
            up - if sc <= i32::from(b'9') { 48 } else { 55 }
        }
        let t = &mut self.tok;
        while t.beg < t.end && matches!(s.at(t.src, t.beg), b'0' | b'x') {
            t.beg += 1;
        }
        let mut val = 0i32;
        if t.beg < t.end {
            val = digit(s.at(t.src, t.beg));
        }
        t.beg += 1;
        if t.beg < t.end {
            val = val.wrapping_shl(4).wrapping_add(digit(s.at(t.src, t.beg)));
        }
        val
    }
}

/// `sect_data_t`: a section's body, `beg..end` in the buffer.
#[derive(Debug, Clone)]
struct Section {
    name: Vec<u8>,
    beg: isize,
    end: isize,
}

/// `[Version]` keys in `table_version` order.
const VERSION_KEYS: [&[u8]; field::COUNT] = [
    b"classguid",
    b"class",
    b"provider",
    b"catalogfile",
    b"catalogfile.nt",
    b"catalogfile.ntx86",
    b"catalogfile.ntia64",
    b"catalogfile.ntamd64",
    b"driverver",
    b"driverpackagedisplayname",
    b"driverpackagetype",
];

struct Indexer {
    s: Store,
    sections: Vec<Section>,
    /// Section name → positions in `sections`, in file order.
    section_index: HashMap<Vec<u8>, Vec<usize>>,
    crc: i32,
}

#[expect(clippy::cast_possible_wrap, reason = "C char is signed on MSVC")]
fn signed(b: u8) -> i32 {
    i32::from(b as i8)
}

impl Indexer {
    fn new(buf: Vec<u8>) -> Self {
        Self {
            s: Store {
                buf,
                strings: Vec::new(),
                string_index: HashMap::new(),
                holder: Vec::new(),
                holder_bytes: 0,
            },
            sections: Vec::new(),
            section_index: HashMap::new(),
            crc: 0,
        }
    }

    /// Every section with this (lower-case) name, in file order.
    ///
    /// DEVIATION (unspecified in C++): SDIO keeps sections in an
    /// `unordered_multimap`, whose order for duplicate names is up to the
    /// standard library; we use file order.
    ///
    /// DEVIATION (robustness): looked up in an index built once after the
    /// first pass, not by scanning every section on each call (an INF with
    /// hundreds of thousands of sections made that quadratic).
    fn find(&self, name: &[u8]) -> Vec<Section> {
        self.section_index
            .get(name)
            .map(|ix| {
                ix.iter()
                    .filter_map(|&i| self.sections.get(i).cloned())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn index_sections(&mut self) {
        let mut index: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for (i, sec) in self.sections.iter().enumerate() {
            index.entry(sec.name.clone()).or_default().push(i);
        }
        self.section_index = index;
    }

    /// First pass of `indexinf_ansi`: find sections, sum the checksum.
    fn scan_sections(&mut self) {
        let len = self.s.buf.len();
        let mut p = 0;
        while p < len {
            match self.s.buf[p] {
                b' ' | b'\t' | b'\n' | b'\r' => p += 1,
                b';' => {
                    p += 1;
                    while p < len && !matches!(self.s.buf[p], b'\n' | b'\r') {
                        p += 1;
                    }
                }
                b'[' => {
                    let pi = isize::try_from(p).unwrap_or(isize::MAX);
                    if let Some(last) = self.sections.last_mut() {
                        last.end = pi;
                    }
                    p += 1;
                    let mut p2 = p;
                    while p2 < len && self.s.buf[p2] != b']' {
                        self.crc = self.crc.wrapping_add(signed(self.s.buf[p2]));
                        p2 += 1;
                    }
                    self.s.buf[p..p2].make_ascii_lowercase();
                    let name = self.s.buf[p..p2].to_vec();
                    p = p2 + 1;
                    self.sections.push(Section {
                        name,
                        beg: isize::try_from(p).unwrap_or(isize::MAX),
                        end: isize::try_from(len).unwrap_or(isize::MAX),
                    });
                }
                _ => {
                    while p < len && !matches!(self.s.buf[p], b'\n' | b'\r') {
                        self.crc = self.crc.wrapping_add(signed(self.s.buf[p]));
                        p += 1;
                    }
                }
            }
        }
    }

    fn run(mut self) -> InfIndex {
        let size = i32::try_from(self.s.buf.len()).unwrap_or(i32::MAX);
        self.scan_sections();
        self.index_sections();
        self.read_strings();
        let mut fields: [Option<Vec<u8>>; field::COUNT] = Default::default();
        let (version, repeated_version_keys) = self.read_version(&mut fields);
        let manufacturers = self.read_manufacturers();
        InfIndex {
            crc: self.crc,
            size,
            fields,
            version,
            manufacturers,
            repeated_version_keys,
        }
    }

    /// `[Strings]`: first definition of a key wins.
    fn read_strings(&mut self) {
        for sect in self.find(b"strings") {
            let mut p = Parser::new(&sect);
            while p.item(&mut self.s) {
                let key = p.tok;
                if p.field(&mut self.s) {
                    let value = self.s.get(p.tok);
                    self.s.lower(key.src, key.beg, key.end);
                    let key = self.s.get(key);
                    if !self.s.string_index.contains_key(&key) {
                        self.s.strings.push(value);
                        self.s.string_index.insert(key, self.s.strings.len() - 1);
                    }
                }
            }
        }
    }

    /// `[Version]`
    fn read_version(
        &mut self,
        fields: &mut [Option<Vec<u8>>; field::COUNT],
    ) -> (SdioVersion, bool) {
        let mut v = SdioVersion::INVALID;
        let mut seen = [false; field::COUNT];
        let mut repeated = false;
        for sect in self.find(b"version") {
            let mut p = Parser::new(&sect);
            while p.item(&mut self.s) {
                let key = p.tok;
                self.s.lower(key.src, key.beg, key.end);
                let key = self.s.get(key);
                if let Some(i) = VERSION_KEYS.iter().position(|k| *k == key.as_slice()) {
                    if let Some(s) = seen.get_mut(i) {
                        repeated |= *s;
                        *s = true;
                    }
                    if i == field::DRIVER_VER {
                        if p.field(&mut self.s) {
                            p.date(&self.s, &mut v);
                        }
                        if p.field(&mut self.s) {
                            p.version(&self.s, &mut v);
                        }
                    } else if p.field(&mut self.s) {
                        fields[i] = Some(self.s.get(p.tok));
                    }
                }
                while p.field(&mut self.s) {}
            }
        }
        (v, repeated)
    }

    /// `[Manufacturer]` → models sections → model lines.
    fn read_manufacturers(&mut self) -> Vec<InfManufacturer> {
        let mut out = Vec::new();
        for sect in self.find(b"manufacturer") {
            let mut p = Parser::new(&sect);
            while p.item(&mut self.s) {
                let mut m = InfManufacturer {
                    name: self.s.get(p.tok),
                    sections: Vec::new(),
                    models: Vec::new(),
                };
                if p.field(&mut self.s) {
                    let t = p.tok;
                    self.s.lower(t.src, t.beg, t.end);
                    m.sections.push(self.s.get(t));
                    loop {
                        self.read_models(&mut m);
                        if !p.field(&mut self.s) {
                            break;
                        }
                        let t = p.tok;
                        if t.beg > t.end {
                            break;
                        }
                        // DEVIATION: C++ overflows `strs[64]` past 64 decorations.
                        if m.sections.len() >= MAX_SECTIONS.unsigned_abs() as usize {
                            break;
                        }
                        self.s.lower(t.src, t.beg, t.end);
                        m.sections.push(self.s.get(t));
                    }
                }
                out.push(m);
            }
        }
        out
    }

    /// The model lines of the manufacturer's newest section.
    fn read_models(&mut self, m: &mut InfManufacturer) {
        let n = m.sections.len();
        let secttry = m.section_name(n - 1).to_ascii_lowercase();
        for sect in self.find(&secttry) {
            let mut p = Parser::new(&sect);
            while p.item(&mut self.s) {
                let desc = self.s.get(p.tok);
                p.field(&mut self.s);
                // DEVIATION: C++ copies a negative length when `beg > end`.
                let install = self.s.get(p.tok);
                let (picked, picked_sections) = self.pick_install(&install, m);
                let mut feature = 0xFF_u32;
                for isect in picked_sections {
                    if secttry == picked {
                        break; // "[%s] refers to itself"
                    }
                    let mut p3 = Parser::new(&isect);
                    while p3.item(&mut self.s) {
                        let key = p3.tok;
                        self.s.lower(key.src, key.beg, key.end);
                        if self.s.get(key) == b"featurescore" {
                            p3.field(&mut self.s);
                            feature = p3.hex(&self.s).cast_unsigned();
                        }
                        while p3.field(&mut self.s) {}
                    }
                }
                let mut model = InfModel {
                    sect_pos: n - 1,
                    desc,
                    install,
                    install_picked: picked,
                    feature,
                    hwids: Vec::new(),
                };
                while p.field(&mut self.s) {
                    let t = p.tok;
                    if t.beg >= t.end {
                        continue;
                    }
                    self.s.upper(t);
                    model.hwids.push(self.s.get(t));
                }
                m.models.push(model);
            }
        }
    }

    /// The install-section fallback chain of `indexinf_ansi`: `X.nt`, `X`,
    /// `X.<decoration>` shortened a character at a time down to `X`, then
    /// every `X.<nts[i]>` (reported as `$a,b,`). Returns the name SDIO
    /// records and the sections it reads `FeatureScore` from.
    fn pick_install(&self, install: &[u8], m: &InfManufacturer) -> (Vec<u8>, Vec<Section>) {
        let inst = install.to_ascii_lowercase();
        let mut name = [&inst[..], b".nt"].concat();
        let mut found = self.find(&name);
        if found.is_empty() {
            name.clone_from(&inst);
            found = self.find(&name);
        }
        if found.is_empty() {
            name.clone_from(&inst);
            if m.sections.len() > 1 {
                name.push(b'.');
                name.extend_from_slice(m.sections.last().map_or(&[][..], Vec::as_slice));
            }
            name.make_ascii_lowercase();
            // DEVIATION: with an empty install section C++ loops forever.
            loop {
                found = self.find(&name);
                if !found.is_empty() || name.len() <= inst.len() {
                    break;
                }
                name.pop();
            }
        }
        let mut all = Vec::new();
        if found.is_empty() {
            for nt in NTS {
                let try_name = [&inst[..], b".", nt.as_bytes()]
                    .concat()
                    .to_ascii_lowercase();
                let f = self.find(&try_name);
                if !f.is_empty() {
                    found = f;
                    all.extend_from_slice(&try_name);
                    all.push(b',');
                }
            }
        }
        if found.is_empty() {
            return (b"{missing}".to_vec(), found);
        }
        if !all.is_empty() {
            name = [&b"$"[..], &all].concat();
        }
        (name, found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
; A comment
[Version]
Signature="$WINDOWS NT$"
Class=Net
ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}
Provider=%Vendor%
CatalogFile.NTamd64=sample.cat
DriverVer=07/04/2023,10.2.300.4  ; trailing comment

[Manufacturer]
%Vendor%=Models,NTamd64.10.0...19041,NTx86

[Models.NTamd64.10.0...19041]
%Dev.Desc%=Install_X, PCI\VEN_1234&DEV_5678&SUBSYS_00011234, PCI\ven_1234&dev_5678

[Models.NTx86]
%Dev.Desc%=Install_X, PCI\VEN_1234&DEV_5678

[Install_X.NT]
FeatureScore=0xFE
CopyFiles=Copy

[Strings]
Vendor="Example Corp"
Dev.Desc = "Example ""Fast"" NIC"
"#;

    #[test]
    fn crafted_infs_stay_cheap() {
        // Many sections (each `find` used to scan all of them) and a field of
        // repeated `%a%` with a long `a` (each substitution used to be kept
        // whole).
        let mut inf = String::from("[Version]\r\nProvider=");
        inf.push_str(&"%a%".repeat(100_000));
        inf.push_str("\r\nDriverVer=01/02/2024,1.0.0.0\r\n[Strings]\r\na=\"");
        inf.push_str(&"x".repeat(4000));
        inf.push_str("\"\r\n");
        for i in 0..50_000 {
            inf.push_str(&format!("[s{i}]\r\n"));
        }
        inf.push_str("[Manufacturer]\r\n");
        for i in 0..2_000 {
            inf.push_str(&format!("m{i}=missing{i}\r\n"));
        }
        let t = std::time::Instant::now();
        let p = parse(inf.as_bytes());
        assert!(t.elapsed() < std::time::Duration::from_secs(20));
        let provider = p.fields[field::PROVIDER].as_ref().unwrap();
        assert!(provider.len() <= MAX_SUBSTITUTED && provider.starts_with(b"xxx"));
    }

    #[test]
    fn parses_like_sdio() {
        let inf = parse(SAMPLE.replace('\n', "\r\n").as_bytes());
        assert_eq!(
            inf.fields[field::PROVIDER].as_deref(),
            Some(&b"Example Corp"[..])
        );
        assert_eq!(inf.fields[field::CLASS].as_deref(), Some(&b"Net"[..]));
        assert_eq!(
            inf.fields[field::CATALOG_FILE_NTAMD64].as_deref(),
            Some(&b"sample.cat"[..])
        );
        assert_eq!(inf.fields[field::CATALOG_FILE], None);
        assert_eq!(
            inf.version,
            SdioVersion {
                d: 4,
                m: 7,
                y: 2023,
                v: [10, 2, 300, 4]
            }
        );
        assert_eq!(inf.manufacturers.len(), 1);
        let m = &inf.manufacturers[0];
        assert_eq!(m.name, b"Example Corp");
        assert_eq!(
            m.sections,
            vec![
                b"models".to_vec(),
                b"ntamd64.10.0...19041".to_vec(),
                b"ntx86".to_vec()
            ]
        );
        assert_eq!(m.models.len(), 2);
        let a = &m.models[0];
        assert_eq!(a.sect_pos, 1);
        assert_eq!(m.section_name(1), b"models.ntamd64.10.0...19041");
        // SDIO's quoted-string reader stops at the first inner quote.
        assert_eq!(a.desc, b"Example ");
        assert_eq!(a.install, b"Install_X");
        assert_eq!(a.install_picked, b"install_x.nt");
        assert_eq!(a.feature, 0xFE);
        assert_eq!(
            a.hwids,
            vec![
                b"PCI\\VEN_1234&DEV_5678&SUBSYS_00011234".to_vec(),
                b"PCI\\VEN_1234&DEV_5678".to_vec()
            ]
        );
        assert_eq!(m.models[1].sect_pos, 2);
    }

    #[test]
    fn utf16_is_converted() {
        let mut raw = vec![0xFF, 0xFE];
        for u in SAMPLE.replace('\n', "\r\n").encode_utf16() {
            raw.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(parse(&raw), parse(SAMPLE.replace('\n', "\r\n").as_bytes()));
    }

    #[test]
    fn install_section_fallbacks() {
        let inf = parse(
            b"[Manufacturer]\r\nV=M,NTamd64\r\n[M.NTamd64]\r\nA=Inst,ID\\A\r\nB=Other,ID\\B\r\nC=Gone,ID\\C\r\n\
              [Inst.NTamd64]\r\nX=1\r\n[Other.NTamd64.10.0]\r\nFeatureScore=0x05\r\n[Strings]\r\n",
        );
        let models = &inf.manufacturers[0].models;
        assert_eq!(models[0].install_picked, b"inst.ntamd64");
        assert_eq!(models[1].install_picked, b"$other.ntamd64.10.0,");
        assert_eq!(models[1].feature, 5);
        assert_eq!(models[2].install_picked, b"{missing}");
        assert_eq!(models[2].feature, 0xFF);
    }

    #[test]
    fn checksum_counts_signed_bytes_outside_comments() {
        let a = parse(b"[A]\r\nk=v\r\n");
        let expect: i32 = b"Ak=v".iter().map(|&b| i32::from(b)).sum();
        assert_eq!(a.crc, expect);
        assert_eq!(parse(b"[A]\r\n; c\r\nk=v\r\n").crc, expect);
        assert_eq!(parse(b"[A]\r\n\xE9").crc, i32::from(b'A') - 23);
    }

    #[test]
    fn empty_install_section_terminates() {
        let inf = parse(b"[Manufacturer]\r\nV=M,NTamd64\r\n[M.NTamd64]\r\nA=,ID\\A\r\n");
        assert_eq!(inf.manufacturers[0].models[0].install_picked, b"{missing}");
    }

    proptest::proptest! {
        #[test]
        fn never_panics(data in proptest::collection::vec(proptest::num::u8::ANY, 0..1500)) {
            let _ = parse(&data);
        }

        #[test]
        fn never_panics_on_inf_like_text(
            data in proptest::collection::vec(
                proptest::sample::select(&b"[]=,;%\"\\\r\n\t abcNTamd64.0x1"[..]), 0..800)
        ) {
            let _ = parse(&data);
            let mut wide = vec![0xFF, 0xFE];
            for b in &data { wide.extend_from_slice(&[*b, 0]); }
            let _ = parse(&wide);
        }
    }
}
