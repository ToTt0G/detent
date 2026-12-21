// SPDX-License-Identifier: GPL-3.0-or-later
//
// Port of SDIO's index records and loader: `data_inffile_t`,
// `data_manufacturer_t`, `data_desc_t`, `data_HWID_t` (`indexing.h`),
// `vector_load`/`Txt`/`Hashtable::loaddata` (`common.h`, `common.cpp`),
// `Driverpack::loadindex` and the `Hwidmatch::getdrp_*` getters
// (`matcher.cpp`). Snappy Driver Installer Origin is Copyright (C) Glenn
// Delahoy and contributors, GPL-3.0-or-later.

//! SDIO's per-pack index: every INF, manufacturer, model line and hardware id
//! in one driver pack, as SDIO's indexer recorded it.
//!
//! The payload (after [`crate::sdw::decode`]) is six `loadable_vector`s, each
//! `i32 byte_len, i32 count, data`, in this order: INF files (132-byte
//! records), manufacturers (16), model lines ("descs", 24), hardware ids (12),
//! the text pool (bytes), and SDIO's hash table (`i32 size` then 16-byte
//! items). All numbers are little-endian; every string is a byte offset into
//! the text pool, NUL-terminated, in the ANSI code page of the machine that
//! built the index.
//!
//! Everything is validated once at load so that the accessors can't go out
//! of bounds. The hash table is checked for shape and then dropped: SDIO only
//! compares 32-bit hashes there (so two hardware ids with the same hash
//! match each other); we build an exact map from the hardware-id strings.

use std::collections::HashMap;

use crate::{error::IndexError, sdw};

/// Indexes into an INF record's `fields`/`cats` arrays (SDIO's anonymous
/// enum in `indexing.h`, in the same order as `table_version`).
#[allow(missing_docs, reason = "named after the INF [Version] keys")]
pub mod field {
    pub const CLASS_GUID: usize = 0;
    pub const CLASS: usize = 1;
    pub const PROVIDER: usize = 2;
    pub const CATALOG_FILE: usize = 3;
    pub const CATALOG_FILE_NT: usize = 4;
    pub const CATALOG_FILE_NTX86: usize = 5;
    pub const CATALOG_FILE_NTIA64: usize = 6;
    pub const CATALOG_FILE_NTAMD64: usize = 7;
    pub const DRIVER_VER: usize = 8;
    pub const DRIVER_PACKAGE_DISPLAY_NAME: usize = 9;
    pub const DRIVER_PACKAGE_TYPE: usize = 10;
    /// `NUM_VER_NAMES`
    pub const COUNT: usize = 11;
}

/// `DriverVer=` as SDIO stores it (`class Version`): date and version as
/// plain ints, `-1`/`-2` meaning "missing".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SdioVersion {
    /// Day.
    pub d: i32,
    /// Month.
    pub m: i32,
    /// Year (two-digit years already have 1900 added).
    pub y: i32,
    /// Version parts.
    pub v: [i32; 4],
}

impl SdioVersion {
    /// SDIO's `Version::setInvalid` state: no `DriverVer` seen.
    pub(crate) const INVALID: Self = Self {
        d: 0,
        m: 0,
        y: -1,
        v: [-1, 0, 0, 0],
    };

    /// Port of `cmpdate`: year, then month, then day (without
    /// `FLAG_FILTERSP`, which Detent never sets).
    #[must_use]
    pub fn cmp_date(&self, other: &Self) -> std::cmp::Ordering {
        (self.y, self.m, self.d).cmp(&(other.y, other.m, other.d))
    }

    /// The date as a [`DriverDate`](detent_core::version::DriverDate), if it is a real date.
    #[must_use]
    pub fn date(&self) -> Option<detent_core::version::DriverDate> {
        let y = u16::try_from(self.y).ok()?;
        let m = u8::try_from(self.m).ok()?;
        let d = u8::try_from(self.d).ok()?;
        detent_core::version::DriverDate::new(y, m, d).ok()
    }

    /// The version as a [`DriverVersion`](detent_core::version::DriverVersion), if every part fits.
    #[must_use]
    pub fn version(&self) -> Option<detent_core::version::DriverVersion> {
        let mut parts = [0u16; 4];
        for (p, v) in parts.iter_mut().zip(self.v) {
            *p = u16::try_from(v).ok()?;
        }
        Some(detent_core::version::DriverVersion(parts))
    }
}

/// One INF file (`data_inffile_t`, 132 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InfRec {
    pub(crate) infpath: u32,
    pub(crate) inffilename: u32,
    pub(crate) fields: [u32; field::COUNT],
    pub(crate) cats: [u32; field::COUNT],
    pub(crate) version: SdioVersion,
    pub(crate) infsize: i32,
    pub(crate) infcrc: i32,
}

/// One `[Manufacturer]` entry (`data_manufacturer_t`, 16 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManufRec {
    pub(crate) inffile_index: u32,
    pub(crate) manufacturer: u32,
    /// Text offset of an `i32` array of `sections_n` text offsets: the models
    /// section name, then each target-OS decoration.
    pub(crate) sections: u32,
    pub(crate) sections_n: i32,
}

/// One model line (`data_desc_t`, 24 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DescRec {
    pub(crate) manufacturer_index: u32,
    /// Which of the manufacturer's sections the line is in (0 = undecorated).
    pub(crate) sect_pos: i32,
    pub(crate) desc: u32,
    pub(crate) install: u32,
    pub(crate) install_picked: u32,
    pub(crate) feature: u32,
}

/// One hardware id on a model line (`data_HWID_t`, 12 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HwidRec {
    pub(crate) desc_index: u32,
    /// Position on the model line: 0 = the hardware id, >0 = compatible ids.
    pub(crate) inf_pos: i32,
    pub(crate) hwid: u32,
}

/// A loaded, validated SDIO index for one driver pack.
#[derive(Debug, Clone, Default)]
pub struct Index {
    pub(crate) infs: Vec<InfRec>,
    pub(crate) manufs: Vec<ManufRec>,
    pub(crate) descs: Vec<DescRec>,
    pub(crate) hwids: Vec<HwidRec>,
    pub(crate) text: Vec<u8>,
    /// Upper-case hardware id → positions in `hwids`, in index order.
    lookup: HashMap<Box<[u8]>, Vec<u32>>,
}

/// Most decorations one `[Manufacturer]` line can carry (`strs[64]` in
/// `indexinf_ansi`).
pub(crate) const MAX_SECTIONS: i32 = 64;
/// Largest position of a hardware id on its model line we accept. SDIO
/// scores it as `0x100 * pos`; far past any real INF, far below overflow.
pub(crate) const MAX_INF_POS: i32 = 0xFFFF;
/// Windows' longest device id (`MAX_DEVICE_ID_LEN`): longer index strings
/// can't match a device and are not looked up.
const MAX_DEVICE_ID_LEN: usize = detent_core::ids::MAX_DEVICE_ID_LEN;

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], IndexError> {
        let end = self.pos.checked_add(n).ok_or(IndexError::Truncated(what))?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or(IndexError::Truncated(what))?;
        self.pos = end;
        Ok(s)
    }

    fn i32(&mut self, what: &'static str) -> Result<i32, IndexError> {
        let b = self.take(4, what)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `vector_load`: `i32 used_bytes, i32 count, bytes`. SDIO treats a zero
    /// count as "count = used_bytes"; we accept that only when it is
    /// consistent (`used_bytes` a whole number of records).
    fn vector(&mut self, elem: usize, what: &'static str) -> Result<&'a [u8], IndexError> {
        let used = usize::try_from(self.i32(what)?).map_err(|_| IndexError::Corrupt(what))?;
        let count = usize::try_from(self.i32(what)?).map_err(|_| IndexError::Corrupt(what))?;
        if used % elem != 0 || (count != 0 && count.checked_mul(elem) != Some(used)) {
            return Err(IndexError::Corrupt(what));
        }
        self.take(used, what)
    }
}

fn words(rec: &[u8]) -> impl Iterator<Item = u32> + '_ {
    rec.as_chunks::<4>()
        .0
        .iter()
        .map(|&w| u32::from_le_bytes(w))
}

#[expect(
    clippy::cast_possible_wrap,
    reason = "C++ reinterprets the same bits as int"
)]
fn int(w: u32) -> i32 {
    w as i32
}

impl Index {
    /// Reads an SDW-wrapped index file.
    pub fn from_file_bytes(file: &[u8]) -> Result<Self, IndexError> {
        Self::from_payload(&sdw::decode(file)?)
    }

    /// Reads an already-inflated payload (port of `loadindex`'s six `loaddata` calls).
    pub fn from_payload(payload: &[u8]) -> Result<Self, IndexError> {
        let mut c = Cursor {
            buf: payload,
            pos: 0,
        };
        let infs = c
            .vector(132, "inf files")?
            .as_chunks::<132>()
            .0
            .iter()
            .map(|r| {
                let w: Vec<u32> = words(r).collect();
                let mut fields = [0; field::COUNT];
                let mut cats = [0; field::COUNT];
                fields.copy_from_slice(&w[2..13]);
                cats.copy_from_slice(&w[13..24]);
                InfRec {
                    infpath: w[0],
                    inffilename: w[1],
                    fields,
                    cats,
                    version: SdioVersion {
                        d: int(w[24]),
                        m: int(w[25]),
                        y: int(w[26]),
                        v: [int(w[27]), int(w[28]), int(w[29]), int(w[30])],
                    },
                    infsize: int(w[31]),
                    infcrc: int(w[32]),
                }
            })
            .collect();
        let manufs = c
            .vector(16, "manufacturers")?
            .as_chunks::<16>()
            .0
            .iter()
            .map(|r| {
                let w: Vec<u32> = words(r).collect();
                ManufRec {
                    inffile_index: w[0],
                    manufacturer: w[1],
                    sections: w[2],
                    sections_n: int(w[3]),
                }
            })
            .collect();
        let descs = c
            .vector(24, "model lines")?
            .as_chunks::<24>()
            .0
            .iter()
            .map(|r| {
                let w: Vec<u32> = words(r).collect();
                DescRec {
                    manufacturer_index: w[0],
                    sect_pos: int(w[1]),
                    desc: w[2],
                    install: w[3],
                    install_picked: w[4],
                    feature: w[5],
                }
            })
            .collect();
        let hwids = c
            .vector(12, "hardware ids")?
            .as_chunks::<12>()
            .0
            .iter()
            .map(|r| {
                let w: Vec<u32> = words(r).collect();
                HwidRec {
                    desc_index: w[0],
                    inf_pos: int(w[1]),
                    hwid: w[2],
                }
            })
            .collect();
        let text = c.vector(1, "text")?.to_vec();
        // Hashtable::loaddata: i32 size, then a vector of 16-byte items.
        let size = c.i32("hash table")?;
        if size < 0 {
            return Err(IndexError::Corrupt("hash table"));
        }
        c.vector(16, "hash table")?;
        if c.pos != payload.len() {
            return Err(IndexError::Corrupt("trailing data"));
        }
        let mut index = Self {
            infs,
            manufs,
            descs,
            hwids,
            text,
            lookup: HashMap::new(),
        };
        index.validate()?;
        index.build_lookup();
        Ok(index)
    }

    /// Checks every cross-reference once, so accessors can't fail later.
    fn validate(&self) -> Result<(), IndexError> {
        // A string starts at `off` if a NUL follows somewhere: one scan for
        // the last NUL, not one scan per offset (millions of records
        // pointing into one huge unterminated string would be quadratic).
        let last_nul = self.text.iter().rposition(|&b| b == 0);
        let s = |off: u32, what| {
            last_nul
                .filter(|&n| off as usize <= n)
                .map(drop)
                .ok_or(IndexError::Corrupt(what))
        };
        for inf in &self.infs {
            s(inf.infpath, "inf path")?;
            s(inf.inffilename, "inf name")?;
            for &f in inf.fields.iter().chain(&inf.cats) {
                if f != 0 {
                    s(f, "inf field")?;
                }
            }
        }
        for m in &self.manufs {
            if m.inffile_index as usize >= self.infs.len() {
                return Err(IndexError::Corrupt("manufacturer → inf"));
            }
            s(m.manufacturer, "manufacturer name")?;
            if !(0..=MAX_SECTIONS).contains(&m.sections_n) {
                return Err(IndexError::Corrupt("section count"));
            }
            for i in 0..m.sections_n.unsigned_abs() {
                let off = self
                    .section_offset(m, i)
                    .ok_or(IndexError::Corrupt("section list"))?;
                s(off, "section name")?;
            }
        }
        for d in &self.descs {
            let m = self
                .manufs
                .get(d.manufacturer_index as usize)
                .ok_or(IndexError::Corrupt("model → manufacturer"))?;
            if d.sect_pos < 0 || d.sect_pos >= m.sections_n {
                return Err(IndexError::Corrupt("model section"));
            }
            s(d.desc, "model description")?;
            s(d.install, "install section")?;
            s(d.install_picked, "install section")?;
        }
        for h in &self.hwids {
            if h.desc_index as usize >= self.descs.len() {
                return Err(IndexError::Corrupt("hardware id → model"));
            }
            s(h.hwid, "hardware id")?;
            // A position on the model line; SDIO scores it as `0x100 * pos`.
            if !(0..=MAX_INF_POS).contains(&h.inf_pos) {
                return Err(IndexError::Corrupt("hardware id position"));
            }
        }
        Ok(())
    }

    fn build_lookup(&mut self) {
        let mut lookup: HashMap<Box<[u8]>, Vec<u32>> = HashMap::new();
        for (i, h) in self.hwids.iter().enumerate() {
            // Look no further than a device id can be long: a longer one
            // can't match any device, and reading every record's string to
            // its end could be quadratic.
            let rest = self.text.get(h.hwid as usize..).unwrap_or_default();
            let Some(len) = rest
                .iter()
                .take(MAX_DEVICE_ID_LEN + 1)
                .position(|&b| b == 0)
            else {
                continue;
            };
            let key = rest[..len].to_ascii_uppercase().into_boxed_slice();
            // `validate` capped the counts at what fits in the file, far below u32::MAX.
            lookup
                .entry(key)
                .or_default()
                .push(u32::try_from(i).unwrap_or(u32::MAX));
        }
        self.lookup = lookup;
    }

    pub(crate) fn section_offset(&self, m: &ManufRec, i: u32) -> Option<u32> {
        let at = (m.sections as usize).checked_add(i as usize * 4)?;
        let b = self.text.get(at..at + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// The NUL-terminated string at `off` (`Txt::get`). Empty if invalid,
    /// which `validate` rules out for every offset stored in the index.
    pub(crate) fn str_at(&self, off: u32) -> &[u8] {
        let rest = self.text.get(off as usize..).unwrap_or_default();
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        &rest[..end]
    }

    /// Positions in the hardware-id table whose id equals `hwid`
    /// (case-insensitive, like SDIO, which upper-cases both sides).
    pub(crate) fn find(&self, hwid: &[u8]) -> &[u32] {
        self.lookup
            .get(hwid.to_ascii_uppercase().as_slice())
            .map_or(&[], Vec::as_slice)
    }

    /// Number of hardware-id entries (`Driverpack::getSize`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.hwids.len()
    }

    /// Whether the index lists no hardware ids.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hwids.is_empty()
    }

    /// One entry, by hardware-id position.
    #[must_use]
    pub fn entry(&self, hwid_index: u32) -> Option<Entry<'_>> {
        let h = self.hwids.get(hwid_index as usize)?;
        // `validate` guarantees the chain resolves.
        let d = self.descs.get(h.desc_index as usize)?;
        let m = self.manufs.get(d.manufacturer_index as usize)?;
        let inf = self.infs.get(m.inffile_index as usize)?;
        Some(Entry {
            index: self,
            hwid_index,
            h,
            d,
            m,
            inf,
        })
    }
}

/// One hardware-id entry with its model line, manufacturer and INF resolved:
/// the `Hwidmatch::getdrp_*` getters.
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    index: &'a Index,
    hwid_index: u32,
    h: &'a HwidRec,
    d: &'a DescRec,
    m: &'a ManufRec,
    inf: &'a InfRec,
}

impl<'a> Entry<'a> {
    /// Position in the pack's hardware-id table.
    #[must_use]
    pub fn hwid_index(&self) -> u32 {
        self.hwid_index
    }

    /// `getdrp_drvHWID`: the hardware id, upper case.
    #[must_use]
    pub fn hwid(&self) -> &'a [u8] {
        self.index.str_at(self.h.hwid)
    }

    /// `getdrp_drvinfpos`: 0 for the model's hardware id, >0 for its compatible ids.
    #[must_use]
    pub fn inf_pos(&self) -> i32 {
        self.h.inf_pos
    }

    /// `getdrp_infpath`: the INF's folder inside the pack, with a trailing backslash.
    #[must_use]
    pub fn inf_path(&self) -> &'a [u8] {
        self.index.str_at(self.inf.infpath)
    }

    /// `getdrp_infname`: the INF's file name.
    #[must_use]
    pub fn inf_name(&self) -> &'a [u8] {
        self.index.str_at(self.inf.inffilename)
    }

    /// `getdrp_drvfield`: a `[Version]` value, empty if absent.
    #[must_use]
    pub fn field(&self, n: usize) -> &'a [u8] {
        match self.inf.fields.get(n) {
            Some(&off) if off != 0 => self.index.str_at(off),
            _ => b"",
        }
    }

    /// `getdrp_drvcat`: the OS attributes of the catalog named by `[Version]`
    /// field `n`, empty if absent.
    #[must_use]
    pub fn cat(&self, n: usize) -> &'a [u8] {
        match self.inf.cats.get(n) {
            Some(&off) if off != 0 => self.index.str_at(off),
            _ => b"",
        }
    }

    /// `getdrp_drvversion`
    #[must_use]
    pub fn version(&self) -> &'a SdioVersion {
        &self.inf.version
    }

    /// `getdrp_infcrc`: SDIO's checksum of the INF text.
    #[must_use]
    pub fn inf_crc(&self) -> i32 {
        self.inf.infcrc
    }

    /// `getdrp_drvmanufacturer`
    #[must_use]
    pub fn manufacturer(&self) -> &'a [u8] {
        self.index.str_at(self.m.manufacturer)
    }

    /// Number of sections (undecorated + decorations) of the manufacturer.
    #[must_use]
    pub fn section_count(&self) -> u32 {
        self.m.sections_n.unsigned_abs()
    }

    /// `Driverpack::getdrp_drvsectionAtPos`: `models` for 0,
    /// `models.<decoration>` otherwise. Lower case.
    #[must_use]
    pub fn section_at(&self, pos: u32) -> Vec<u8> {
        let name = |i| {
            self.index
                .section_offset(self.m, i)
                .map_or(&b""[..], |off| self.index.str_at(off))
        };
        let mut s = name(0).to_vec();
        if pos != 0 {
            s.push(b'.');
            s.extend_from_slice(name(pos));
        }
        s
    }

    /// `getdrp_drvsection`: the section this model line is in.
    #[must_use]
    pub fn section(&self) -> Vec<u8> {
        self.section_at(self.d.sect_pos.unsigned_abs())
    }

    /// `getdrp_drvdesc`: the device description.
    #[must_use]
    pub fn desc(&self) -> &'a [u8] {
        self.index.str_at(self.d.desc)
    }

    /// `getdrp_drvinstall`: the install section as written.
    #[must_use]
    pub fn install(&self) -> &'a [u8] {
        self.index.str_at(self.d.install)
    }

    /// `getdrp_drvinstallPicked`: the install section SDIO resolved.
    #[must_use]
    pub fn install_picked(&self) -> &'a [u8] {
        self.index.str_at(self.d.install_picked)
    }

    /// The raw `FeatureScore` of the install section (`0xFF` = none).
    #[must_use]
    pub fn raw_feature(&self) -> u32 {
        self.d.feature
    }
}

#[cfg(test)]
pub(crate) mod builder {
    //! Serializes an index payload, the inverse of `from_payload`, for tests
    //! (port of `saveindex`'s `savedata` calls).

    use super::*;

    #[derive(Default)]
    pub(crate) struct Builder {
        pub(crate) infs: Vec<InfRec>,
        pub(crate) manufs: Vec<ManufRec>,
        pub(crate) descs: Vec<DescRec>,
        pub(crate) hwids: Vec<HwidRec>,
        pub(crate) text: Vec<u8>,
    }

    impl Builder {
        pub(crate) fn new() -> Self {
            // `Txt::Txt` starts with two NULs so offset 0 is the empty string.
            Self {
                text: vec![0, 0],
                ..Self::default()
            }
        }

        pub(crate) fn str(&mut self, s: &[u8]) -> u32 {
            let off = u32::try_from(self.text.len()).expect("small");
            self.text.extend_from_slice(s);
            self.text.push(0);
            off
        }

        pub(crate) fn ints(&mut self, v: &[u32]) -> u32 {
            let off = u32::try_from(self.text.len()).expect("small");
            for x in v {
                self.text.extend_from_slice(&x.to_le_bytes());
            }
            off
        }

        /// Appends one parsed INF the way `Driverpack::genindex` /
        /// `indexinf` store it; `cats` are the OSAttr values of its catalogs.
        pub(crate) fn add_inf(
            &mut self,
            path: &[u8],
            name: &[u8],
            inf: &crate::inf::InfIndex,
            cats: &[Option<Vec<u8>>; field::COUNT],
        ) {
            let mut opt = |v: &Option<Vec<u8>>| v.as_deref().map_or(0, |v| self.str(v));
            let fields = std::array::from_fn(|n| opt(&inf.fields[n]));
            let cats = std::array::from_fn(|n| opt(&cats[n]));
            let inf_index = u32::try_from(self.infs.len()).expect("small");
            let infpath = self.str(path);
            let inffilename = self.str(name);
            self.infs.push(InfRec {
                infpath,
                inffilename,
                fields,
                cats,
                version: inf.version,
                infsize: inf.size,
                infcrc: inf.crc,
            });
            for m in &inf.manufacturers {
                let manufacturer = self.str(&m.name);
                let names: Vec<u32> = m.sections.iter().map(|s| self.str(s)).collect();
                let sections = self.ints(&names);
                let manufacturer_index = u32::try_from(self.manufs.len()).expect("small");
                self.manufs.push(ManufRec {
                    inffile_index: inf_index,
                    manufacturer,
                    sections,
                    sections_n: i32::try_from(names.len()).expect("small"),
                });
                for model in &m.models {
                    let desc_index = u32::try_from(self.descs.len()).expect("small");
                    let rec = DescRec {
                        manufacturer_index,
                        sect_pos: i32::try_from(model.sect_pos).expect("small"),
                        desc: self.str(&model.desc),
                        install: self.str(&model.install),
                        install_picked: self.str(&model.install_picked),
                        feature: model.feature,
                    };
                    self.descs.push(rec);
                    for (pos, id) in model.hwids.iter().enumerate() {
                        let hwid = self.str(id);
                        self.hwids.push(HwidRec {
                            desc_index,
                            inf_pos: i32::try_from(pos).expect("small"),
                            hwid,
                        });
                    }
                }
            }
        }

        pub(crate) fn payload(&self) -> Vec<u8> {
            fn vec(out: &mut Vec<u8>, elem: usize, data: &[u8]) {
                let n = data.len();
                out.extend_from_slice(&i32::try_from(n).expect("small").to_le_bytes());
                out.extend_from_slice(&i32::try_from(n / elem).expect("small").to_le_bytes());
                out.extend_from_slice(data);
            }
            fn w(out: &mut Vec<u8>, x: u32) {
                out.extend_from_slice(&x.to_le_bytes());
            }
            #[expect(clippy::cast_sign_loss, reason = "same bits as C++")]
            fn i(out: &mut Vec<u8>, x: i32) {
                w(out, x as u32);
            }
            let mut out = Vec::new();
            let mut b = Vec::new();
            for r in &self.infs {
                w(&mut b, r.infpath);
                w(&mut b, r.inffilename);
                r.fields.iter().chain(&r.cats).for_each(|&x| w(&mut b, x));
                let v = r.version;
                [
                    v.d, v.m, v.y, v.v[0], v.v[1], v.v[2], v.v[3], r.infsize, r.infcrc,
                ]
                .into_iter()
                .for_each(|x| i(&mut b, x));
            }
            vec(&mut out, 132, &b);
            b.clear();
            for r in &self.manufs {
                w(&mut b, r.inffile_index);
                w(&mut b, r.manufacturer);
                w(&mut b, r.sections);
                i(&mut b, r.sections_n);
            }
            vec(&mut out, 16, &b);
            b.clear();
            for r in &self.descs {
                w(&mut b, r.manufacturer_index);
                i(&mut b, r.sect_pos);
                [r.desc, r.install, r.install_picked, r.feature]
                    .into_iter()
                    .for_each(|x| w(&mut b, x));
            }
            vec(&mut out, 24, &b);
            b.clear();
            for r in &self.hwids {
                w(&mut b, r.desc_index);
                i(&mut b, r.inf_pos);
                w(&mut b, r.hwid);
            }
            vec(&mut out, 12, &b);
            vec(&mut out, 1, &self.text);
            // An empty hash table of size 1 (`Hashtable::reset(0)`).
            i(&mut out, 1);
            vec(&mut out, 16, &[0; 16]);
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{builder::Builder, *};

    fn sample() -> Builder {
        let mut b = Builder::new();
        let path = b.str(b"realtek\\x64\\");
        let name = b.str(b"rts.inf");
        let prov = b.str(b"Realtek");
        let mut fields = [0; field::COUNT];
        fields[field::PROVIDER] = prov;
        b.infs.push(InfRec {
            infpath: path,
            inffilename: name,
            fields,
            cats: [0; field::COUNT],
            version: SdioVersion {
                d: 5,
                m: 3,
                y: 2024,
                v: [10, 0, 22000, 1],
            },
            infsize: 100,
            infcrc: 42,
        });
        let models = b.str(b"realtek");
        let deco = b.str(b"ntamd64.10.0");
        let sections = b.ints(&[models, deco]);
        let mname = b.str(b"%Realtek%");
        b.manufs.push(ManufRec {
            inffile_index: 0,
            manufacturer: mname,
            sections,
            sections_n: 2,
        });
        let desc = b.str(b"Card Reader");
        let inst = b.str(b"RTS_Inst");
        let picked = b.str(b"rts_inst.nt");
        b.descs.push(DescRec {
            manufacturer_index: 0,
            sect_pos: 1,
            desc,
            install: inst,
            install_picked: picked,
            feature: 0xFF,
        });
        for (pos, id) in [&b"PCI\\VEN_10EC&DEV_5227"[..], b"PCI\\CC_FF00"]
            .into_iter()
            .enumerate()
        {
            let hwid = b.str(id);
            b.hwids.push(HwidRec {
                desc_index: 0,
                inf_pos: i32::try_from(pos).expect("small"),
                hwid,
            });
        }
        b
    }

    #[test]
    fn loads_and_resolves() {
        let idx = Index::from_payload(&sample().payload()).unwrap();
        assert_eq!(idx.len(), 2);
        let hits = idx.find(b"pci\\ven_10ec&dev_5227");
        assert_eq!(hits, &[0]);
        let e = idx.entry(hits[0]).unwrap();
        assert_eq!(e.inf_path(), b"realtek\\x64\\");
        assert_eq!(e.inf_name(), b"rts.inf");
        assert_eq!(e.field(field::PROVIDER), b"Realtek");
        assert_eq!(e.field(field::CLASS), b"");
        assert_eq!(e.section(), b"realtek.ntamd64.10.0");
        assert_eq!(e.section_at(0), b"realtek");
        assert_eq!(e.desc(), b"Card Reader");
        assert_eq!(e.inf_pos(), 0);
        assert_eq!(idx.entry(1).unwrap().inf_pos(), 1);
        assert_eq!(e.version().version().unwrap().to_string(), "10.0.22000.1");
        assert!(idx.entry(2).is_none());
        assert!(idx.find(b"PCI\\VEN_8086").is_empty());
    }

    #[test]
    fn rejects_dangling_references() {
        let mut b = sample();
        b.hwids[0].desc_index = 9;
        assert!(Index::from_payload(&b.payload()).is_err());
        let mut b = sample();
        b.descs[0].sect_pos = 2;
        assert!(Index::from_payload(&b.payload()).is_err());
        let mut b = sample();
        b.manufs[0].sections = 1_000_000;
        assert!(Index::from_payload(&b.payload()).is_err());
        let mut b = sample();
        b.infs[0].fields[field::CLASS] = 1_000_000;
        assert!(Index::from_payload(&b.payload()).is_err());
        let mut p = sample().payload();
        p.push(0);
        assert_eq!(
            Index::from_payload(&p).unwrap_err(),
            IndexError::Corrupt("trailing data")
        );
        // Unterminated text pool.
        let mut b = sample();
        b.text.push(b'x');
        let p = b.payload();
        assert!(
            Index::from_payload(&p).is_ok(),
            "trailing junk after the last string is fine"
        );
        // A hardware-id position SDIO's score would overflow on.
        let mut b = sample();
        b.hwids[0].inf_pos = i32::MAX;
        assert_eq!(
            Index::from_payload(&b.payload()).unwrap_err(),
            IndexError::Corrupt("hardware id position")
        );
    }

    proptest::proptest! {
        #[test]
        fn never_panics_on_garbage(data in proptest::collection::vec(proptest::num::u8::ANY, 0..2048)) {
            let _ = Index::from_payload(&data);
            let _ = Index::from_file_bytes(&data);
        }

        #[test]
        fn never_panics_on_mutations(pos in 0usize..4096, byte in proptest::num::u8::ANY) {
            let mut p = sample().payload();
            let n = p.len();
            p[pos % n] = byte;
            if let Ok(idx) = Index::from_payload(&p) {
                for i in 0..u32::try_from(idx.len()).unwrap_or(0) {
                    let e = idx.entry(i).unwrap();
                    let _ = (e.section(), e.desc(), e.inf_path(), e.version().date());
                }
            }
        }
    }
}
