//! The `SDIO_Update` torrent as a catalog: which packs and indexes the
//! current SDIO release has, where each sits in the torrent, and how that
//! changed since the last release.
//!
//! The torrent is parsed with librqbit's own metainfo parser, so file
//! indexes here are exactly the ones librqbit selects by (BEP-47 pad files
//! included). Only two kinds of files are used:
//!
//! - `drivers/DP_<Class>[_<Sub>]_<YYMMN>.7z`: packs. A pack's **family** is
//!   its name before the first `_<digit>` (SDIO's own rule, `getnewver`),
//!   and its **version** is the digits after it. A changed pack gets a new
//!   version and therefore a new file name.
//! - `indexes/SDIO/<pack stem>.bin`: each pack's index.
//!
//! Everything else in the torrent (the SDIO app, docs, themes) is ignored.
//! The torrent is untrusted: names must be plain (`[A-Za-z0-9._-]`, no
//! folders beyond the two above), sizes and counts are capped, and every
//! pack must start on a piece boundary (the hybrid layout pads each file),
//! which is what lets one pack or one index be fetched and verified alone.

use std::collections::{BTreeMap, BTreeSet};

use librqbit_core::torrent_metainfo::torrent_from_bytes;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};

use crate::source::SourceError;

/// The torrent's name.
pub const TORRENT_NAME: &str = "SDIO_Update";
/// Largest `.torrent` accepted (the real one is about 3.6 MB).
pub const MAX_TORRENT_BYTES: u64 = 32 * 1024 * 1024;
/// Most files (pads included) in the torrent (the real one has 824).
const MAX_FILES: usize = 20_000;
/// Largest pack (the largest real one is 3.5 GB).
pub const MAX_PACK_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Largest index (the largest real one is 1.3 MB).
pub const MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;
/// Piece sizes accepted (the real one uses 1 MiB).
const PIECE_LENGTHS: std::ops::RangeInclusive<u32> = 16 * 1024..=64 * 1024 * 1024;

fn bad(msg: impl Into<String>) -> SourceError {
    SourceError::BadData(msg.into())
}

/// Where one file sits in the torrent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorrentFile {
    /// Index in the torrent's file list (pad files counted), as librqbit
    /// selects files.
    pub file_index: usize,
    /// Byte offset in the torrent's concatenated data.
    pub offset: u64,
    /// Length.
    pub len: u64,
    /// First piece.
    pub first_piece: u32,
    /// One past the last piece.
    pub end_piece: u32,
}

/// One pack in the torrent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogPack {
    /// File name, e.g. `DP_Net_SDIO01_26123.7z`.
    pub name: String,
    /// Family, e.g. `DP_Net_SDIO01`.
    pub family: String,
    /// Version, e.g. `26123`.
    pub version: u32,
    /// Where it is.
    pub file: TorrentFile,
    /// Its index, if the torrent has one.
    pub index: Option<TorrentFile>,
}

impl CatalogPack {
    /// The pack's index file name (`DP_Net_SDIO01_26123.bin`).
    #[must_use]
    pub fn index_name(&self) -> String {
        detent_sdio::collection::index_file_name(&self.name, "")
    }

    /// Path of the pack below the torrent's root folder.
    #[must_use]
    pub fn torrent_path(&self) -> String {
        format!("drivers/{}", self.name)
    }

    /// Path of its index below the torrent's root folder.
    #[must_use]
    pub fn index_torrent_path(&self) -> String {
        format!("indexes/SDIO/{}", self.index_name())
    }
}

/// The packs of one `SDIO_Update` release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    /// Lowercase hex v1 info hash.
    pub info_hash: String,
    /// Piece length.
    pub piece_length: u32,
    /// Packs, by file name.
    pub packs: BTreeMap<String, CatalogPack>,
    /// v1 piece hashes, concatenated (20 bytes each), as hex.
    #[serde(with = "hex_bytes")]
    pub pieces: Vec<u8>,
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// `(family, version)` of a pack file name, by SDIO's rule: the family is
/// the name before the first `_` that is followed by a digit, the version
/// is that run of digits, and `.7z` must follow it.
#[must_use]
pub fn family_and_version(name: &str) -> Option<(&str, u32)> {
    let stem = name.strip_suffix(".7z")?;
    let b = stem.as_bytes();
    let at = (0..b.len().saturating_sub(1)).find(|&i| b[i] == b'_' && b[i + 1].is_ascii_digit())?;
    let digits = &stem[at + 1..];
    if at == 0 || digits.len() > 9 || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((&stem[..at], digits.parse().ok()?))
}

/// Whether `name` is a file name we accept from the torrent:
/// `[A-Za-z0-9._-]`, at most 100 bytes, not starting with `.`.
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl Catalog {
    /// Parses and checks `SDIO_Update.torrent`.
    pub fn parse(torrent: &[u8]) -> Result<Self, SourceError> {
        if torrent.len() as u64 > MAX_TORRENT_BYTES {
            return Err(bad("the torrent file is too large"));
        }
        let meta = torrent_from_bytes(torrent).map_err(|e| bad(format!("torrent: {e}")))?;
        let info_hash = meta.info_hash.as_string();
        let info = meta
            .info
            .data
            .validate()
            .map_err(|e| bad(format!("torrent: {e:#}")))?;
        if info.name().as_deref() != Some(TORRENT_NAME) {
            return Err(bad(format!("the torrent is not called {TORRENT_NAME}")));
        }
        let piece_length = info.info().piece_length;
        if !PIECE_LENGTHS.contains(&piece_length) {
            return Err(bad(format!("unexpected piece length {piece_length}")));
        }
        let pieces = info.info().pieces.as_ref().to_vec();
        let mut packs = BTreeMap::new();
        let mut indexes: BTreeMap<String, TorrentFile> = BTreeMap::new();
        for (file_index, f) in info.iter_file_details_ext().enumerate() {
            if file_index >= MAX_FILES {
                return Err(bad("the torrent lists too many files"));
            }
            if f.details.attrs().padding {
                continue;
            }
            let parts = f.details.filename.to_vec();
            let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
            let file = TorrentFile {
                file_index,
                offset: f.offset,
                len: f.details.len,
                first_piece: f.pieces.start,
                end_piece: f.pieces.end,
            };
            match parts.as_slice() {
                ["drivers", name] if name.ends_with(".7z") => {
                    let Some((family, version)) = family_and_version(name) else {
                        tracing::warn!(name, "SDIO: pack name without a version; ignored");
                        continue;
                    };
                    if !plain_name(name) || detent_sdio::extract::is_dos_device(family) {
                        return Err(bad(format!("unusable pack name {name:?}")));
                    }
                    check_file(&file, piece_length, MAX_PACK_BYTES, name)?;
                    let pack = CatalogPack {
                        name: (*name).to_owned(),
                        family: family.to_owned(),
                        version,
                        file,
                        index: None,
                    };
                    if packs.insert(pack.name.clone(), pack).is_some() {
                        return Err(bad(format!("{name} is listed twice")));
                    }
                }
                ["indexes", "SDIO", name] if name.ends_with(".bin") => {
                    if !plain_name(name) {
                        return Err(bad(format!("unusable index name {name:?}")));
                    }
                    check_file(&file, piece_length, MAX_INDEX_BYTES, name)?;
                    indexes.insert((*name).to_owned(), file);
                }
                _ => {}
            }
        }
        if packs.is_empty() {
            return Err(bad("the torrent lists no driver packs"));
        }
        let mut families = BTreeSet::new();
        for pack in packs.values_mut() {
            if !families.insert(pack.family.to_ascii_lowercase()) {
                return Err(bad(format!(
                    "two packs of family {} in one release",
                    pack.family
                )));
            }
            pack.index = indexes.remove(&pack.index_name());
        }
        let catalog = Self {
            info_hash,
            piece_length,
            packs,
            pieces,
        };
        // Every file's pieces must have hashes.
        let n = catalog.pieces.len() / 20;
        for p in catalog.packs.values() {
            for f in std::iter::once(&p.file).chain(&p.index) {
                if f.end_piece as usize > n {
                    return Err(bad(format!("{} lies past the last piece hash", p.name)));
                }
            }
        }
        Ok(catalog)
    }

    /// The v1 hash of `piece`.
    #[must_use]
    pub fn piece_hash(&self, piece: u32) -> Option<&[u8]> {
        let at = piece as usize * 20;
        self.pieces.get(at..at + 20)
    }

    /// Checks one piece of `file`: `data` is the file's bytes from the
    /// piece's start (the last piece may be short; the rest of it is the
    /// pad file's zero bytes).
    pub fn verify_piece(
        &self,
        file: &TorrentFile,
        piece: u32,
        data: &[u8],
    ) -> Result<(), SourceError> {
        let plen = u64::from(self.piece_length);
        let start = u64::from(piece) * plen;
        let file_end = file.offset + file.len;
        if piece < file.first_piece || piece >= file.end_piece || start < file.offset {
            return Err(bad("piece outside the file"));
        }
        let expected_len = (file_end - start).min(plen);
        if data.len() as u64 != expected_len {
            return Err(bad("piece length mismatch"));
        }
        let mut h = Sha1::new();
        h.update(data);
        // Pad to the piece boundary. A file that ends the torrent has no
        // pad: its last piece is short and hashed as it is.
        if expected_len < plen && piece + 1 < self.piece_count() {
            let zeros = [0u8; 64 * 1024];
            let mut left = plen - expected_len;
            while left > 0 {
                let n = left.min(zeros.len() as u64);
                h.update(&zeros[..usize::try_from(n).unwrap_or(zeros.len())]);
                left -= n;
            }
        }
        let got: [u8; 20] = h.finalize().into();
        if self.piece_hash(piece) == Some(&got[..]) {
            Ok(())
        } else {
            Err(SourceError::Hash(format!("piece {piece}")))
        }
    }

    /// Checks a whole file held in memory.
    pub fn verify_file(&self, file: &TorrentFile, data: &[u8]) -> Result<(), SourceError> {
        if data.len() as u64 != file.len {
            return Err(bad("file length mismatch"));
        }
        let plen = self.piece_length as usize;
        for (i, chunk) in data.chunks(plen).enumerate() {
            let piece = file.first_piece + u32::try_from(i).map_err(|_| bad("too many pieces"))?;
            self.verify_piece(file, piece, chunk)?;
        }
        Ok(())
    }

    fn piece_count(&self) -> u32 {
        u32::try_from(self.pieces.len() / 20).unwrap_or(u32::MAX)
    }

    /// The pack in `family`, if this release has one.
    #[must_use]
    pub fn family(&self, family: &str) -> Option<&CatalogPack> {
        self.packs
            .values()
            .find(|p| p.family.eq_ignore_ascii_case(family))
    }
}

/// Files must start on a piece boundary (so pieces never mix files) and
/// stay under a size cap.
fn check_file(f: &TorrentFile, plen: u32, max: u64, name: &str) -> Result<(), SourceError> {
    if f.len > max {
        return Err(bad(format!("{name} is too large")));
    }
    if f.len == 0 {
        return Err(bad(format!("{name} is empty")));
    }
    if !f.offset.is_multiple_of(u64::from(plen)) {
        return Err(bad(format!("{name} does not start on a piece boundary")));
    }
    Ok(())
}

/// How one release's packs differ from the previous one's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogDiff {
    /// Same file name in both: unchanged.
    pub unchanged: Vec<String>,
    /// `(old, new)` file names of a family whose version changed. The old
    /// pack's offers are gone.
    pub updated: Vec<(String, String)>,
    /// New families.
    pub added: Vec<String>,
    /// File names of families no longer in the torrent: their offers are
    /// withdrawn.
    pub removed: Vec<String>,
}

impl CatalogDiff {
    /// Compares two releases. With no previous release, every pack is added.
    #[must_use]
    pub fn between(old: Option<&Catalog>, new: &Catalog) -> Self {
        let mut d = Self::default();
        for p in new.packs.values() {
            match old.and_then(|o| o.family(&p.family)) {
                Some(o) if o.name == p.name => d.unchanged.push(p.name.clone()),
                Some(o) => d.updated.push((o.name.clone(), p.name.clone())),
                None => d.added.push(p.name.clone()),
            }
        }
        if let Some(old) = old {
            d.removed = old
                .packs
                .values()
                .filter(|p| new.family(&p.family).is_none())
                .map(|p| p.name.clone())
                .collect();
        }
        d
    }

    /// Packs of the old release that are not in the new one.
    pub fn gone(&self) -> impl Iterator<Item = &str> {
        self.updated
            .iter()
            .map(|(o, _)| o.as_str())
            .chain(self.removed.iter().map(String::as_str))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal bencode writer, for building test torrents.
    pub(crate) enum B {
        I(i64),
        S(Vec<u8>),
        L(Vec<B>),
        D(Vec<(&'static str, B)>),
    }

    impl B {
        pub(crate) fn s(v: &str) -> Self {
            Self::S(v.as_bytes().to_vec())
        }

        pub(crate) fn encode(&self, out: &mut Vec<u8>) {
            match self {
                Self::I(i) => out.extend_from_slice(format!("i{i}e").as_bytes()),
                Self::S(s) => {
                    out.extend_from_slice(format!("{}:", s.len()).as_bytes());
                    out.extend_from_slice(s);
                }
                Self::L(l) => {
                    out.push(b'l');
                    l.iter().for_each(|b| b.encode(out));
                    out.push(b'e');
                }
                Self::D(d) => {
                    let mut d: Vec<_> = d.iter().collect();
                    d.sort_by_key(|(k, _)| *k);
                    out.push(b'd');
                    for (k, v) in d {
                        Self::s(k).encode(out);
                        v.encode(out);
                    }
                    out.push(b'e');
                }
            }
        }
    }

    /// Piece length of test torrents.
    pub(crate) const PLEN: usize = 16 * 1024;

    /// A torrent named `name` holding `files` (path, bytes), each followed
    /// by a BEP-47 pad file up to the next piece boundary, like SDIO's
    /// hybrid torrent. Returns the torrent's bytes.
    pub(crate) fn make_torrent(name: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut data = Vec::new();
        let mut list = Vec::new();
        for (i, (path, bytes)) in files.iter().enumerate() {
            data.extend_from_slice(bytes);
            list.push(B::D(vec![
                ("length", B::I(i64::try_from(bytes.len()).unwrap())),
                ("path", B::L(path.split('/').map(B::s).collect())),
            ]));
            let pad = (PLEN - bytes.len() % PLEN) % PLEN;
            if pad > 0 && i + 1 < files.len() {
                data.resize(data.len() + pad, 0);
                list.push(B::D(vec![
                    ("attr", B::s("p")),
                    ("length", B::I(i64::try_from(pad).unwrap())),
                    ("path", B::L(vec![B::s(".pad"), B::s(&pad.to_string())])),
                ]));
            }
        }
        let mut pieces = Vec::new();
        for chunk in data.chunks(PLEN) {
            pieces.extend_from_slice(&Sha1::digest(chunk));
        }
        let t = B::D(vec![
            ("announce", B::s("udp://tracker.invalid:1337")),
            (
                "info",
                B::D(vec![
                    ("files", B::L(list)),
                    ("name", B::s(name)),
                    ("piece length", B::I(i64::try_from(PLEN).unwrap())),
                    ("pieces", B::S(pieces)),
                ]),
            ),
        ]);
        let mut out = Vec::new();
        t.encode(&mut out);
        out
    }

    pub(crate) fn blob(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i % 251).unwrap() ^ seed)
            .collect()
    }

    #[test]
    fn families_and_versions() {
        assert_eq!(
            family_and_version("DP_Net_SDIO01_26123.7z"),
            Some(("DP_Net_SDIO01", 26123))
        );
        assert_eq!(
            family_and_version("DP_Video_nVIDIA_DCH5x_26081.7z"),
            Some(("DP_Video_nVIDIA_DCH5x", 26081))
        );
        assert_eq!(
            family_and_version("DP_LAN_Realtek-XP_26040.7z"),
            Some(("DP_LAN_Realtek-XP", 26040))
        );
        assert_eq!(
            family_and_version("DP_SDIO01_26123.7z"),
            Some(("DP_SDIO01", 26123))
        );
        for bad in [
            "DP_Net.7z",
            "DP_Net_26123x.7z",
            "DP_Net_26123.zip",
            "_26123.7z",
            "DP_1_2.7z",
            "DP_X_1234567890.7z",
        ] {
            assert_eq!(family_and_version(bad), None, "{bad}");
        }
    }

    fn sample() -> (Vec<u8>, Vec<Vec<u8>>) {
        let files = vec![
            blob(3 * PLEN + 100, 1),
            blob(500, 2),
            blob(PLEN, 3),
            blob(700, 4),
            blob(10, 5),
        ];
        let t = make_torrent(
            TORRENT_NAME,
            &[
                ("drivers/DP_Net_SDIO01_26123.7z", &files[0]),
                ("indexes/SDIO/DP_Net_SDIO01_26123.bin", &files[1]),
                ("drivers/DP_Chipset_26111.7z", &files[2]),
                ("indexes/SDIO/DP_Chipset_26111.bin", &files[3]),
                ("SDIO_R891.exe", &files[4]),
            ],
        );
        (t, files)
    }

    #[test]
    fn parses_a_hybrid_layout_torrent() {
        let (t, files) = sample();
        let c = Catalog::parse(&t).unwrap();
        assert_eq!(c.info_hash.len(), 40);
        assert_eq!(c.packs.len(), 2);
        let net = &c.packs["DP_Net_SDIO01_26123.7z"];
        assert_eq!((net.family.as_str(), net.version), ("DP_Net_SDIO01", 26123));
        // File 1 is the pad after the pack.
        assert_eq!(net.file.file_index, 0);
        assert_eq!(net.index.as_ref().unwrap().file_index, 2);
        assert_eq!((net.file.first_piece, net.file.end_piece), (0, 4));
        let chipset = &c.packs["DP_Chipset_26111.7z"];
        // No pad after a pack that fills its last piece exactly.
        assert_eq!(chipset.file.file_index, 4);
        assert_eq!(chipset.index.as_ref().unwrap().file_index, 5);
        c.verify_file(&net.file, &files[0]).unwrap();
        c.verify_file(net.index.as_ref().unwrap(), &files[1])
            .unwrap();
        c.verify_file(&chipset.file, &files[2]).unwrap();
        let mut corrupt = files[0].clone();
        corrupt[PLEN + 5] ^= 1;
        assert!(matches!(
            c.verify_file(&net.file, &corrupt),
            Err(SourceError::Hash(_))
        ));
        assert!(c.verify_file(&net.file, &files[0][..10]).is_err());
        // Survives a JSON round trip (kept in the work dir).
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<Catalog>(&json).unwrap(), c);
    }

    #[test]
    fn refuses_bad_torrents() {
        let one = blob(10, 0);
        for (name, path) in [
            ("Other", "drivers/DP_A_1.7z"),
            (TORRENT_NAME, "drivers/DP A_1.7z"),
            (TORRENT_NAME, "drivers/NUL_1.7z"),
            (TORRENT_NAME, "SDIO_R1.exe"),
        ] {
            let t = make_torrent(name, &[(path, &one)]);
            assert!(Catalog::parse(&t).is_err(), "{name} {path}");
        }
        // Two versions of one family in one release.
        let t = make_torrent(
            TORRENT_NAME,
            &[("drivers/DP_A_1.7z", &one), ("drivers/DP_A_2.7z", &one)],
        );
        assert!(Catalog::parse(&t).is_err());
        assert!(Catalog::parse(b"d4:infoe").is_err());
        assert!(Catalog::parse(b"garbage").is_err());
        // A pack in a sub-folder or a path with `..` is simply not a pack.
        let t = make_torrent(
            TORRENT_NAME,
            &[("drivers/x/DP_B_1.7z", &one), ("drivers/DP_A_1.7z", &one)],
        );
        assert_eq!(Catalog::parse(&t).unwrap().packs.len(), 1);
    }

    #[test]
    fn diffs_releases() {
        let one = blob(10, 0);
        let old = Catalog::parse(&make_torrent(
            TORRENT_NAME,
            &[
                ("drivers/DP_Same_1.7z", &one),
                ("drivers/DP_Bump_1.7z", &one),
                ("drivers/DP_Gone_1.7z", &one),
            ],
        ))
        .unwrap();
        let new = Catalog::parse(&make_torrent(
            TORRENT_NAME,
            &[
                ("drivers/DP_Same_1.7z", &one),
                ("drivers/DP_Bump_2.7z", &one),
                ("drivers/DP_New_1.7z", &one),
            ],
        ))
        .unwrap();
        let d = CatalogDiff::between(Some(&old), &new);
        assert_eq!(d.unchanged, ["DP_Same_1.7z"]);
        assert_eq!(
            d.updated,
            [("DP_Bump_1.7z".to_owned(), "DP_Bump_2.7z".to_owned())]
        );
        assert_eq!(d.added, ["DP_New_1.7z"]);
        assert_eq!(d.removed, ["DP_Gone_1.7z"]);
        assert_eq!(
            d.gone().collect::<Vec<_>>(),
            ["DP_Bump_1.7z", "DP_Gone_1.7z"]
        );
        let first = CatalogDiff::between(None, &new);
        assert_eq!(first.added.len(), 3);
    }
}
