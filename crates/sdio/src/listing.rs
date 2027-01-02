// SPDX-License-Identifier: GPL-3.0-or-later

//! An SDIO index read **without its pack**: one record per INF.
//!
//! [`crate::collection::Collection`] starts from the `.7z` files on disk.
//! A driver server knows the packs only from a torrent's file list and
//! downloads a pack when someone needs a driver from it, so it loads the
//! indexes alone ([`IndexSet`]) and lists every INF in them ([`list_infs`]):
//! its folder, `[Version]` data, catalogs and every hardware id with the
//! models-section decoration it appears under.
//!
//! Everything here comes from the index, which is untrusted: strings are
//! decoded from the ANSI code page SDIO indexed in (Windows-1252), and
//! nothing is interpreted beyond that. Whoever installs a driver listed
//! here must still extract and re-verify it ([`crate::verify`]).

use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use detent_core::version::{DriverDate, DriverVersion};

use crate::{
    collection::{MAX_INDEX_FILE, index_file_name, usable_name},
    error::{IndexError, PackError},
    index::{Index, field},
    verify::decode_cp1252,
};

/// One pack's index, loaded without the pack.
#[derive(Debug)]
pub struct IndexedPack {
    /// The pack's file name, e.g. `DP_Net_SDIO01_26123.7z`.
    pub name: String,
    /// Its index (untrusted).
    pub index: Index,
}

/// The indexes of a set of packs, keyed by pack file name.
#[derive(Debug, Default)]
pub struct IndexSet {
    /// Packs whose index loaded, in the order asked for.
    pub packs: Vec<IndexedPack>,
    /// Packs whose index is missing or unreadable, and why.
    pub problems: Vec<PackError>,
}

impl IndexSet {
    /// Loads, for each pack file name, `index_dir/<index name>` (SDIO's
    /// [`index_file_name`] for a pack directly in `drivers\`). Never fails
    /// as a whole: unusable names and indexes end up in `problems`.
    #[must_use]
    pub fn load(index_dir: &Path, pack_names: &[String]) -> Self {
        let mut set = Self::default();
        for name in pack_names {
            if !usable_name(name) {
                set.problems.push(PackError::BadName(PathBuf::from(name)));
                continue;
            }
            if set.pack(name).is_some() {
                continue;
            }
            let path = index_dir.join(index_file_name(name, ""));
            match read_index_file(&path) {
                Ok(index) => set.packs.push(IndexedPack {
                    name: name.clone(),
                    index,
                }),
                Err(PackError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    set.problems.push(PackError::NoIndex(PathBuf::from(name)));
                }
                Err(e) => set.problems.push(e),
            }
        }
        set
    }

    /// The pack called `name`.
    #[must_use]
    pub fn pack(&self, name: &str) -> Option<&IndexedPack> {
        self.packs.iter().find(|p| p.name == name)
    }
}

/// Reads and decodes one `.bin` index file, refusing files over
/// [`MAX_INDEX_FILE`].
pub fn read_index_file(path: &Path) -> Result<Index, PackError> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_INDEX_FILE + 1).read_to_end(&mut bytes))
        .map_err(|e| PackError::io(path, e))?;
    if bytes.len() as u64 > MAX_INDEX_FILE {
        return Err(PackError::Index {
            path: path.to_owned(),
            source: IndexError::TooLarge(bytes.len() as u64),
        });
    }
    Index::from_file_bytes(&bytes).map_err(|source| PackError::Index {
        path: path.to_owned(),
        source,
    })
}

/// A catalog an INF names in `[Version]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedCatalog {
    /// Which `CatalogFile*` key ([`field::CATALOG_FILE`] ..
    /// [`field::CATALOG_FILE_NTAMD64`]).
    pub field: usize,
    /// The catalog's file name, as written.
    pub name: String,
    /// Its `OSAttr` as SDIO read it from the catalog (empty if SDIO found
    /// none).
    pub os_attr: String,
}

/// A hardware id on one of an INF's model lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedHwid {
    /// The id, upper case.
    pub hwid: String,
    /// 0 for the model's hardware id, >0 for its compatible ids.
    pub inf_pos: i32,
    /// The models-section decoration the line is under, lower case
    /// (`ntamd64.10.0...19041`); empty for an undecorated section.
    pub decoration: String,
    /// The model's device description.
    pub description: String,
    /// The model's install section name (e.g. `NO_DRV`, `Install`).
    pub install: String,
    /// The install section's `FeatureScore` (`0xFF` = none).
    pub feature: u32,
}

/// One INF in a pack, as the pack's index lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedInf {
    /// The INF's folder inside the pack, `\`-separated, with a trailing `\`
    /// (empty at the pack's root). [`crate::extract::extract_folder`] takes
    /// this.
    pub folder: String,
    /// The INF's file name.
    pub file_name: String,
    /// `DriverVer` version, if it is a valid one.
    pub version: Option<DriverVersion>,
    /// `DriverVer` date, if it is a valid one.
    pub date: Option<DriverDate>,
    /// `Provider` (after `%string%` substitution).
    pub provider: String,
    /// `Class`.
    pub class: String,
    /// `ClassGuid`, as written.
    pub class_guid: String,
    /// Catalogs it names.
    pub catalogs: Vec<ListedCatalog>,
    /// Its hardware ids, in index order. The same id can appear several
    /// times (other sections or model lines).
    pub hwids: Vec<ListedHwid>,
}

impl ListedInf {
    /// Folder and file name: `realtek\x64\rts.inf`.
    #[must_use]
    pub fn path(&self) -> String {
        format!("{}{}", self.folder, self.file_name)
    }
}

/// Every INF that `index` lists hardware ids for, in index order. INFs
/// without a single hardware id (SDIO records them too) are left out:
/// nothing could ever match them.
#[must_use]
pub fn list_infs(index: &Index) -> Vec<ListedInf> {
    let mut by_inf: BTreeMap<u32, ListedInf> = BTreeMap::new();
    for h in &index.hwids {
        // `validate` guarantees each chain resolves.
        let Some(d) = index.descs.get(h.desc_index as usize) else {
            continue;
        };
        let Some(m) = index.manufs.get(d.manufacturer_index as usize) else {
            continue;
        };
        let inf_index = m.inffile_index;
        let Some(inf) = index.infs.get(inf_index as usize) else {
            continue;
        };
        let decoration = match d.sect_pos.unsigned_abs() {
            0 => String::new(),
            n => index
                .section_offset(m, n)
                .map(|off| decode_cp1252(index.str_at(off)).to_ascii_lowercase())
                .unwrap_or_default(),
        };
        let listed = by_inf.entry(inf_index).or_insert_with(|| {
            let f = |n: usize| match inf.fields.get(n) {
                Some(&off) if off != 0 => decode_cp1252(index.str_at(off)),
                _ => String::new(),
            };
            let catalogs = (field::CATALOG_FILE..=field::CATALOG_FILE_NTAMD64)
                .filter_map(|n| {
                    let name = f(n);
                    (!name.is_empty()).then(|| ListedCatalog {
                        field: n,
                        name,
                        os_attr: match inf.cats.get(n) {
                            Some(&off) if off != 0 => decode_cp1252(index.str_at(off)),
                            _ => String::new(),
                        },
                    })
                })
                .collect();
            ListedInf {
                folder: decode_cp1252(index.str_at(inf.infpath)),
                file_name: decode_cp1252(index.str_at(inf.inffilename)),
                version: inf.version.version(),
                date: inf.version.date(),
                provider: f(field::PROVIDER),
                class: f(field::CLASS),
                class_guid: f(field::CLASS_GUID),
                catalogs,
                hwids: Vec::new(),
            }
        });
        listed.hwids.push(ListedHwid {
            hwid: decode_cp1252(index.str_at(h.hwid)).to_ascii_uppercase(),
            inf_pos: h.inf_pos,
            decoration,
            description: decode_cp1252(index.str_at(d.desc)),
            install: decode_cp1252(index.str_at(d.install)),
            feature: d.feature,
        });
    }
    by_inf.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{extract::tests::temp_dir, index::builder::Builder, inf, sdw::tests::encode};

    const INF: &[u8] = b"[Version]\r\n\
Signature=\"$WINDOWS NT$\"\r\n\
Class=Net\r\n\
ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}\r\n\
Provider=%Vendor%\r\n\
CatalogFile.NTamd64=rt64.cat\r\n\
DriverVer=05/14/2024,10.68.514.2024\r\n\
[Manufacturer]\r\n\
%Vendor%=Realtek,NTamd64.10.0...19041,NTx86\r\n\
[Realtek.NTamd64.10.0...19041]\r\n\
%Nic%=Install, PCI\\VEN_10EC&DEV_8168, PCI\\VEN_10EC&CC_0200\r\n\
[Realtek.NTx86]\r\n\
%Nic%=Install, PCI\\VEN_10EC&DEV_8168\r\n\
[Install.NT]\r\n\
FeatureScore=0xFE\r\n\
[Strings]\r\n\
Vendor=\"Realtek\"\r\n\
Nic=\"Realtek PCIe GbE \x96 Family\"\r\n";

    fn index_bytes() -> Vec<u8> {
        let mut b = Builder::new();
        let parsed = inf::parse(INF);
        let mut cats: [Option<Vec<u8>>; field::COUNT] = Default::default();
        cats[field::CATALOG_FILE_NTAMD64] = Some(b"2:10.0".to_vec());
        b.add_inf(b"realtek\\x64\\", b"rt64.inf", &parsed, &cats);
        // An INF without hardware ids is not listed.
        b.add_inf(
            b"empty\\",
            b"none.inf",
            &inf::parse(b"[Version]\r\n"),
            &cats,
        );
        encode(&b.payload())
    }

    #[test]
    fn lists_infs_with_decorations() {
        let index = Index::from_file_bytes(&index_bytes()).unwrap();
        let infs = list_infs(&index);
        assert_eq!(infs.len(), 1, "{infs:#?}");
        let i = &infs[0];
        assert_eq!(i.path(), "realtek\\x64\\rt64.inf");
        assert_eq!(i.folder, "realtek\\x64\\");
        assert_eq!(i.provider, "Realtek");
        assert_eq!(i.class, "Net");
        assert_eq!(i.class_guid, "{4d36e972-e325-11ce-bfc1-08002be10318}");
        assert_eq!(i.version, Some(DriverVersion([10, 68, 514, 2024])));
        assert_eq!(i.date, DriverDate::new(2024, 5, 14).ok());
        assert_eq!(
            i.catalogs,
            [ListedCatalog {
                field: field::CATALOG_FILE_NTAMD64,
                name: "rt64.cat".into(),
                os_attr: "2:10.0".into(),
            }]
        );
        let ids: Vec<_> = i
            .hwids
            .iter()
            .map(|h| (h.hwid.as_str(), h.inf_pos, h.decoration.as_str()))
            .collect();
        assert_eq!(
            ids,
            [
                ("PCI\\VEN_10EC&DEV_8168", 0, "ntamd64.10.0...19041"),
                ("PCI\\VEN_10EC&CC_0200", 1, "ntamd64.10.0...19041"),
                ("PCI\\VEN_10EC&DEV_8168", 0, "ntx86"),
            ]
        );
        // cp1252 0x96 is an en dash.
        assert_eq!(i.hwids[0].description, "Realtek PCIe GbE \u{2013} Family");
        assert_eq!(i.hwids[0].feature, 0xFE);
    }

    /// A real index from the current `SDIO_Update` torrent (see the
    /// fixture's README).
    #[test]
    fn reads_a_current_sdio_index() {
        let bytes = include_bytes!("../tests/fixtures/index/DP_APO_SDIO02_26123.bin");
        assert_eq!(&bytes[..8], b"SDW\x05\x02\0\0\0");
        let infs = list_infs(&Index::from_file_bytes(bytes).unwrap());
        assert_eq!(infs.len(), 1);
        let i = &infs[0];
        assert_eq!(
            i.path(),
            "steelseries\\10x64\\ApoComponent_Install_3.10.0.0\\Sonar.Apo.inf"
        );
        assert_eq!(i.class, "AudioProcessingObject");
        assert_eq!(i.provider, "SteelSeries ApS");
        assert_eq!(i.catalogs[0].name, "Sonar.APO.cat");
        let ids: Vec<_> = i
            .hwids
            .iter()
            .map(|h| (h.hwid.as_str(), h.decoration.as_str()))
            .collect();
        assert_eq!(
            ids,
            [
                ("SWC\\VEN_SSGG&AID_0001", "ntamd64.10.0...17763"),
                ("SWC\\VEN_SSGG&AID_FFFE", "ntamd64.10.0...17763"),
            ]
        );
    }

    #[test]
    fn loads_indexes_without_packs() {
        let dir = temp_dir("indexset");
        fs::write(dir.join("DP_Net_1.bin"), index_bytes()).unwrap();
        fs::write(dir.join("DP_Bad_1.bin"), b"SDW garbage").unwrap();
        let names: Vec<String> = [
            "DP_Net_1.7z",
            "DP_Bad_1.7z",
            "DP_Missing_1.7z",
            "../evil.7z",
            "DP_Net_1.7z",
        ]
        .map(String::from)
        .into();
        let set = IndexSet::load(&dir, &names);
        assert_eq!(set.packs.len(), 1);
        assert_eq!(list_infs(&set.pack("DP_Net_1.7z").unwrap().index).len(), 1);
        assert!(matches!(
            set.problems.as_slice(),
            [
                PackError::Index { .. },
                PackError::NoIndex(_),
                PackError::BadName(_)
            ]
        ));
        fs::remove_dir_all(&dir).unwrap();
    }
}
