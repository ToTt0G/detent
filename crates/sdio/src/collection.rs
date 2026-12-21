// SPDX-License-Identifier: GPL-3.0-or-later
//
// Follows `Collection::scanfolder` and `Driverpack::getindexfilename`
// (`indexing.cpp`) of Snappy Driver Installer Origin, Copyright (C) Glenn
// Delahoy and contributors, GPL-3.0-or-later.

//! Finds the driver packs in an SDIO folder and loads their indexes.
//!
//! An SDIO folder holds `drivers\` (the `DP_*.7z` packs, in subfolders too)
//! and `indexes\SDIO\` (one `.bin` per pack, written by SDIO when it indexed
//! the pack; older versions used `indexes\SDI\`). The index of
//! `drivers\sub dir\DP_X_1.7z` is `DP_X_1_sub_dir.bin`: the pack name without
//! `7z`, then the subfolder, with `\` and spaces turned into `_`.
//!
//! Packs without an index are reported, not indexed: indexing means reading
//! every INF out of the pack, which SDIO already does well.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use crate::{error::PackError, index::Index};

/// Largest `.bin` index we read (the biggest real ones are under 1 MiB).
pub const MAX_INDEX_FILE: u64 = 64 * 1024 * 1024;
/// How deep we look for packs below `drivers\`.
const MAX_DEPTH: usize = 8;

/// A driver pack with its index.
#[derive(Debug)]
pub struct Pack {
    /// File name, e.g. `DP_LAN_Realtek_25071.7z`. Unique within a
    /// [`Collection`] and usable in a manifest id.
    pub name: String,
    /// Full path of the `.7z`.
    pub path: PathBuf,
    /// The pack's index (untrusted).
    pub index: Index,
}

/// Every usable pack under a set of SDIO folders.
#[derive(Debug, Default)]
pub struct Collection {
    /// Packs, in SDIO's order (folders in the order given, each scanned in
    /// name order, like `FindFirstFile` on NTFS).
    pub packs: Vec<Pack>,
    /// Packs (or folders) that could not be used, and why.
    pub problems: Vec<PackError>,
}

impl Collection {
    /// Scans `roots` (SDIO folders). Never fails as a whole: unusable packs
    /// end up in `problems`.
    #[must_use]
    pub fn load(roots: &[PathBuf]) -> Self {
        let mut c = Self::default();
        for root in roots {
            let drivers = root.join("drivers");
            let index_dirs = [
                root.join("indexes").join("SDIO"),
                root.join("indexes").join("SDI"),
            ];
            let mut found = Vec::new();
            if let Err(e) = scan_dir(&drivers, "", 0, &mut found) {
                c.problems.push(e);
                continue;
            }
            for (path, rel_dir) in found {
                match load_pack(&path, &rel_dir, &index_dirs) {
                    Ok(pack)
                        if c.packs
                            .iter()
                            .any(|p| p.name.eq_ignore_ascii_case(&pack.name)) =>
                    {
                        c.problems.push(PackError::Mismatch(format!(
                            "{}: another pack has the same name; ignored",
                            path.display()
                        )));
                    }
                    Ok(pack) => c.packs.push(pack),
                    Err(e) => c.problems.push(e),
                }
            }
        }
        c
    }

    /// The pack called `name`.
    #[must_use]
    pub fn pack(&self, name: &str) -> Option<&Pack> {
        self.packs.iter().find(|p| p.name == name)
    }
}

/// Whether a pack file name can be used in a manifest id
/// (`[A-Za-z0-9._-]`, ending in `.7z`).
fn usable_name(name: &str) -> bool {
    name.len() <= 100
        && is_7z(name)
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !crate::extract::is_dos_device(name.split('.').next().unwrap_or(name))
}

/// `*.7z` (any case), compared as bytes: a file name's last three bytes may
/// fall inside a multi-byte character (`café01`), where slicing the `str`
/// would panic.
fn is_7z(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() > 3 && b[b.len() - 3..].eq_ignore_ascii_case(b".7z")
}

/// Collects `(pack path, subfolder relative to drivers\)`, sorted by name
/// within each folder, not following symbolic links.
fn scan_dir(
    dir: &Path,
    rel: &str,
    depth: usize,
    out: &mut Vec<(PathBuf, String)>,
) -> Result<(), PackError> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| PackError::io(dir, e))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name().to_string_lossy().to_uppercase());
    for e in entries {
        let Ok(meta) = fs::symlink_metadata(e.path()) else {
            continue;
        };
        let name = e.file_name().to_string_lossy().into_owned();
        if meta.is_dir() {
            if depth < MAX_DEPTH {
                // A sub-folder that can't be read is skipped, like SDIO does.
                let _ = scan_dir(&e.path(), &format!("{rel}\\{name}"), depth + 1, out);
            }
        } else if meta.is_file() && is_7z(&name) {
            out.push((e.path(), rel.to_owned()));
        }
    }
    Ok(())
}

/// `getindexfilename`: `DP_X_1.7z` in `drivers\a b` → `DP_X_1_a_b.bin`.
#[must_use]
pub fn index_file_name(pack_name: &str, rel_dir: &str) -> String {
    let stem = if is_7z(pack_name) {
        &pack_name[..pack_name.len() - 3]
    } else {
        pack_name
    };
    format!("{stem}{rel_dir}.bin").replace(['\\', ' '], "_")
}

#[cfg(windows)]
fn is_plain_file(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.is_file()
            && !m.file_type().is_symlink()
            && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
    })
}

#[cfg(not(windows))]
fn is_plain_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
}

fn load_pack(path: &Path, rel_dir: &str, index_dirs: &[PathBuf]) -> Result<Pack, PackError> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !usable_name(&name) {
        return Err(PackError::BadName(path.to_owned()));
    }
    let file = index_file_name(&name, rel_dir);
    let index_path = index_dirs
        .iter()
        .map(|d| d.join(&file))
        .find(|p| is_plain_file(p))
        .ok_or_else(|| PackError::NoIndex(path.to_owned()))?;
    let mut bytes = Vec::new();
    fs::File::open(&index_path)
        .and_then(|f| f.take(MAX_INDEX_FILE + 1).read_to_end(&mut bytes))
        .map_err(|e| PackError::io(&index_path, e))?;
    if bytes.len() as u64 > MAX_INDEX_FILE {
        return Err(PackError::Index {
            path: index_path,
            source: crate::error::IndexError::TooLarge(bytes.len() as u64),
        });
    }
    let index = Index::from_file_bytes(&bytes).map_err(|source| PackError::Index {
        path: index_path,
        source,
    })?;
    Ok(Pack {
        name,
        path: path.to_owned(),
        index,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{extract::tests::temp_dir, index::builder::Builder, sdw::tests::encode};

    #[test]
    fn pack_names() {
        assert!(usable_name("DP_LAN_1.7z") && usable_name("dp.7Z"));
        for bad in [
            "NUL.7z",
            "com1.7z",
            ".7z",
            "a b.7z",
            "x.zip",
            "caf\u{e9}.7z",
        ] {
            assert!(!usable_name(bad), "{bad:?}");
        }
        assert!(!is_7z("\u{65e5}1") && !is_7z("caf\u{e9}01") && is_7z("\u{fc}.7z"));
    }

    #[test]
    fn index_names() {
        assert_eq!(index_file_name("DP_LAN_1.7z", ""), "DP_LAN_1.bin");
        assert_eq!(
            index_file_name("DP_LAN_1.7z", "\\sub dir\\x"),
            "DP_LAN_1_sub_dir_x.bin"
        );
        // Non-ASCII strings without `.7z` must not slice inside a UTF-8 char.
        assert_eq!(index_file_name("caf\u{e9}01", ""), "caf\u{e9}01.bin");
    }

    #[test]
    fn loads_packs_and_reports_problems() {
        let root = temp_dir("collection");
        fs::create_dir_all(root.join("drivers/sub")).unwrap();
        fs::create_dir_all(root.join("indexes/SDIO")).unwrap();
        for p in [
            "drivers/DP_B_1.7z",
            "drivers/DP_A_1.7z",
            "drivers/sub/DP_C_1.7z",
            "drivers/DP_NoIdx_1.7z",
            "drivers/bad name.7z",
            // Not packs; the last three bytes are inside a character.
            "drivers/caf\u{e9}01",
            "drivers/\u{65e5}\u{672c}1",
            // A pack whose name can't be a manifest id.
            "drivers/\u{fc}.7z",
        ] {
            fs::write(root.join(p), b"").unwrap();
        }
        let good = encode(&Builder::new().payload());
        for i in ["DP_A_1.bin", "DP_B_1.bin", "DP_C_1_sub.bin"] {
            fs::write(root.join("indexes/SDIO").join(i), &good).unwrap();
        }
        let c = Collection::load(std::slice::from_ref(&root));
        let names: Vec<_> = c.packs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["DP_A_1.7z", "DP_B_1.7z", "DP_C_1.7z"]);
        assert_eq!(c.problems.len(), 3, "{:?}", c.problems);
        assert!(c.pack("DP_B_1.7z").is_some());

        fs::write(root.join("indexes/SDIO/DP_A_1.bin"), b"SDW garbage").unwrap();
        let c = Collection::load(std::slice::from_ref(&root));
        assert_eq!(c.packs.len(), 2);
        assert!(
            c.problems
                .iter()
                .any(|p| matches!(p, PackError::Index { .. }))
        );

        let c = Collection::load(&[root.join("nope")]);
        assert!(c.packs.is_empty() && c.problems.len() == 1);
        fs::remove_dir_all(&root).unwrap();
    }
}
