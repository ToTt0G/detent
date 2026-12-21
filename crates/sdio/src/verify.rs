// SPDX-License-Identifier: GPL-3.0-or-later

//! Re-reads an extracted driver package and checks it against what the
//! index claimed.
//!
//! The index is untrusted (THREAT_MODEL T3): a poisoned `.bin` could present
//! an old, vulnerable driver as new, or point a device at the wrong INF. So
//! after extraction we parse the real INF with the same rules SDIO's indexer
//! uses ([`crate::inf`]) and require that:
//!
//! - its `DriverVer` date and version, `Provider` and `ClassGuid` are the
//!   ones the candidate carries (what the policy evaluated);
//! - the hardware id the index matched is on a model line in a models
//!   section that applies to this OS and architecture (the most specific
//!   decoration of its manufacturer, as Windows and SDIO pick it);
//! - the INF names a catalog for this architecture, the catalog is in the
//!   package, and its `OSAttr` covers this OS.
//!
//! This does **not** check the signature. [`VerifiedPackage`] carries what
//! the elevated helper needs to do that: the INF and catalog paths for
//! `WinVerifyTrust` (and for checking that the INF's files hash into the
//! catalog), and the hardware ids for matching against the device.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use detent_core::{
    ids::{ClassGuid, HardwareId},
    version::{DriverDate, DriverVersion},
};

use crate::{
    catalog::{self, MAX_CATALOG_SIZE},
    error::PackError,
    extract::safe_relative,
    index::field,
    inf::{self, CP1252_HIGH, MAX_INF_SIZE},
    matcher::{Arch, Target, os_attr_allows},
};

/// Which `CatalogFile*` field Windows uses for `arch`, among those the INF
/// `names`: `.NTamd64` (or `.NTx86`), then `.NT`, then the plain one. Unlike
/// SDIO's `pickcat`, an x64 PC never falls back to the x86 catalog.
#[must_use]
pub fn windows_catalog_field(names: &dyn Fn(usize) -> bool, arch: Arch) -> Option<usize> {
    let own = match arch {
        Arch::Amd64 => field::CATALOG_FILE_NTAMD64,
        Arch::X86 => field::CATALOG_FILE_NTX86,
    };
    [own, field::CATALOG_FILE_NT, field::CATALOG_FILE]
        .into_iter()
        .find(|&n| names(n))
}

/// Specificity rank of an applicable models-section decoration, ordered the
/// way Windows SetupAPI ranks TargetOSVersion decorations: architecture match
/// first (`NTamd64`/`NTx86` > `NT` > undecorated), then highest
/// `(major, minor, build)`, then product-type specificity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DecorationRank {
    arch: u8,
    major: u32,
    minor: u32,
    build: u32,
    has_product: bool,
}

impl DecorationRank {
    const UNDECORATED: Self = Self {
        arch: 0,
        major: 0,
        minor: 0,
        build: 0,
        has_product: false,
    };
}

/// Parses a non-negative INF TargetOSVersion field (decimal or `0x` hex;
/// signs like `-1` or `+1` are rejected).
fn parse_decor_num(s: Option<&str>) -> Result<Option<u32>, ()> {
    match s.map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => {
            if let Some(h) = s.strip_prefix("0x") {
                if h.is_empty() || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(());
                }
                u32::from_str_radix(h, 16).map(Some).map_err(|_| ())
            } else {
                if !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(());
                }
                s.parse::<u32>().map(Some).map_err(|_| ())
            }
        }
    }
}

/// Evaluates whether a models-section decoration (`NTamd64.10.0...19041`)
/// applies to `t` and returns its Windows specificity rank.
fn decoration_rank(decoration: &[u8], t: &Target) -> Option<DecorationRank> {
    let d = std::str::from_utf8(decoration).ok()?;
    let d = d.trim().to_ascii_lowercase();
    let rest = d.strip_prefix("nt")?;
    let mut parts = rest.split('.');
    let arch = match parts.next().unwrap_or("") {
        "" => 1,
        "amd64" if t.arch == Arch::Amd64 => 2,
        "x86" if t.arch == Arch::X86 => 2,
        _ => return None, // arm, arm64, ia64, wrong arch, or garbage
    };
    let major = parse_decor_num(parts.next()).ok()?;
    let minor = parse_decor_num(parts.next()).ok()?;
    let product = parse_decor_num(parts.next()).ok()?;
    let _suite = parse_decor_num(parts.next()).ok()?;
    let build = parse_decor_num(parts.next()).ok()?;
    if parts.next().is_some() {
        return None;
    }
    let os_major = if t.major == 11 {
        10
    } else {
        u32::try_from(t.major).ok()?
    };
    let os_minor = u32::try_from(t.minor).ok()?;
    let os_build = u32::try_from(t.build).ok()?;
    let wanted_major = major.unwrap_or(0);
    let wanted_minor = minor.unwrap_or(0);
    if (wanted_major, wanted_minor) > (os_major, os_minor) {
        return None;
    }
    // VER_NT_WORKSTATION = 1; Detent runs on client Windows.
    if product.is_some_and(|p| p != 1) {
        return None;
    }
    let wanted_build = build.unwrap_or(0);
    if wanted_build > os_build {
        return None;
    }
    Some(DecorationRank {
        arch,
        major: wanted_major,
        minor: wanted_minor,
        build: wanted_build,
        has_product: product.is_some(),
    })
}

/// Whether a models-section decoration (`NTamd64.10.0...19041`, the text
/// after the models name) applies to `t`, read strictly the way Windows
/// reads a TargetOSVersion: `NT[arch][.major[.minor[.producttype[.suite
/// [.build]]]]]`. Anything else (unknown text, another architecture, a newer
/// version or build, a server-only product type) does not apply. SDIO's
/// table lookup is lenient here (an unknown decoration counts like an
/// undecorated one); the install-time check must not be.
#[must_use]
pub fn decoration_applies(decoration: &[u8], t: &Target) -> bool {
    decoration_rank(decoration, t).is_some()
}

/// What the candidate (from the index) says the package is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// INF path inside the pack: folder (with trailing `\`) + file name.
    pub inf: String,
    /// The hardware id the index matched, upper case.
    pub hwid: String,
    /// `DriverVer` version.
    pub version: Option<DriverVersion>,
    /// `DriverVer` date.
    pub date: Option<DriverDate>,
    /// `Provider`.
    pub provider: Option<String>,
    /// `ClassGuid`.
    pub class_guid: Option<ClassGuid>,
}

/// An extracted package that passed [`verify_package`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPackage {
    /// The INF to install.
    pub inf: PathBuf,
    /// The catalog that must carry a valid Microsoft signature, and into
    /// which every file the INF copies must hash.
    pub catalog: PathBuf,
    /// The catalog's `OSAttr` (e.g. `2:6.3,2:10.0`).
    pub catalog_os_attr: String,
    /// `DriverVer` version, read from the INF.
    pub version: Option<DriverVersion>,
    /// `DriverVer` date, read from the INF.
    pub date: Option<DriverDate>,
    /// `Provider`, read from the INF.
    pub provider: Option<String>,
    /// `ClassGuid`, read from the INF.
    pub class_guid: Option<ClassGuid>,
    /// Every hardware and compatible id on model lines that apply to this
    /// system. The device being updated must have one of them.
    pub hardware_ids: Vec<HardwareId>,
}

/// Decodes Windows-1252 bytes (the ANSI code page SDIO indexes INFs in)
/// into UTF-8. Bytes `0x80..=0x9F` map through the cp1252 table instead of
/// Latin-1 C1 control characters, matching how Windows displays INF strings
/// and how [`crate::inf`] converts UTF-16 INFs.
#[must_use]
pub fn decode_cp1252(b: &[u8]) -> String {
    b.iter()
        .map(|&c| {
            if (0x80..=0x9F).contains(&c) {
                CP1252_HIGH[usize::from(c - 0x80)]
            } else {
                char::from(c)
            }
        })
        .collect()
}

pub(crate) fn text(b: &[u8]) -> String {
    decode_cp1252(b)
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn mismatch(
    what: &str,
    inf: &Path,
    index: &dyn std::fmt::Debug,
    real: &dyn std::fmt::Debug,
) -> PackError {
    PackError::Mismatch(format!(
        "{}: {what} is {real:?}, but the index says {index:?}",
        inf.display()
    ))
}

/// Finds `rel` (a pack-relative path) below `dir`, comparing names
/// case-insensitively like Windows does, without following links.
fn resolve(dir: &Path, rel: &str) -> Result<PathBuf, PackError> {
    let rel_path = safe_relative(rel.trim_end_matches('\\'))
        .ok_or_else(|| PackError::Mismatch(format!("unsafe path {rel:?} in index")))?;
    let mut cur = dir.to_owned();
    let last = rel_path.iter().count().saturating_sub(1);
    for (i, comp) in rel_path.iter().enumerate() {
        let want = comp.to_string_lossy().to_lowercase();
        let found = fs::read_dir(&cur)
            .map_err(|e| PackError::io(&cur, e))?
            .filter_map(Result::ok)
            .find(|e| e.file_name().to_string_lossy().to_lowercase() == want)
            .ok_or_else(|| PackError::Mismatch(format!("{rel} is not in the extracted package")))?;
        // A folder on the way must be a real one: a link (or junction /
        // reparse point) would lead outside the package.
        if i < last {
            let meta =
                fs::symlink_metadata(found.path()).map_err(|e| PackError::io(found.path(), e))?;
            if !meta.is_dir() || meta.file_type().is_symlink() || is_reparse_point(&meta) {
                return Err(PackError::Mismatch(format!(
                    "{rel} is not inside a plain folder of the package"
                )));
            }
        }
        cur = found.path();
    }
    let meta = fs::symlink_metadata(&cur).map_err(|e| PackError::io(&cur, e))?;
    if !meta.is_file() || meta.file_type().is_symlink() || is_reparse_point(&meta) {
        return Err(PackError::Mismatch(format!("{rel} is not a regular file")));
    }
    Ok(cur)
}

fn read_capped(path: &Path, max: usize) -> Result<Vec<u8>, PackError> {
    let mut buf = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut buf))
        .map_err(|e| PackError::io(path, e))?;
    if buf.len() > max {
        return Err(PackError::Mismatch(format!(
            "{} is implausibly large",
            path.display()
        )));
    }
    Ok(buf)
}

/// What an INF's `[Version]` section says about itself: the facts
/// [`verify_package`] compares a [`Claim`] with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfFacts {
    /// `DriverVer` version.
    pub version: Option<DriverVersion>,
    /// `DriverVer` date.
    pub date: Option<DriverDate>,
    /// `Provider` (none when empty).
    pub provider: Option<String>,
    /// `ClassGuid`.
    pub class_guid: Option<ClassGuid>,
}

/// Reads `inf` (a path inside `dir`, as in [`Claim::inf`]) for its
/// [`InfFacts`], with the same path and size rules as [`verify_package`].
/// For a package whose index is not trusted at all: the claim is built
/// from these, then checked with [`verify_package`] for the rest (the
/// hardware id on a model line for this system, the catalog's `OSAttr`).
///
/// # Errors
/// The INF is not in the package, is not a regular file, is too large, or
/// repeats a `[Version]` key.
pub fn inf_facts(dir: &Path, inf: &str) -> Result<InfFacts, PackError> {
    let inf_path = resolve(dir, inf)?;
    let parsed = inf::parse(&read_capped(&inf_path, MAX_INF_SIZE)?);
    if parsed.repeated_version_keys {
        return Err(PackError::Mismatch(format!(
            "{}: [Version] names DriverVer, Provider, Class or CatalogFile more than once",
            inf_path.display()
        )));
    }
    Ok(InfFacts {
        version: parsed.version.version(),
        date: parsed.version.date(),
        provider: parsed.fields[field::PROVIDER]
            .as_deref()
            .map(text)
            .filter(|p| !p.is_empty()),
        class_guid: parsed.fields[field::CLASS_GUID]
            .as_deref()
            .and_then(|g| ClassGuid::new(text(g)).ok()),
    })
}

/// Verifies the package extracted into `dir` (see the module docs).
pub fn verify_package(
    dir: &Path,
    claim: &Claim,
    target: &Target,
) -> Result<VerifiedPackage, PackError> {
    let inf_path = resolve(dir, &claim.inf)?;
    let parsed = inf::parse(&read_capped(&inf_path, MAX_INF_SIZE)?);

    let version = parsed.version.version();
    let date = parsed.version.date();
    if version != claim.version {
        return Err(mismatch(
            "DriverVer version",
            &inf_path,
            &claim.version,
            &version,
        ));
    }
    if parsed.repeated_version_keys {
        return Err(PackError::Mismatch(format!(
            "{}: [Version] names DriverVer, Provider, Class or CatalogFile more than once",
            inf_path.display()
        )));
    }
    if date != claim.date {
        return Err(mismatch("DriverVer date", &inf_path, &claim.date, &date));
    }
    // An empty Provider reads as none, as it does from the index.
    let provider = parsed.fields[field::PROVIDER]
        .as_deref()
        .map(text)
        .filter(|p| !p.is_empty());
    if provider != claim.provider {
        return Err(mismatch("Provider", &inf_path, &claim.provider, &provider));
    }
    let class_guid = parsed.fields[field::CLASS_GUID]
        .as_deref()
        .and_then(|g| ClassGuid::new(text(g)).ok());
    if class_guid != claim.class_guid {
        return Err(mismatch(
            "ClassGuid",
            &inf_path,
            &claim.class_guid,
            &class_guid,
        ));
    }

    // Model lines in the sections Windows would use on this system: per
    // manufacturer, those with the highest TargetOSVersion rank.
    let mut ids: Vec<Vec<u8>> = Vec::new();
    for m in &parsed.manufacturers {
        let rank = |pos: usize| -> Option<DecorationRank> {
            if pos == 0 {
                return Some(DecorationRank::UNDECORATED);
            }
            let decoration = m.sections.get(pos).map_or(&[][..], Vec::as_slice);
            decoration_rank(decoration, target)
        };
        let Some(best) = (0..m.sections.len()).filter_map(rank).max() else {
            continue;
        };
        for model in m.models.iter().filter(|md| rank(md.sect_pos) == Some(best)) {
            for id in &model.hwids {
                if !ids.contains(id) {
                    ids.push(id.clone());
                }
            }
        }
    }
    if !ids.iter().any(|id| id.as_slice() == claim.hwid.as_bytes()) {
        return Err(PackError::Mismatch(format!(
            "{}: {} is not on a model line for this system",
            inf_path.display(),
            claim.hwid
        )));
    }
    let hardware_ids = ids
        .iter()
        .filter_map(|id| HardwareId::new(text(id)).ok())
        .collect();

    // The catalog for this architecture, from the INF's own folder.
    let inf_dir = inf_path.parent().unwrap_or(dir);
    let cat_file = |n: usize| -> Option<PathBuf> {
        let name = text(parsed.fields[n].as_deref()?);
        if name.contains(['\\', '/']) {
            return None;
        }
        resolve(inf_dir, &name).ok()
    };
    // The catalog Windows will use: the first `CatalogFile*` the INF names
    // in Windows' order for this architecture. It must be in the package;
    // a missing one is not replaced by another the INF happens to name.
    let n =
        windows_catalog_field(&|n| parsed.fields[n].is_some(), target.arch).ok_or_else(|| {
            PackError::Mismatch(format!(
                "{}: names no catalog for this architecture",
                inf_path.display()
            ))
        })?;
    let catalog = cat_file(n).ok_or_else(|| {
        PackError::Mismatch(format!(
            "{}: its catalog {:?} is not in the package",
            inf_path.display(),
            parsed.fields[n].as_deref().map(text).unwrap_or_default()
        ))
    })?;
    let os_attr = catalog::os_attr(&read_capped(&catalog, MAX_CATALOG_SIZE)?).unwrap_or_default();
    if !os_attr_allows(&os_attr, target) {
        return Err(PackError::Mismatch(format!(
            "{}: the catalog is not signed for this version of Windows (OSAttr {:?})",
            catalog.display(),
            text(&os_attr)
        )));
    }
    Ok(VerifiedPackage {
        inf: inf_path,
        catalog,
        catalog_os_attr: text(&os_attr),
        version,
        date,
        provider,
        class_guid,
        hardware_ids,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::extract::tests::temp_dir;

    pub(crate) const INF: &str = "[Version]\r\nClass=Net\r\nClassGuid={4D36E972-E325-11CE-BFC1-08002BE10318}\r\n\
        Provider=%P%\r\nCatalogFile.NTamd64=x.cat\r\nDriverVer=01/02/2024,1.2.3.4\r\n\
        [Manufacturer]\r\n%P%=M,NTx86,NTamd64,NTamd64.10.0\r\n\
        [M.NTx86]\r\nD=I,PCI\\VEN_1&DEV_1\r\n[M.NTamd64]\r\nD=I,PCI\\VEN_1&DEV_3\r\n\
        [M.NTamd64.10.0]\r\nD=I,PCI\\VEN_1&DEV_2,PCI\\CC_0200\r\n[I.NT]\r\n[Strings]\r\nP=\"Acme\"\r\n";

    /// A catalog with the real layout (see `catalog` tests).
    pub(crate) fn cat(os_attr: &str) -> Vec<u8> {
        crate::catalog::tests::catalog(&[os_attr])
    }

    pub(crate) fn claim() -> Claim {
        Claim {
            inf: "acme\\x64\\net.inf".into(),
            hwid: "PCI\\VEN_1&DEV_2".into(),
            version: Some(DriverVersion([1, 2, 3, 4])),
            date: DriverDate::new(2024, 1, 2).ok(),
            provider: Some("Acme".into()),
            class_guid: ClassGuid::new("{4d36e972-e325-11ce-bfc1-08002be10318}").ok(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_folder_on_the_way_is_refused() {
        let d = setup("linkdir", INF, "2:10.0");
        let outside = temp_dir("linkdir-out");
        fs::create_dir_all(outside.join("x64")).unwrap();
        fs::write(outside.join("x64/net.inf"), INF).unwrap();
        std::os::unix::fs::symlink(&outside, d.join("evil")).unwrap();
        assert!(resolve(&d, "acme\\x64\\net.inf").is_ok());
        let err = resolve(&d, "evil\\x64\\net.inf").unwrap_err().to_string();
        assert!(err.contains("plain folder"), "{err}");
        let _ = fs::remove_dir_all(d);
        let _ = fs::remove_dir_all(outside);
    }

    fn setup(tag: &str, inf: &str, cat_attr: &str) -> PathBuf {
        let d = temp_dir(tag);
        fs::create_dir_all(d.join("Acme/X64")).unwrap();
        fs::write(d.join("Acme/X64/Net.inf"), inf).unwrap();
        fs::write(d.join("Acme/X64/X.CAT"), cat(cat_attr)).unwrap();
        d
    }

    #[test]
    fn accepts_a_matching_package() {
        let d = setup("verify-ok", INF, "2:6.3,2:10.0");
        let v = verify_package(&d, &claim(), &Target::windows_x64(22631)).unwrap();
        assert!(v.inf.ends_with("Net.inf"));
        assert!(v.catalog.ends_with("X.CAT"));
        assert_eq!(v.catalog_os_attr, "2:6.3,2:10.0");
        let ids: Vec<_> = v.hardware_ids.iter().map(HardwareId::as_str).collect();
        // Only the most specific amd64 section counts.
        assert_eq!(ids, ["PCI\\VEN_1&DEV_2", "PCI\\CC_0200"]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn inf_facts_are_what_the_inf_says() {
        let d = setup("facts", INF, "2:10.0");
        let c = claim();
        let f = inf_facts(&d, &c.inf).unwrap();
        assert_eq!(f.version, c.version);
        assert_eq!(f.date, c.date);
        assert_eq!(f.provider, c.provider);
        assert_eq!(f.class_guid, c.class_guid);
        // A claim built from them passes.
        let built = Claim {
            version: f.version,
            date: f.date,
            provider: f.provider,
            class_guid: f.class_guid,
            ..c
        };
        assert!(verify_package(&d, &built, &Target::windows_x64(22631)).is_ok());
        assert!(inf_facts(&d, "..\\x.inf").is_err());
        assert!(inf_facts(&d, "acme\\x64\\other.inf").is_err());
        let twice = INF.replace("DriverVer=", "DriverVer=01/01/2020,9.9.9.9\r\nDriverVer=");
        fs::write(d.join("Acme/X64/Net.inf"), twice).unwrap();
        assert!(inf_facts(&d, "acme\\x64\\net.inf").is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rejects_contradictions() {
        let t = Target::windows_x64(22631);
        let d = setup("verify-bad", INF, "2:10.0");
        let mut c = claim();
        c.version = Some(DriverVersion([9, 0, 0, 0]));
        assert!(matches!(
            verify_package(&d, &c, &t),
            Err(PackError::Mismatch(_))
        ));
        let mut c = claim();
        c.date = DriverDate::new(2025, 1, 2).ok();
        assert!(verify_package(&d, &c, &t).is_err());
        let mut c = claim();
        c.provider = Some("Evil".into());
        assert!(verify_package(&d, &c, &t).is_err());
        // An id from a section this system wouldn't use.
        let mut c = claim();
        c.hwid = "PCI\\VEN_1&DEV_3".into();
        assert!(verify_package(&d, &c, &t).is_err());
        let mut c = claim();
        c.inf = "..\\..\\etc\\passwd".into();
        assert!(verify_package(&d, &c, &t).is_err());
        let mut c = claim();
        c.inf = "acme\\x64\\other.inf".into();
        assert!(verify_package(&d, &c, &t).is_err());
        fs::remove_dir_all(&d).unwrap();

        // Catalog not for this OS, or missing.
        let d = setup("verify-cat", INF, "2:6.1");
        assert!(verify_package(&d, &claim(), &t).is_err());
        fs::remove_file(d.join("Acme/X64/X.CAT")).unwrap();
        assert!(verify_package(&d, &claim(), &t).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn decorations_are_read_strictly() {
        let t = Target::windows_x64(22631);
        for ok in [
            "",
            "NT",
            "ntamd64",
            "NTamd64.10.0",
            "NTamd64.6.3",
            "NTamd64.10.0...19041",
            "NTamd64.10.0.1",
            "NTamd64.10.0.0x1..22631",
            "NT.10.0",
        ] {
            assert!(
                decoration_applies(ok.as_bytes(), &t) || ok.is_empty(),
                "{ok:?}"
            );
        }
        for bad in [
            "NTarm64",
            "NTarm64.10.0...27000",
            "NTx86",
            "NTia64",
            "NTamd64.10.0...27000",
            "NTamd64.10.1",
            "NTamd64.11.0",
            "NTamd64.10.0.3",
            "NTamd64.10.0.2",
            "NTamd64.-1",
            "NTamd64.10.-1",
            "NTamd64.10.0...-5",
            "NTamd64.+10.0",
            "NTamd64.10.0.0x",
            "ntcore",
            "foo",
            "NTamd64.ten",
            "NTamd64.10.0.1.0.1.9",
        ] {
            assert!(!decoration_applies(bad.as_bytes(), &t), "{bad:?}");
        }
    }

    #[test]
    fn decorations_rank_by_target_os_version() {
        let t = Target::windows_x64(26200);
        // Newer builds beat older builds, including builds not in SDIO's fixed table.
        let inf = "[Version]\r\nClass=Net\r\nClassGuid={4D36E972-E325-11CE-BFC1-08002BE10318}\r\n\
            Provider=\"Acme\"\r\nCatalogFile.NTamd64=x.cat\r\nDriverVer=01/02/2024,1.2.3.4\r\n\
            [Manufacturer]\r\n\"Acme\"=M,NTamd64.10.0,NTamd64.10.0...22000,NTamd64.10.0...26100,NTamd64.10.0...26150\r\n\
            [M.NTamd64.10.0]\r\nD=I,PCI\\VEN_1&DEV_0\r\n\
            [M.NTamd64.10.0...22000]\r\nD=I,PCI\\VEN_1&DEV_1\r\n\
            [M.NTamd64.10.0...26100]\r\nD=I,PCI\\VEN_1&DEV_2\r\n\
            [M.NTamd64.10.0...26150]\r\nD=I,PCI\\VEN_1&DEV_3\r\n\
            [I.NT]\r\n";
        let d = setup("verify-build-rank", inf, "2:10.0");
        let mut c = claim();
        c.hwid = "PCI\\VEN_1&DEV_3".into();
        let v = verify_package(&d, &c, &t).unwrap();
        let ids: Vec<_> = v.hardware_ids.iter().map(HardwareId::as_str).collect();
        assert_eq!(ids, ["PCI\\VEN_1&DEV_3"]);
        // On build 26100, 26150 does not apply and 26100 strictly beats 22000.
        let mut c2 = claim();
        c2.hwid = "PCI\\VEN_1&DEV_2".into();
        let v2 = verify_package(&d, &c2, &Target::windows_x64(26100)).unwrap();
        let ids2: Vec<_> = v2.hardware_ids.iter().map(HardwareId::as_str).collect();
        assert_eq!(ids2, ["PCI\\VEN_1&DEV_2"]);
        let mut c_old = claim();
        c_old.hwid = "PCI\\VEN_1&DEV_1".into();
        assert!(verify_package(&d, &c_old, &Target::windows_x64(26100)).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn decode_cp1252_maps_high_bytes() {
        // 0x80=€, 0x92=’, 0x96=–, 0x99=™
        assert_eq!(
            decode_cp1252(&[b'A', 0x96, b'B', 0x92, b's', 0x99, b' ', 0x80]),
            "A\u{2013}B\u{2019}s\u{2122} \u{20AC}"
        );
        // UTF-16 INF provider round-trips through unicode_to_ansi and decode_cp1252.
        let utf16_inf = "[Version]\r\nClass=Net\r\nClassGuid={4D36E972-E325-11CE-BFC1-08002BE10318}\r\n\
            Provider=\"Acme\u{2122}\"\r\nCatalogFile.NTamd64=x.cat\r\nDriverVer=01/02/2024,1.2.3.4\r\n\
            [Manufacturer]\r\n\"Acme\u{2122}\"=M,NTamd64.10.0\r\n\
            [M.NTamd64.10.0]\r\nD=I,PCI\\VEN_1&DEV_2\r\n[I.NT]\r\n";
        let mut raw = vec![0xFF, 0xFE];
        for u in utf16_inf.encode_utf16() {
            raw.extend_from_slice(&u.to_le_bytes());
        }
        let parsed = inf::parse(&raw);
        let provider = parsed.fields[field::PROVIDER].as_deref().map(text);
        assert_eq!(provider.as_deref(), Some("Acme\u{2122}"));
    }

    #[test]
    fn catalog_is_chosen_like_windows_on_x64() {
        let t = Target::windows_x64(22631);
        // Only an x86 catalog: x64 Windows would not use it.
        let x86_only = INF.replace("CatalogFile.NTamd64=x.cat", "CatalogFile.NTx86=x.cat");
        let d = setup("verify-x86cat", &x86_only, "2:10.0");
        let e = verify_package(&d, &claim(), &t).unwrap_err().to_string();
        assert!(e.contains("names no catalog"), "{e}");
        fs::remove_dir_all(&d).unwrap();
        // The plain catalog wins over the x86 one.
        let plain = INF.replace(
            "CatalogFile.NTamd64=x.cat",
            "CatalogFile.NTx86=y.cat\r\nCatalogFile=x.cat",
        );
        let d = setup("verify-plaincat", &plain, "2:10.0");
        fs::write(d.join("Acme/X64/y.cat"), cat("2:10.0")).unwrap();
        let v = verify_package(&d, &claim(), &t).unwrap();
        assert!(v.catalog.ends_with("X.CAT"));
        // The named amd64 catalog is missing: no fallback to another one.
        let both = INF.replace(
            "CatalogFile.NTamd64=x.cat",
            "CatalogFile.NTamd64=gone.cat\r\nCatalogFile=x.cat",
        );
        fs::write(d.join("Acme/X64/Net.inf"), both).unwrap();
        let e = verify_package(&d, &claim(), &t).unwrap_err().to_string();
        assert!(e.contains("not in the package"), "{e}");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn repeated_version_keys_are_refused() {
        let t = Target::windows_x64(22631);
        let twice = INF.replace(
            "DriverVer=01/02/2024,1.2.3.4\r\n",
            "DriverVer=01/02/2024,1.2.3.4\r\nDriverVer=01/02/2030,99.0.0.0\r\n",
        );
        let d = setup("verify-twice", &twice, "2:10.0");
        let mut c = claim();
        c.version = Some(DriverVersion([99, 0, 0, 0]));
        c.date = DriverDate::new(2030, 1, 2).ok();
        let e = verify_package(&d, &c, &t).unwrap_err().to_string();
        assert!(e.contains("more than once"), "{e}");
        fs::remove_dir_all(&d).unwrap();
    }
}
