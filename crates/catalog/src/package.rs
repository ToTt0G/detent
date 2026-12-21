// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies an extracted driver package against what the candidate claimed.
//!
//! The service's description is untrusted (a tampered page or answer could
//! present an old driver as new, or point a device at the wrong INF). So we
//! find the INF in the package that lists the claimed hardware id, read its
//! real `DriverVer`, `Provider` and `ClassGuid`, check them against the
//! candidate ([`Expect`]), and then run the driver-pack source's own
//! [`verify_package`](detent_sdio::verify::verify_package), which requires:
//!
//! - the hardware id is on a model line in a models section that applies to
//!   this OS and architecture;
//! - the INF names a catalog for this architecture, the catalog is in the
//!   package, and its `OSAttr` covers this OS.
//!
//! Finally the catalog's signer certificate must carry a Microsoft driver
//! signature compatible with what the source claimed ([`signer`](crate::signer)):
//! WHQL and attestation-signed tie here just as in `detent_core::policy::rank`,
//! while `VerifiedDriver::signer` records the actual EKU class honestly.
//!
//! Signature *validity* is not checked here: [`VerifiedDriver`] carries the
//! INF and catalog paths the elevated helper hands to `WinVerifyTrust`
//! (and to its check that the INF's files hash into the catalog).

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use detent_core::{
    SignerClass,
    ids::{ClassGuid, HardwareId},
    version::{DriverDate, DriverVersion},
};
use detent_sdio::{
    catalog::MAX_CATALOG_SIZE,
    index::field,
    inf::{self, MAX_INF_SIZE},
    matcher::Target,
    verify::{Claim, VerifiedPackage, verify_package},
};

use crate::{error::SourceError, nvidia::version::NvVersion, signer::catalog_signer};

/// How the INF's `DriverVer` version must relate to the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionRule {
    /// Exactly this version (the catalog states the INF's version).
    Exact(Option<DriverVersion>),
    /// NVIDIA: the INF's version must spell this display version (its last
    /// five digits), and be at least `at_least` (the full version we derived
    /// for policy, if any), so policy's "newer than installed" still holds.
    Nvidia {
        /// e.g. 582.78.
        display: NvVersion,
        /// The candidate's derived version.
        at_least: Option<DriverVersion>,
    },
}

/// How the INF's `DriverVer` date must relate to the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateRule {
    /// This date, give or take a day (the catalog shows dates in its own
    /// time zone).
    About(Option<DriverDate>),
    /// No later than `latest` (+1 day) and at most `days` before it: NVIDIA
    /// publishes a release date; the INF is dated when the driver was built.
    Before {
        /// The release date.
        latest: DriverDate,
        /// How far before.
        days: i64,
    },
}

/// What the candidate claims about its package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// The device id the INF must list for this system.
    pub hardware_id: HardwareId,
    /// Version rule.
    pub version: VersionRule,
    /// Date rule.
    pub date: DateRule,
    /// `Provider`, compared ignoring ASCII case, if the service named one.
    pub provider: Option<String>,
    /// The weakest signature kind the catalog may name.
    pub signer: SignerClass,
    /// Look for INFs only below this folder of the package (e.g.
    /// `Display.Driver`).
    pub folder: Option<String>,
}

/// A package that passed [`verify_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDriver {
    /// INF, catalog, and what the INF says (from the driver-pack verifier).
    pub package: VerifiedPackage,
    /// The signature kind the catalog's certificate names.
    pub signer: SignerClass,
}

/// INF bytes as Windows-1252 text (matching `detent_sdio::verify`).
fn text(b: &[u8]) -> String {
    detent_sdio::verify::decode_cp1252(b)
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

/// Days since 1970-01-01 (proleptic Gregorian).
fn days(d: DriverDate) -> i64 {
    let (y, m, d) = d.ymd();
    let (y, m, d) = (i64::from(y), i64::from(m), i64::from(d));
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// INF files below `dir` (relative paths with `\`), at most 500, 8 deep,
/// not following links.
fn find_infs(dir: &Path) -> Result<Vec<String>, SourceError> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_owned(), String::new(), 0usize)];
    while let Some((d, rel, depth)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&d)
            .map_err(|e| SourceError::io(&d, e))?
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(fs::DirEntry::file_name);
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let meta =
                fs::symlink_metadata(e.path()).map_err(|err| SourceError::io(e.path(), err))?;
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                continue;
            }
            let r = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}\\{name}")
            };
            if meta.is_dir() && depth < 8 {
                stack.push((e.path(), r, depth + 1));
            } else if meta.is_file() && name.to_ascii_lowercase().ends_with(".inf") {
                out.push(r);
                if out.len() > 500 {
                    return Err(SourceError::Verification(
                        "package holds too many INF files".into(),
                    ));
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

fn read_capped(path: &Path, max: usize) -> Result<Vec<u8>, SourceError> {
    let mut buf = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut buf))
        .map_err(|e| SourceError::io(path, e))?;
    if buf.len() > max {
        return Err(SourceError::Verification(format!(
            "{} is implausibly large",
            path.display()
        )));
    }
    Ok(buf)
}

/// The INF files below `dir` (relative paths with `\`, sorted) that list
/// at least one of `hwids` (upper case) on a model line in any section,
/// each with how many of them it lists. Reads at most 500 INFs, 8 folders
/// deep, without following links. A pure "which INF is this driver" query
/// for slicing a package; it checks nothing about OS, catalog or signature.
pub fn infs_listing(dir: &Path, hwids: &[&str]) -> Result<Vec<(String, usize)>, SourceError> {
    infs_where(dir, hwids, lists)
}

/// Like [`infs_listing`], but an id also counts as listed when a model
/// line names a more specific id that starts with it plus `&` (so
/// `PCI\VEN_8086&DEV_2723` matches `PCI\VEN_8086&DEV_2723&SUBSYS_00848086`).
/// For upstreams that publish device prefixes rather than full ids.
pub fn infs_listing_prefixes(
    dir: &Path,
    hwids: &[&str],
) -> Result<Vec<(String, usize)>, SourceError> {
    infs_where(dir, hwids, lists_prefix)
}

fn infs_where(
    dir: &Path,
    hwids: &[&str],
    test: fn(&inf::InfIndex, &str) -> bool,
) -> Result<Vec<(String, usize)>, SourceError> {
    let mut out = Vec::new();
    for rel in find_infs(dir)? {
        let path = dir.join(
            crate::extract::safe_relative(&rel)
                .ok_or_else(|| SourceError::Verification(format!("unsafe INF path {rel:?}")))?,
        );
        let parsed = inf::parse(&read_capped(&path, MAX_INF_SIZE)?);
        let n = hwids.iter().filter(|h| test(&parsed, h)).count();
        if n > 0 {
            out.push((rel, n));
        }
    }
    Ok(out)
}

/// Whether the parsed INF lists `hwid` on any model line (any section; the
/// OS/arch rules are checked afterwards by `verify_package`).
fn lists(parsed: &inf::InfIndex, hwid: &str) -> bool {
    parsed
        .manufacturers
        .iter()
        .flat_map(|m| &m.models)
        .flat_map(|md| &md.hwids)
        .any(|id| id.as_slice() == hwid.as_bytes())
}

/// Whether the parsed INF lists `prefix` itself or an id extending it at
/// an `&` boundary.
fn lists_prefix(parsed: &inf::InfIndex, prefix: &str) -> bool {
    let p = prefix.as_bytes();
    parsed
        .manufacturers
        .iter()
        .flat_map(|m| &m.models)
        .flat_map(|md| &md.hwids)
        .any(|id| {
            let id = id.as_slice();
            id == p || (id.len() > p.len() && id.starts_with(p) && id[p.len()] == b'&')
        })
}

fn check_version(rule: VersionRule, real: Option<DriverVersion>) -> Result<(), String> {
    match rule {
        VersionRule::Exact(want) if want == real => Ok(()),
        VersionRule::Exact(want) => Err(format!(
            "DriverVer version is {real:?}, but the source said {want:?}"
        )),
        VersionRule::Nvidia { display, at_least } => {
            let real = real.ok_or("DriverVer has no version")?;
            if NvVersion::from_windows(real) != Some(display) {
                return Err(format!(
                    "DriverVer version {real} is not NVIDIA driver {display}"
                ));
            }
            if at_least.is_some_and(|min| real < min) {
                return Err(format!(
                    "DriverVer version {real} is lower than the offered {at_least:?}"
                ));
            }
            Ok(())
        }
    }
}

fn check_date(rule: DateRule, real: Option<DriverDate>) -> Result<(), String> {
    match (rule, real) {
        (DateRule::About(None), None) => Ok(()),
        (DateRule::About(Some(want)), Some(real)) if (days(want) - days(real)).abs() <= 1 => Ok(()),
        (DateRule::About(want), real) => Err(format!(
            "DriverVer date is {real:?}, but the source said {want:?}"
        )),
        (DateRule::Before { latest, days: back }, Some(real)) => {
            let delta = days(latest) - days(real);
            if (-1..=back).contains(&delta) {
                Ok(())
            } else {
                Err(format!(
                    "DriverVer date {real} is too far from the release date {latest}"
                ))
            }
        }
        (DateRule::Before { .. }, None) => Err("DriverVer has no date".into()),
    }
}

/// Trust rank matching Windows and `detent_core::policy::rank`: WHQL and
/// attestation-signed tie (the catalog does not distinguish them on its web
/// pages, and SetupAPI scores both as WHQL on the installed side), while both
/// outrank third-party Authenticode, unsigned, and unknown catalogs.
fn windows_trust(s: SignerClass) -> u8 {
    match s {
        SignerClass::Attestation => SignerClass::Whql.trust(),
        s => s.trust(),
    }
}

/// Verifies the package extracted into `dir` (see the module docs).
pub fn verify_dir(
    dir: &Path,
    expect: &Expect,
    target: &Target,
) -> Result<VerifiedDriver, SourceError> {
    let root: PathBuf = match &expect.folder {
        Some(f) => {
            let rel = crate::extract::safe_relative(f)
                .ok_or_else(|| SourceError::Verification(format!("unsafe folder {f:?}")))?;
            dir.join(rel)
        }
        None => dir.to_owned(),
    };
    let prefix = expect
        .folder
        .as_deref()
        .map(|f| format!("{}\\", f.replace('/', "\\")))
        .unwrap_or_default();
    let infs = find_infs(&root)?;
    if infs.is_empty() {
        return Err(SourceError::Verification(
            "the package contains no INF file".into(),
        ));
    }
    let hwid = expect.hardware_id.as_str();
    let mut problems = Vec::new();
    for rel in &infs {
        let path = root.join(
            crate::extract::safe_relative(rel)
                .ok_or_else(|| SourceError::Verification(format!("unsafe INF path {rel:?}")))?,
        );
        let parsed = inf::parse(&read_capped(&path, MAX_INF_SIZE)?);
        if !lists(&parsed, hwid) {
            continue;
        }
        let version = parsed.version.version();
        let date = parsed.version.date();
        let provider = parsed.fields[field::PROVIDER]
            .as_deref()
            .map(text)
            .filter(|p| !p.is_empty());
        let class_guid = parsed.fields[field::CLASS_GUID]
            .as_deref()
            .and_then(|g| ClassGuid::new(text(g)).ok());
        let mut why = Vec::new();
        if let Err(e) = check_version(expect.version, version) {
            why.push(e);
        }
        if let Err(e) = check_date(expect.date, date) {
            why.push(e);
        }
        match (&expect.provider, &provider) {
            (Some(want), Some(real)) if !want.eq_ignore_ascii_case(real) => {
                why.push(format!(
                    "Provider is {real:?}, but the source said {want:?}"
                ));
            }
            (Some(want), None) => {
                why.push(format!(
                    "the INF names no Provider, but the source said {want:?}"
                ));
            }
            _ => {}
        }
        if !why.is_empty() {
            problems.push(format!("{rel}: {}", why.join("; ")));
            continue;
        }
        let claim = Claim {
            inf: format!("{prefix}{rel}"),
            hwid: hwid.to_owned(),
            version,
            date,
            provider,
            class_guid,
        };
        let package = match verify_package(dir, &claim, target) {
            Ok(p) => p,
            Err(e) => {
                problems.push(e.to_string());
                continue;
            }
        };
        let signer = catalog_signer(&read_capped(&package.catalog, MAX_CATALOG_SIZE)?);
        if windows_trust(signer) < windows_trust(expect.signer) {
            problems.push(format!(
                "{}: the catalog carries a {signer:?} signature, but the source claimed {:?}",
                package.catalog.display(),
                expect.signer
            ));
            continue;
        }
        return Ok(VerifiedDriver { package, signer });
    }
    Err(SourceError::Verification(if problems.is_empty() {
        format!("no INF in the package lists {hwid}")
    } else {
        problems.join("; ")
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::extract::tests::temp_dir;

    /// A catalog file with an OSAttr for Windows 10 and the WHQL EKU.
    pub(crate) fn cat_bytes(whql: bool) -> Vec<u8> {
        let mut c = vec![0x30, 0x82, 0x01, 0x00];
        // "OSAttr" in UTF-16LE, then the value as SDIO's scanner expects it.
        for ch in "OSAttr".encode_utf16() {
            c.extend_from_slice(&ch.to_le_bytes());
        }
        c.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for ch in "2:10.0".encode_utf16() {
            c.extend_from_slice(&ch.to_le_bytes());
        }
        c.extend_from_slice(&[0, 0]);
        if whql {
            c.extend_from_slice(&[
                0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x03, 0x05,
            ]);
        } else {
            c.extend_from_slice(&[
                0x06, 0x0B, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x03, 0x05, 0x01,
            ]);
        }
        c
    }

    pub(crate) const INF: &str = "[Version]\r\nClass=Net\r\nClassGuid={4D36E972-E325-11CE-BFC1-08002BE10318}\r\n\
        Provider=%P%\r\nCatalogFile.NTamd64=x.cat\r\nDriverVer=03/01/2021,6.0.9126.1\r\n\
        [Manufacturer]\r\n%P%=M,NTamd64.10.0\r\n\
        [M.NTamd64.10.0]\r\nD=I,PCI\\VEN_1&DEV_2&SUBSYS_3\r\n[I.NT]\r\n[Strings]\r\nP=\"Acme Corp.\"\r\n";

    pub(crate) fn package(whql: bool) -> PathBuf {
        let dir = temp_dir("pkg");
        fs::create_dir_all(dir.join("x64")).unwrap();
        fs::write(dir.join("x64/net.inf"), INF).unwrap();
        fs::write(dir.join("x64/x.cat"), cat_bytes(whql)).unwrap();
        fs::write(dir.join("other.inf"), "[Version]\r\n").unwrap();
        dir
    }

    fn expect() -> Expect {
        Expect {
            hardware_id: HardwareId::new(r"PCI\VEN_1&DEV_2&SUBSYS_3").unwrap(),
            version: VersionRule::Exact(Some("6.0.9126.1".parse().unwrap())),
            date: DateRule::About(Some(DriverDate::new(2021, 3, 2).unwrap())),
            provider: Some("ACME CORP.".into()),
            signer: SignerClass::Whql,
            folder: None,
        }
    }

    #[test]
    fn lists_ids_exactly_or_by_prefix() {
        let dir = package(true);
        let exact = |ids: &[&str]| infs_listing(&dir, ids).unwrap();
        let prefix = |ids: &[&str]| infs_listing_prefixes(&dir, ids).unwrap();
        let hit = vec![(r"x64\net.inf".to_owned(), 1)];
        assert_eq!(exact(&[r"PCI\VEN_1&DEV_2&SUBSYS_3"]), hit);
        assert!(exact(&[r"PCI\VEN_1&DEV_2"]).is_empty());
        assert_eq!(prefix(&[r"PCI\VEN_1&DEV_2"]), hit);
        assert_eq!(prefix(&[r"PCI\VEN_1&DEV_2&SUBSYS_3"]), hit);
        // Only at an `&` boundary.
        assert!(prefix(&[r"PCI\VEN_1&DEV_"]).is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn accepts_the_claimed_package() {
        let dir = package(true);
        let v = verify_dir(&dir, &expect(), &Target::windows_x64(26100)).unwrap();
        assert!(v.package.inf.ends_with("net.inf"));
        assert_eq!(v.signer, SignerClass::Whql);
        assert_eq!(v.package.provider.as_deref(), Some("Acme Corp."));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_lies() {
        let dir = package(true);
        let t = Target::windows_x64(26100);
        let mut e = expect();
        e.version = VersionRule::Exact(Some("7.0.0.0".parse().unwrap()));
        assert!(
            verify_dir(&dir, &e, &t)
                .unwrap_err()
                .to_string()
                .contains("version")
        );
        let mut e = expect();
        e.date = DateRule::About(Some(DriverDate::new(2021, 3, 5).unwrap()));
        assert!(verify_dir(&dir, &e, &t).is_err());
        let mut e = expect();
        e.hardware_id = HardwareId::new(r"PCI\VEN_1&DEV_9").unwrap();
        assert!(
            verify_dir(&dir, &e, &t)
                .unwrap_err()
                .to_string()
                .contains("no INF")
        );
        let mut e = expect();
        e.provider = Some("Someone Else".into());
        assert!(verify_dir(&dir, &e, &t).is_err());
        let _ = fs::remove_dir_all(dir);
        // An INF with no Provider cannot match a source that named one.
        let dir = package(true);
        fs::write(dir.join("x64/net.inf"), INF.replace("Provider=%P%\r\n", "")).unwrap();
        let err = verify_dir(&dir, &expect(), &t).unwrap_err().to_string();
        assert!(err.contains("no Provider"), "{err}");
        let mut e = expect();
        e.provider = None;
        assert!(verify_dir(&dir, &e, &t).is_ok());
        let _ = fs::remove_dir_all(dir);
        // Attestation-only catalog when the source claimed WHQL: accepted
        // (matching core policy's Windows trust tier) and classified honestly
        // as Attestation rather than WHQL.
        let dir = package(false);
        let v = verify_dir(&dir, &expect(), &t).unwrap();
        assert_eq!(v.signer, SignerClass::Attestation);
        let _ = fs::remove_dir_all(dir);
        // Catalog with neither WHQL nor Attestation EKU is still refused.
        let dir = package(false);
        let mut unknown_cat = vec![0x30, 0x82, 0x01, 0x00];
        for ch in "OSAttr".encode_utf16() {
            unknown_cat.extend_from_slice(&ch.to_le_bytes());
        }
        unknown_cat.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for ch in "2:10.0".encode_utf16() {
            unknown_cat.extend_from_slice(&ch.to_le_bytes());
        }
        unknown_cat.extend_from_slice(&[0, 0]);
        fs::write(dir.join("x64/x.cat"), unknown_cat).unwrap();
        let err = verify_dir(&dir, &expect(), &t).unwrap_err().to_string();
        assert!(err.contains("Unknown"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn date_rules() {
        let d = |y, m, dd| Some(DriverDate::new(y, m, dd).unwrap());
        let latest = DriverDate::new(2026, 9, 30).unwrap();
        assert!(check_date(DateRule::Before { latest, days: 90 }, d(2026, 9, 18)).is_ok());
        assert!(check_date(DateRule::Before { latest, days: 90 }, d(2026, 10, 5)).is_err());
        assert!(check_date(DateRule::Before { latest, days: 90 }, d(2026, 1, 1)).is_err());
        assert!(check_date(DateRule::About(d(2021, 3, 1)), d(2021, 2, 28)).is_ok());
        assert!(check_date(DateRule::About(d(2021, 3, 1)), d(2021, 2, 27)).is_err());
        assert_eq!(days(DriverDate::new(1970, 1, 1).unwrap()), 0);
        assert_eq!(days(DriverDate::new(2000, 3, 1).unwrap()), 11_017);
    }
}
