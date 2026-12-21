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
    inf::{self, MAX_INF_SIZE},
    matcher::{Arch, Target, decor_score, os_attr_allows, section_type},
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

/// Whether a models-section decoration (`NTamd64.10.0...19041`, the text
/// after the models name) applies to `t`, read strictly the way Windows
/// reads a TargetOSVersion: `NT[arch][.major[.minor[.producttype[.suite
/// [.build]]]]]`. Anything else (unknown text, another architecture, a newer
/// version or build, a server-only product type) does not apply. SDIO's
/// table lookup is lenient here (an unknown decoration counts like an
/// undecorated one); the install-time check must not be.
#[must_use]
pub fn decoration_applies(decoration: &[u8], t: &Target) -> bool {
    let Ok(d) = std::str::from_utf8(decoration) else {
        return false;
    };
    let d = d.trim().to_ascii_lowercase();
    let Some(rest) = d.strip_prefix("nt") else {
        return false;
    };
    let mut parts = rest.split('.');
    let arch = parts.next().unwrap_or("");
    let arch_ok = match arch {
        "" => true,
        "amd64" => t.arch == Arch::Amd64,
        "x86" => t.arch == Arch::X86,
        _ => false, // arm, arm64, ia64, or garbage
    };
    if !arch_ok {
        return false;
    }
    let num = |s: Option<&str>| -> Result<Option<i64>, ()> {
        match s.map(str::trim) {
            None | Some("") => Ok(None),
            Some(s) => {
                let v = match s.strip_prefix("0x") {
                    Some(h) => i64::from_str_radix(h, 16),
                    None => s.parse(),
                };
                v.map(Some).map_err(|_| ())
            }
        }
    };
    let (Ok(major), Ok(minor), Ok(product), Ok(_suite), Ok(build)) = (
        num(parts.next()),
        num(parts.next()),
        num(parts.next()),
        num(parts.next()),
        num(parts.next()),
    ) else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let os_major = if t.major == 11 {
        10
    } else {
        i64::from(t.major)
    };
    let wanted = (major.unwrap_or(0), minor.unwrap_or(0));
    if wanted > (os_major, i64::from(t.minor)) {
        return false;
    }
    // VER_NT_WORKSTATION = 1; Detent runs on client Windows.
    if product.is_some_and(|p| p != 1) {
        return false;
    }
    build.is_none_or(|b| b <= i64::from(t.build))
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

/// Bytes as text: ASCII as is, other bytes as Latin-1 (INF text is in the
/// ANSI code page; only display strings are non-ASCII in practice).
pub(crate) fn text(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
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
        // A folder on the way must be a real one: a link (or junction)
        // would lead outside the package.
        if i < last {
            let kind = found
                .file_type()
                .map_err(|e| PackError::io(found.path(), e))?;
            if !kind.is_dir() || kind.is_symlink() {
                return Err(PackError::Mismatch(format!(
                    "{rel} is not inside a plain folder of the package"
                )));
            }
        }
        cur = found.path();
    }
    let meta = fs::symlink_metadata(&cur).map_err(|e| PackError::io(&cur, e))?;
    if !meta.is_file() {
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
    // manufacturer, those with the best decoration score (0 = not for us).
    let mut ids: Vec<Vec<u8>> = Vec::new();
    for m in &parsed.manufacturers {
        let score = |pos: usize| {
            if pos == 0 {
                return 1; // the undecorated section
            }
            let decoration = m.sections.get(pos).map_or(&[][..], Vec::as_slice);
            if !decoration_applies(decoration, target) {
                return 0;
            }
            // SDIO's table orders the ones that apply (most specific wins);
            // one it doesn't know still applies, least specifically.
            match section_type(&m.section_name(pos)) {
                Some(t) => decor_score(Some(t), target),
                None => 1,
            }
        };
        let best = (0..m.sections.len()).map(score).max().unwrap_or(0);
        if best == 0 {
            continue;
        }
        for model in m.models.iter().filter(|md| score(md.sect_pos) == best) {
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
            "ntcore",
            "foo",
            "NTamd64.ten",
            "NTamd64.10.0.1.0.1.9",
        ] {
            assert!(!decoration_applies(bad.as_bytes(), &t), "{bad:?}");
        }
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
