//! **Index by content**, for vendors whose model-based package lists name
//! no hardware ids (motherboard support pages, first of all ASUS's).
//!
//! A package (a URL with the vendor's SHA-256) is downloaded once, unpacked
//! without running anything ([`unpack`]), and every INF in it becomes an
//! [`InfRecord`]: its path in the package, the hardware ids its models
//! sections list, the OS ranges their decorations allow, `DriverVer`,
//! provider and class. The records are kept in
//! `work_dir/content/<sha256>.json`, so a package is downloaded and read
//! again only when the vendor publishes a new one (a new hash). A package
//! that cannot be unpacked, or holds no INF, is remembered as
//! [`Content::Unsliceable`] with the reason.
//!
//! [`unpack`] handles a ZIP, a cabinet, a 7z archive (alone, behind a
//! self-extractor stub or appended to an EXE) and an Inno Setup installer;
//! EXEs and ZIPs **inside** a ZIP are unpacked once more, next to
//! themselves (vendors often zip an installer). Anything else (MSI,
//! InstallShield, NSIS) is not unpacked.
//!
//! [`slice`] cuts an offer's bundle: the package is downloaded again
//! (checked against the same SHA-256), unpacked the same way, and the INF
//! at the recorded path is bundled. Packages are not kept between indexing
//! and fetching; they can be gigabytes.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use detent_catalog::{
    embedded::{extract_appended_7z, extract_embedded_cab, extract_inno, find_embedded_cab},
    extract::{MAX_EXTRACT_BYTES, MAX_EXTRACT_FILES, extract_cab, safe_relative},
    net::AllowList,
};
use detent_core::{
    ids::{ClassGuid, HardwareId},
    version::{DriverDate, DriverVersion},
};
use detent_depot_proto::{Provenance, UpstreamKind};
use detent_wu::inf::{Inf, decode, version_info};
use serde::{Deserialize, Serialize};

use super::{
    catalog::shared::{self, JsonState, Scratch},
    oem,
};
use crate::{
    bundle::{write_bundle, write_bundle_infs},
    source::{Bundle, Ctx, OsRange, SourceError},
};

/// Most INFs read from one package.
pub(crate) const MAX_INFS: usize = 500;
/// Most nested installers unpacked inside one ZIP.
const MAX_NESTED: usize = 16;
/// The Firmware device class.
const FIRMWARE_CLASS: &str = "{f2e7dd72-6468-4e36-b6f1-6488f42c1b52}";

/// A vendor package to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Package {
    /// HTTPS URL on the vendor's allow-list.
    pub(crate) url: String,
    /// Lowercase hex SHA-256 the vendor publishes.
    pub(crate) sha256: String,
    /// Size the vendor publishes, if exact.
    pub(crate) size: Option<u64>,
}

/// One INF found in a package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InfRecord {
    /// Path in the unpacked package, `/`-separated.
    pub(crate) path: String,
    /// Hardware and compatible ids its models sections list.
    pub(crate) hardware_ids: Vec<HardwareId>,
    /// Per architecture, from the lowest build a decoration allows.
    pub(crate) os: Vec<OsRange>,
    /// `DriverVer` version.
    pub(crate) version: Option<DriverVersion>,
    /// `DriverVer` date.
    pub(crate) date: Option<DriverDate>,
    /// `Provider`.
    pub(crate) provider: Option<String>,
    /// `ClassGuid`.
    pub(crate) class_guid: Option<ClassGuid>,
    /// Firmware (by class or a `UEFI\` id).
    pub(crate) firmware: bool,
    /// The first device description, else the file name.
    pub(crate) title: String,
}

/// What a package holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Content {
    /// Its INFs.
    Infs(Vec<InfRecord>),
    /// It cannot be read without running it, or holds no driver.
    Unsliceable(String),
}

/// `(arch, min_build)` a models-section decoration (lower case, without the
/// section name) allows; `arch` `None` for any. `None` for one Detent
/// can't use (IA64, ARM32, server-only).
fn decoration_range(decoration: &str) -> Option<(Option<&'static str>, i32)> {
    if decoration.is_empty() {
        return Some((None, 0));
    }
    let rest = decoration.strip_prefix("nt")?;
    let mut parts = rest.split('.');
    let arch = match parts.next().unwrap_or("") {
        "" => None,
        "amd64" => Some("amd64"),
        "x86" => Some("x86"),
        "arm64" => Some("arm64"),
        _ => return None,
    };
    let num = |p: Option<&str>| -> Option<Option<u32>> {
        match p.map(str::trim) {
            None | Some("") => Some(None),
            Some(s) => match s.strip_prefix("0x") {
                Some(h) => u32::from_str_radix(h, 16).ok().map(Some),
                None => s.parse().ok().map(Some),
            },
        }
    };
    let major = num(parts.next())?;
    let _minor = num(parts.next())?;
    let product = num(parts.next())?;
    let _suite = num(parts.next())?;
    let build = num(parts.next())?;
    if parts.next().is_some() || product.is_some_and(|p| p != 1) {
        return None;
    }
    let build = match build {
        Some(b) => i32::try_from(b).ok()?,
        None if major.is_some_and(|m| m >= 10) => 10240,
        None => 0,
    };
    Some((arch, build))
}

/// The record for the INF text at `path` in a package, if it lists any
/// usable hardware id.
pub(crate) fn inf_record(path: &str, text: &str) -> Option<InfRecord> {
    let inf = Inf::parse(text);
    let v = version_info(&inf);
    let mut ranges: BTreeMap<&'static str, i32> = BTreeMap::new();
    let mut ids: Vec<HardwareId> = Vec::new();
    let mut title: Option<String> = None;
    for line in inf.section("Manufacturer") {
        let Some(models) = line.values.first().map(|m| inf.substitute(m)) else {
            continue;
        };
        let decorations: Vec<String> = if line.values.len() > 1 {
            line.values[1..]
                .iter()
                .map(|d| d.trim().to_ascii_lowercase())
                .collect()
        } else {
            vec![String::new()]
        };
        for d in decorations {
            let Some((arch, build)) = decoration_range(&d) else {
                continue;
            };
            let section = if d.is_empty() {
                models.clone()
            } else {
                format!("{models}.{d}")
            };
            let mut any = false;
            for m in inf.section(&section) {
                for id in m.values.iter().skip(1) {
                    let id = inf.substitute(id);
                    if let Some(h) = oem::vendor_hwid(&id) {
                        any = true;
                        if !ids.contains(&h) {
                            ids.push(h);
                        }
                    }
                }
                if title.is_none() {
                    title = m
                        .key
                        .as_deref()
                        .map(|k| inf.substitute(k))
                        .filter(|t| !t.trim().is_empty());
                }
            }
            if any {
                let arches: &[&'static str] = match arch {
                    Some(a) => &[a][..],
                    None => &["amd64", "x86", "arm64"],
                };
                for a in arches {
                    let min = ranges.entry(a).or_insert(build);
                    *min = (*min).min(build);
                }
            }
        }
    }
    if ids.is_empty() {
        return None;
    }
    let firmware = v
        .class_guid
        .as_ref()
        .is_some_and(|g| g.as_str() == FIRMWARE_CLASS)
        || v.class
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case("firmware"))
        || ids.iter().any(|h| h.as_str().starts_with("UEFI\\"));
    let file = path.rsplit('/').next().unwrap_or(path);
    Some(InfRecord {
        path: path.to_owned(),
        hardware_ids: ids,
        os: ranges
            .into_iter()
            .map(|(arch, min_build)| OsRange {
                arch: arch.into(),
                min_build,
                max_build: 0,
            })
            .collect(),
        version: v.version,
        date: v.date,
        provider: v.provider,
        class_guid: v.class_guid,
        firmware,
        title: title
            .unwrap_or_else(|| file.to_owned())
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect(),
    })
}

/// Every INF below `dir` (at most [`MAX_INFS`], links not followed), as
/// records, sorted by path.
pub(crate) fn inf_records(dir: &Path) -> Result<Vec<InfRecord>, SourceError> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    let mut seen = 0usize;
    while let Some((d, rel)) = stack.pop() {
        for e in fs::read_dir(&d)? {
            let e = e?;
            seen += 1;
            if seen > MAX_EXTRACT_FILES * 2 {
                return Err(SourceError::BadData(
                    "the package holds too many files".into(),
                ));
            }
            let t = e.file_type()?;
            let Some(name) = e.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let r = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if t.is_dir() {
                stack.push((e.path(), r));
            } else if t.is_file() && name.to_ascii_lowercase().ends_with(".inf") {
                if out.len() >= MAX_INFS {
                    return Ok(out);
                }
                let bytes = oem::read_capped(&e.path(), crate::bundle::MAX_INF_BYTES)?;
                out.extend(inf_record(&r, &decode(&bytes)));
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Extracts a ZIP into a fresh `dest`, with the usual name and size checks.
fn extract_zip(zip: &Path, dest: &Path, cancel: &AtomicBool) -> Result<(), SourceError> {
    let bad = |m: String| SourceError::BadData(format!("ZIP: {m}"));
    let mut a = zip::ZipArchive::new(fs::File::open(zip)?).map_err(|e| bad(e.to_string()))?;
    if a.len() > MAX_EXTRACT_FILES {
        return Err(bad("too many files".into()));
    }
    fs::create_dir_all(dest)?;
    let mut total = 0u64;
    for i in 0..a.len() {
        if cancel.load(Ordering::Relaxed) {
            return Err(SourceError::Other("cancelled".into()));
        }
        let mut f = a.by_index(i).map_err(|e| bad(e.to_string()))?;
        if f.is_dir() {
            continue;
        }
        let name = f.name().map_err(|e| bad(e.to_string()))?.into_owned();
        if f.is_symlink() || f.encrypted() {
            return Err(bad(format!("{name:?} is a link or encrypted")));
        }
        let rel = safe_relative(&name).ok_or_else(|| bad(format!("unsafe file name {name:?}")))?;
        let path = dest.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let size = f.size();
        total = total.saturating_add(size);
        if total > MAX_EXTRACT_BYTES {
            return Err(bad("more data than the caps allow".into()));
        }
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        // At most the declared size plus one byte: a longer entry is caught.
        let n = io::copy(&mut (&mut f).take(size.saturating_add(1)), &mut out)?;
        if n != size {
            return Err(bad(format!("{name:?}: size differs from its header")));
        }
    }
    Ok(())
}

/// The first bytes of a file.
fn magic(path: &Path) -> Result<[u8; 6], SourceError> {
    let mut m = [0u8; 6];
    let mut f = fs::File::open(path)?;
    let n = f.read(&mut m)?;
    if n < 2 {
        return Err(SourceError::BadData("the package is empty".into()));
    }
    Ok(m)
}

/// Unpacks one archive or installer into a fresh `dest`. `Err(reason)` if
/// it is none this module can read without running it.
fn unpack_one(pkg: &Path, dest: &Path, cancel: &AtomicBool) -> Result<(), String> {
    let m = magic(pkg).map_err(|e| e.to_string())?;
    if m[..4] == *b"PK\x03\x04" {
        return extract_zip(pkg, dest, cancel).map_err(|e| e.to_string());
    }
    if m[..4] == *b"MSCF" {
        return extract_cab(pkg, dest, &|_, _| {}, cancel)
            .map(drop)
            .map_err(|e| e.to_string());
    }
    if m[..2] != *b"MZ" && m != [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C] {
        return Err("not a ZIP, cabinet, 7z archive or Windows installer".into());
    }
    let mut errors: Vec<String> = Vec::new();
    // A cabinet inside the EXE.
    let len = fs::metadata(pkg).map_err(|e| e.to_string())?.len();
    let mut f = io::BufReader::new(fs::File::open(pkg).map_err(|e| e.to_string())?);
    if matches!(find_embedded_cab(&mut f, len), Ok(Some(_))) {
        match extract_embedded_cab(pkg, dest, &|_, _| {}, cancel) {
            Ok(_) => return Ok(()),
            Err(e) => errors.push(format!("cabinet: {e}")),
        }
    }
    drop(f);
    // An Inno Setup installer (the parser refuses anything else at once).
    match extract_inno(pkg, dest, &|_, _| {}, cancel) {
        Ok(files) if files.ambiguous.is_empty() => return Ok(()),
        Ok(files) => errors.push(format!(
            "Inno Setup: {} files chosen at run time",
            files.ambiguous.len()
        )),
        Err(e) => errors.push(format!("Inno Setup: {e}")),
    }
    // A 7z archive behind a stub or appended.
    match extract_appended_7z(pkg, dest, &|_, _| {}, cancel) {
        Ok(_) => return Ok(()),
        Err(e) => errors.push(format!("7z: {e}")),
    }
    let _ = fs::remove_dir_all(dest);
    Err(format!(
        "an installer this depot cannot unpack without running it ({})",
        errors.join("; ")
    ))
}

/// Unpacks `pkg` into a fresh `dest`, and then once more every installer or
/// ZIP inside it, into `<name>.x/` next to it (failures there are
/// ignored: the outer package may well carry the driver itself).
pub(crate) fn unpack(pkg: &Path, dest: &Path, cancel: &AtomicBool) -> Result<(), String> {
    unpack_one(pkg, dest, cancel)?;
    let mut nested: Vec<PathBuf> = Vec::new();
    let mut stack = vec![dest.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(t) = e.file_type() else { continue };
            let p = e.path();
            if t.is_dir() {
                stack.push(p);
            } else if t.is_file()
                && p.extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| x.eq_ignore_ascii_case("exe") || x.eq_ignore_ascii_case("zip"))
            {
                nested.push(p);
            }
        }
    }
    nested.sort();
    for n in nested.into_iter().take(MAX_NESTED) {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let mut out = n.clone().into_os_string();
        out.push(".x");
        let out = PathBuf::from(out);
        if out.exists() {
            continue;
        }
        let _ = unpack_one(&n, &out, cancel);
    }
    Ok(())
}

/// Downloads `pkg` into `scratch` and checks it (blocking).
fn download(
    ctx: &Ctx,
    pkg: &Package,
    hosts: &AllowList,
    max: u64,
    scratch: &Scratch,
    cancel: &AtomicBool,
) -> Result<PathBuf, SourceError> {
    let file = scratch.path().join("package.bin");
    oem::download_checked(
        ctx,
        &pkg.url,
        hosts,
        &file,
        pkg.size,
        &pkg.sha256,
        max,
        cancel,
    )?;
    Ok(file)
}

/// What `pkg` holds: from the cache if it was read before, else downloaded
/// (at most `max` bytes), unpacked and read, then cached (blocking).
pub(crate) fn contents(
    ctx: &Ctx,
    pkg: &Package,
    hosts: &AllowList,
    max: u64,
    cancel: &AtomicBool,
) -> Result<Content, SourceError> {
    if oem::sha256_hex(&pkg.sha256).is_none() {
        return Err(SourceError::BadData(format!("{}: no SHA-256", pkg.url)));
    }
    let state = JsonState::new(ctx, &format!("content/{}.json", pkg.sha256));
    if let Some(c) = state.load::<Option<Content>>() {
        return Ok(c);
    }
    let scratch = Scratch::new(ctx, "content")?;
    let file = download(ctx, pkg, hosts, max, &scratch, cancel)?;
    let dir = scratch.path().join("x");
    let content = match unpack(&file, &dir, cancel) {
        Err(reason) => Content::Unsliceable(reason),
        Ok(()) => {
            fs::remove_file(&file)?;
            match inf_records(&dir)? {
                infs if infs.is_empty() => {
                    Content::Unsliceable("no driver INF in the package".into())
                }
                infs => Content::Infs(infs),
            }
        }
    };
    if cancel.load(Ordering::Relaxed) {
        return Err(SourceError::Other("cancelled".into()));
    }
    state.save(&Some(content.clone()))?;
    Ok(content)
}

/// Downloads `pkg` again, unpacks it and writes the bundle for its INF at
/// `inf_path` (blocking).
#[allow(clippy::too_many_arguments, reason = "one call site per upstream")]
pub(crate) fn slice(
    ctx: &Ctx,
    pkg: &Package,
    hosts: &AllowList,
    max: u64,
    inf_path: &str,
    offer_id: &str,
    upstream: UpstreamKind,
    cancel: &AtomicBool,
) -> Result<Bundle, SourceError> {
    let rel = safe_relative(inf_path)
        .ok_or_else(|| SourceError::BadData(format!("unsafe INF path {inf_path:?}")))?;
    let scratch = Scratch::new(ctx, "content-fetch")?;
    let file = download(ctx, pkg, hosts, max, &scratch, cancel)?;
    let dir = scratch.path().join("x");
    unpack(&file, &dir, cancel).map_err(SourceError::BadData)?;
    fs::remove_file(&file)?;
    let inf = dir.join(rel);
    if !inf.is_file() {
        return Err(SourceError::BadData(format!(
            "{inf_path} is no longer in the package"
        )));
    }
    write_bundle(
        &ctx.shelf_dir,
        &inf,
        offer_id,
        upstream,
        Provenance {
            source: pkg.url.clone(),
            upstream_sha256: Some(pkg.sha256.clone()),
            fetched_at: shared::now_rfc3339(),
        },
    )
}

/// Downloads `pkg` and writes the bundle for the INF that lists `hwids`
/// for `arch` (blocking): for packages whose list names the devices.
#[allow(clippy::too_many_arguments, reason = "one call site per upstream")]
pub(crate) fn slice_for_ids(
    ctx: &Ctx,
    pkg: &Package,
    hosts: &AllowList,
    max: u64,
    hwids: &[HardwareId],
    arch: &str,
    offer_id: &str,
    upstream: UpstreamKind,
    cancel: &AtomicBool,
) -> Result<Bundle, SourceError> {
    let scratch = Scratch::new(ctx, "content-fetch")?;
    let file = download(ctx, pkg, hosts, max, &scratch, cancel)?;
    let dir = scratch.path().join("x");
    unpack(&file, &dir, cancel).map_err(SourceError::BadData)?;
    fs::remove_file(&file)?;
    let infs = oem::pick_infs_for_arch(&dir, hwids, arch)?.ok_or_else(|| {
        SourceError::BadData(format!(
            "no INF in the package lists the offer's devices for {arch}"
        ))
    })?;
    write_bundle_infs(
        &ctx.shelf_dir,
        &infs,
        offer_id,
        upstream,
        Provenance {
            source: pkg.url.clone(),
            upstream_sha256: Some(pkg.sha256.clone()),
            fetched_at: shared::now_rfc3339(),
        },
    )
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    const INF: &str = r#"[Version]
Signature="$WINDOWS NT$"
Class=Net
ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}
Provider=%Intel%
DriverVer=11/28/2025,2.1.5.7
CatalogFile=e2f.cat
[Manufacturer]
%Intel%=Intel,NTamd64.10.0...19041,NTarm64,NTia64
[Intel.NTamd64.10.0...19041]
%I225%=Inst,PCI\VEN_8086&DEV_15F3&SUBSYS_00008086,PCI\VEN_8086&DEV_15F3
[Intel.NTarm64]
%I225%=Inst,PCI\VEN_8086&DEV_15F3
[Intel.NTia64]
%I225%=Inst,PCI\VEN_8086&DEV_0BAD
[Strings]
Intel="Intel"
I225="Intel(R) Ethernet Controller I225-V"
"#;

    #[test]
    fn an_inf_becomes_a_record() {
        let r = inf_record("LAN/x64/e2f.inf", INF).unwrap();
        assert_eq!(
            r.hardware_ids
                .iter()
                .map(HardwareId::as_str)
                .collect::<Vec<_>>(),
            [
                "PCI\\VEN_8086&DEV_15F3&SUBSYS_00008086",
                "PCI\\VEN_8086&DEV_15F3"
            ]
        );
        assert_eq!(
            r.os,
            [
                OsRange {
                    arch: "amd64".into(),
                    min_build: 19041,
                    max_build: 0
                },
                OsRange {
                    arch: "arm64".into(),
                    min_build: 0,
                    max_build: 0
                }
            ]
        );
        assert_eq!(r.version.unwrap().to_string(), "2.1.5.7");
        assert_eq!(r.date.unwrap().to_string(), "2025-11-28");
        assert_eq!(r.provider.as_deref(), Some("Intel"));
        assert_eq!(r.title, "Intel(R) Ethernet Controller I225-V");
        assert!(!r.firmware);
        assert!(inf_record("x.inf", "[Version]\nClass=Net\n").is_none());
        let fw = INF.replace("Class=Net", "Class=Firmware");
        assert!(inf_record("x.inf", &fw).unwrap().firmware);
    }

    #[test]
    fn decorations() {
        assert_eq!(decoration_range(""), Some((None, 0)));
        assert_eq!(decoration_range("ntamd64"), Some((Some("amd64"), 0)));
        assert_eq!(
            decoration_range("ntamd64.10.0"),
            Some((Some("amd64"), 10240))
        );
        assert_eq!(
            decoration_range("ntamd64.10.0...22000"),
            Some((Some("amd64"), 22000))
        );
        assert_eq!(decoration_range("ntamd64.10.0.3"), None);
        assert_eq!(decoration_range("ntia64"), None);
    }

    fn zip_of(path: &Path, files: &[(&str, &[u8])]) {
        let mut z = zip::ZipWriter::new(fs::File::create(path).unwrap());
        for (n, b) in files {
            z.start_file(*n, zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(b).unwrap();
        }
        z.finish().unwrap();
    }

    #[test]
    fn zips_and_nested_zips_are_unpacked_and_read() {
        let root = tempfile::tempdir().unwrap();
        let inner = root.path().join("inner.zip");
        zip_of(&inner, &[("Driver/x64/e2f.inf", INF.as_bytes())]);
        let outer = root.path().join("pkg.zip");
        zip_of(
            &outer,
            &[
                ("readme.txt", b"hi"),
                ("Setup/drivers.zip", &fs::read(&inner).unwrap()),
            ],
        );
        let dir = root.path().join("x");
        unpack(&outer, &dir, &AtomicBool::new(false)).unwrap();
        let recs = inf_records(&dir).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].path, "Setup/drivers.zip.x/Driver/x64/e2f.inf");
        // An unknown format is unsliceable, with the reason.
        let odd = root.path().join("odd.msi");
        fs::write(&odd, b"\xD0\xCF\x11\xE0 msi").unwrap();
        assert!(unpack(&odd, &root.path().join("y"), &AtomicBool::new(false)).is_err());
        // A path that leaves the folder is refused.
        let evil = root.path().join("evil.zip");
        zip_of(&evil, &[("../evil.inf", INF.as_bytes())]);
        assert!(unpack(&evil, &root.path().join("z"), &AtomicBool::new(false)).is_err());
        assert!(!root.path().join("evil.inf").exists());
    }

    #[test]
    fn contents_are_cached_by_hash() {
        let root = tempfile::tempdir().unwrap();
        let ctx = Ctx {
            work_dir: root.path().join("work"),
            shelf_dir: root.path().join("shelf"),
            temp_dir: root.path().join("tmp"),
            user_agent: "test".into(),
            progress: crate::source::Progress::default(),
        };
        let sha = "ab".repeat(32);
        let cached = Content::Unsliceable("an MSI".into());
        JsonState::new(&ctx, &format!("content/{sha}.json"))
            .save(&Some(cached.clone()))
            .unwrap();
        let pkg = Package {
            url: "https://example.invalid/never-fetched.zip".into(),
            sha256: sha,
            size: None,
        };
        const NONE: AllowList = AllowList {
            service: "none",
            hosts: &[],
            suffixes: &[],
            upgrade_http: false,
        };
        assert_eq!(
            contents(&ctx, &pkg, &NONE, 1, &AtomicBool::new(false)).unwrap(),
            cached
        );
        let bad = Package {
            sha256: "x".into(),
            ..pkg
        };
        assert!(contents(&ctx, &bad, &NONE, 1, &AtomicBool::new(false)).is_err());
    }
}
