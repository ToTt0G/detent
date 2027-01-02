//! Slicing one driver package into a **bundle**: a deterministic zip of an
//! INF and every file it references, named by its SHA-256 and written to
//! the shelf.
//!
//! An upstream's fetcher extracts a payload into a temp folder, picks the
//! INF the offer is for and calls [`write_bundle`]. The zip holds, relative
//! to the INF's folder:
//!
//! - the INF itself, at the zip's root;
//! - every catalog any `CatalogFile*` key in `[Version]` names (at least one
//!   must be present, or the package could never be verified);
//! - every file any `[SourceDisksFiles*]` section names, for **every**
//!   architecture, below its disk's folder from `[SourceDisksNames*]`;
//! - every file a `CopyFiles` directive copies (`@file`, or the lines of the
//!   named file-list section), found through `[SourceDisksFiles*]` or else
//!   next to the INF;
//! - [`BUNDLE_MANIFEST`] (`detent-bundle.json`).
//!
//! Files the INF names that the package does not contain are left out:
//! vendors list files for other variants in one INF. A file that is present
//! but unreadable, a symlink, or a path that would leave the package (`..`,
//! a root, a drive, a reserved device name) is an error: the INF is
//! untrusted and a bundle must never carry anything from outside its
//! package. File names match case-insensitively, as they do on Windows.
//!
//! **Deterministic:** entries are sorted by name (the manifest last), every entry has the same
//! fixed timestamp (1980-01-01 00:00), Unix permissions `0644`, the same
//! deflate level and no extra fields, and the manifest is serialized from a
//! struct. The same files and the same manifest always give the same bytes,
//! so the same SHA-256. (The manifest's `fetched_at` differs between two
//! fetches of one offer, and so does the hash; that is intended.)
//!
//! The zip is written under a temp name on the shelf, hashed, then renamed
//! to `<shelf>/<sha256>.zip`, so a reader never sees a partial bundle. The
//! work is blocking file I/O: call it from `tokio::task::spawn_blocking`.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use detent_depot_proto::{BUNDLE_MANIFEST, BundleManifest, Provenance, UpstreamKind};
use detent_wu::inf::{Inf, decode};
use sha2::{Digest, Sha256};
use zip::{CompressionMethod, DateTime, System, ZipWriter, write::SimpleFileOptions};

use crate::source::{Bundle, SourceError, bundle_path};

/// Largest bundle, counting the files' uncompressed sizes.
pub const MAX_BUNDLE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Most files in one bundle (the manifest not counted).
pub const MAX_BUNDLE_FILES: usize = 20_000;
/// Most entries [`write_bundle`] looks at below the INF's folder while
/// resolving names (a whole extracted pack can sit there).
pub const MAX_SCANNED_ENTRIES: usize = 500_000;
/// Largest INF read.
pub const MAX_INF_BYTES: u64 = detent_wu::inf::MAX_INF_BYTES as u64;

/// Architecture decorations Windows uses on `SourceDisks*` sections.
const ARCHES: [&str; 5] = ["x86", "amd64", "arm64", "arm", "ia64"];

fn bad(msg: impl Into<String>) -> SourceError {
    SourceError::BadData(msg.into())
}

/// Writes the bundle for the INF at `inf_path` to `shelf`, with a manifest
/// naming `offer_id`, `upstream` and `provenance`. Returns the finished
/// bundle (an existing identical bundle is reused).
pub fn write_bundle(
    shelf: &Path,
    inf_path: &Path,
    offer_id: &str,
    upstream: UpstreamKind,
    provenance: Provenance,
) -> Result<Bundle, SourceError> {
    write_bundle_infs(
        shelf,
        &[inf_path.to_path_buf()],
        offer_id,
        upstream,
        provenance,
    )
}

/// Writes one bundle holding several INFs of one package (a vendor package
/// with an INF per device family) and the files each names. `infs[0]` is
/// the manifest's `inf` and must be usable; another INF that names no
/// catalog in the package is left out. Paths in the zip are relative to the
/// INFs' common folder; the manifest lists every INF in `infs` when there
/// is more than one.
pub fn write_bundle_infs(
    shelf: &Path,
    infs: &[PathBuf],
    offer_id: &str,
    upstream: UpstreamKind,
    provenance: Provenance,
) -> Result<Bundle, SourceError> {
    let first = infs.first().ok_or_else(|| bad("no INF to bundle"))?;
    let mut root = first
        .parent()
        .ok_or_else(|| bad("the INF has no folder"))?
        .to_path_buf();
    for p in &infs[1..] {
        while !p.starts_with(&root) {
            root = root
                .parent()
                .ok_or_else(|| bad("the INFs share no folder"))?
                .to_path_buf();
        }
    }
    let tree = Tree::scan(&root)?;
    // Zip name → (path on disk, size). Keyed by the zip name; names that
    // differ only in case are one Windows file.
    let mut files: BTreeMap<String, (PathBuf, u64)> = BTreeMap::new();
    let mut seen_lower: HashMap<String, String> = HashMap::new();
    let mut names: Vec<String> = Vec::new();
    for (i, inf_path) in infs.iter().enumerate() {
        match inf_files(&root, &tree, inf_path) {
            Ok((name, list)) => {
                if names.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
                    continue;
                }
                for (zip, path, size) in list {
                    let lower = zip.to_ascii_lowercase();
                    if lower == BUNDLE_MANIFEST {
                        return Err(bad(format!(
                            "the package has a file named {BUNDLE_MANIFEST}"
                        )));
                    }
                    if seen_lower.insert(lower, zip.clone()).is_none() {
                        if files.len() >= MAX_BUNDLE_FILES {
                            return Err(bad(format!("more than {MAX_BUNDLE_FILES} files")));
                        }
                        files.insert(zip, (path, size));
                    }
                }
                names.push(name);
            }
            Err(e) if i == 0 => return Err(e),
            Err(e) => tracing::warn!("{offer_id}: left out {}: {e}", inf_path.display()),
        }
    }
    let total: u64 = files.values().map(|(_, s)| *s).sum();
    if total > MAX_BUNDLE_BYTES {
        return Err(bad(format!("{total} bytes is over the bundle limit")));
    }

    let inf = names[0].clone();
    let manifest = BundleManifest {
        offer_id: offer_id.to_owned(),
        upstream,
        inf,
        infs: if names.len() > 1 { names } else { Vec::new() },
        provenance,
    };
    std::fs::create_dir_all(shelf)?;
    let tmp = tempfile::Builder::new()
        .prefix(".partial-")
        .suffix(".zip")
        .tempfile_in(shelf)?;
    write_zip(tmp.as_file(), &files, &manifest)?;
    let (sha256, size_bytes) = hash_file(tmp.path())?;
    let path = bundle_path(shelf, &sha256);
    if path.exists() {
        // Same bytes already on the shelf; the temp file goes with `tmp`.
        return Ok(Bundle {
            sha256,
            size_bytes,
            path,
        });
    }
    tmp.persist(&path).map_err(|e| SourceError::Io(e.error))?;
    Ok(Bundle {
        sha256,
        size_bytes,
        path,
    })
}

/// An INF's zip name, and (zip name, path, size) of it and each file it names.
type InfFiles = (String, Vec<(String, PathBuf, u64)>);

/// The INF at `inf_path` (below `root`, scanned as `tree`) and every file
/// it names that the package has: (the INF's zip name, (zip name, path,
/// size) of each file, the INF first). An error if it names no catalog, or
/// if `[SourceDisksFiles*]` names files and none of them are in the package.
fn inf_files(root: &Path, tree: &Tree, inf_path: &Path) -> Result<InfFiles, SourceError> {
    let shown = inf_path.display().to_string();
    let meta = std::fs::symlink_metadata(inf_path)?;
    if !meta.is_file() || meta.len() > MAX_INF_BYTES {
        return Err(bad(format!("{shown} is not a usable INF file")));
    }
    // The INF's folder below the root, as zip path components.
    let folder: Rel = inf_path
        .parent()
        .and_then(|p| p.strip_prefix(root).ok())
        .ok_or_else(|| bad(format!("{shown} is outside the package")))?
        .components()
        .map(|c| c.as_os_str().to_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or_else(|| bad(format!("{shown}: a folder name is not valid UTF-8")))?;
    let file = inf_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| bad("the INF's file name is not valid UTF-8"))?;
    let mut name_parts = folder.clone();
    name_parts.push(file.to_owned());
    let name = name_parts.join("/");
    let inf = Inf::parse(&decode(&std::fs::read(inf_path)?));
    let mut out = vec![(name.clone(), inf_path.to_path_buf(), meta.len())];
    let mut catalogs = 0usize;
    let mut source_named = 0usize;
    let mut source_found = 0usize;
    for (rel, kind) in references(&inf)? {
        if kind == RefKind::SourceFile {
            source_named += 1;
        }
        let mut full = folder.clone();
        full.extend(rel);
        if let Some((zip, path, size)) = tree.find(&full) {
            match kind {
                RefKind::Catalog => catalogs += 1,
                RefKind::SourceFile => source_found += 1,
                RefKind::CopiedFile => {}
            }
            out.push((zip, path, size));
        }
    }
    if catalogs == 0 {
        return Err(bad(format!(
            "{name}: no catalog (.cat) it names is in the package"
        )));
    }
    if source_named > 0 && source_found == 0 {
        return Err(bad(format!(
            "{name}: none of the source files it names are in the package"
        )));
    }
    Ok((name, out))
}

/// A package-relative path a directive names, as safe components.
type Rel = Vec<String>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefKind {
    Catalog,
    SourceFile,
    CopiedFile,
}

/// Everything the INF references: `(path, kind)`, in no particular order
/// and possibly with repeats.
fn references(inf: &Inf) -> Result<Vec<(Rel, RefKind)>, SourceError> {
    fn push(rel: Rel, kind: RefKind, out: &mut Vec<(Rel, RefKind)>) -> Result<(), SourceError> {
        if out.len() >= MAX_BUNDLE_FILES * 4 {
            return Err(bad("the INF names too many files"));
        }
        out.push((rel, kind));
        Ok(())
    }
    let mut out: Vec<(Rel, RefKind)> = Vec::new();

    for l in inf.section("Version") {
        let Some(k) = l.key.as_deref() else { continue };
        if !k.to_ascii_lowercase().starts_with("catalogfile") {
            continue;
        }
        let Some(v) = l.values.first() else { continue };
        let name = inf.substitute(v);
        let rel =
            safe_components(&name).ok_or_else(|| bad(format!("unsafe catalog name {name:?}")))?;
        if !rel.is_empty() {
            push(rel, RefKind::Catalog, &mut out)?;
        }
    }

    // `[SourceDisksNames(.arch)]`: (arch, disk id) → folder.
    let mut disks: HashMap<(String, String), String> = HashMap::new();
    let mut by_name: HashSet<String> = HashSet::new();
    let decorations: Vec<String> = std::iter::once(String::new())
        .chain(ARCHES.iter().map(|a| format!(".{a}")))
        .collect();
    for deco in &decorations {
        for l in inf.section(&format!("SourceDisksNames{deco}")) {
            if let Some(k) = l.key.as_deref() {
                let folder = l
                    .values
                    .get(3)
                    .map(|p| inf.substitute(p))
                    .unwrap_or_default();
                disks
                    .entry((deco.clone(), k.trim().to_ascii_lowercase()))
                    .or_insert(folder);
            }
        }
    }
    for deco in &decorations {
        for l in inf.section(&format!("SourceDisksFiles{deco}")) {
            let Some(name) = l.key.as_deref().map(|k| inf.substitute(k)) else {
                continue;
            };
            let disk = l
                .values
                .first()
                .map_or("", String::as_str)
                .trim()
                .to_ascii_lowercase();
            // Undecorated `[SourceDisksFiles]` applies on every architecture,
            // where Windows looks up `disk` in `[SourceDisksNames.<arch>]`
            // before `[SourceDisksNames]` (AMD's display INF puts all files
            // in `[SourceDisksFiles]` and their folder in
            // `[SourceDisksNames.amd64]`).
            let mut folders: Vec<&str> = Vec::new();
            if deco.is_empty() {
                for d in &decorations {
                    if let Some(f) = disks.get(&(d.clone(), disk.clone()))
                        && !folders.iter().any(|p| p.eq_ignore_ascii_case(f))
                    {
                        folders.push(f.as_str());
                    }
                }
                if folders.is_empty() {
                    folders.push("");
                }
            } else {
                let f = disks
                    .get(&(deco.clone(), disk.clone()))
                    .or_else(|| disks.get(&(String::new(), disk)))
                    .map_or("", String::as_str);
                folders.push(f);
            }
            let sub = l
                .values
                .get(1)
                .map(|s| inf.substitute(s))
                .unwrap_or_default();
            let unsafe_name = || bad(format!("unsafe source file {name:?}"));
            let sub_rel = safe_components(&sub).ok_or_else(unsafe_name)?;
            let file = safe_components(&name).ok_or_else(unsafe_name)?;
            if file.is_empty() {
                continue;
            }
            if let Some(last) = file.last() {
                by_name.insert(last.to_ascii_lowercase());
            }
            for folder in folders {
                let mut rel = safe_components(folder).ok_or_else(unsafe_name)?;
                rel.extend(sub_rel.iter().cloned());
                rel.extend(file.iter().cloned());
                push(rel, RefKind::SourceFile, &mut out)?;
            }
        }
    }

    // `CopyFiles = @file | list-section, ...` in any section.
    let mut copied: Vec<String> = Vec::new();
    for sec in inf.section_names() {
        for l in inf.section(sec) {
            if !l
                .key
                .as_deref()
                .is_some_and(|k| k.eq_ignore_ascii_case("CopyFiles"))
            {
                continue;
            }
            for v in &l.values {
                let v = inf.substitute(v);
                let v = v.trim();
                if let Some(file) = v.strip_prefix('@') {
                    copied.push(file.trim().to_owned());
                } else if !v.is_empty() {
                    for fl in inf.section(v) {
                        // `dest[,source][,temp][,flags]`; a key means this
                        // is not a file-list line.
                        if fl.key.is_some() {
                            continue;
                        }
                        let dest = fl.values.first().map(|s| inf.substitute(s));
                        let src = fl
                            .values
                            .get(1)
                            .map(|s| inf.substitute(s))
                            .filter(|s| !s.trim().is_empty());
                        if let Some(name) = src.or(dest) {
                            copied.push(name.trim().to_owned());
                        }
                        if copied.len() > MAX_BUNDLE_FILES * 4 {
                            return Err(bad("the INF copies too many files"));
                        }
                    }
                }
            }
        }
    }
    for name in copied {
        let file =
            safe_components(&name).ok_or_else(|| bad(format!("unsafe copied file {name:?}")))?;
        let Some(last) = file.last() else { continue };
        // Files listed in `[SourceDisksFiles*]` were already resolved with
        // every architecture's disk folder above; `CopyFiles` only adds
        // files that sit next to the INF without a `SourceDisksFiles` line.
        if !by_name.contains(&last.to_ascii_lowercase()) {
            push(file, RefKind::CopiedFile, &mut out)?;
        }
    }
    Ok(out)
}

/// Whether `stem` is a DOS device name Win32 opens instead of a file.
fn is_dos_device(stem: &str) -> bool {
    let s = stem.trim_end_matches([' ', '.']).to_ascii_lowercase();
    if matches!(
        s.as_str(),
        "con" | "prn" | "aux" | "nul" | "conin$" | "conout$"
    ) {
        return true;
    }
    let Some(rest) = s.strip_prefix("com").or_else(|| s.strip_prefix("lpt")) else {
        return false;
    };
    let mut chars = rest.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('0'..='9' | '\u{00B9}' | '\u{00B2}' | '\u{00B3}'), None)
    )
}

/// `a\b\c` text → components, or `None` if it would leave the package or
/// could not be a plain Windows file name (`..`, a drive or stream colon,
/// wildcards, control characters, a trailing dot, a device name). A leading
/// `\` means the package root, as in `[SourceDisksNames]`.
fn safe_components(s: &str) -> Option<Rel> {
    let mut out = Vec::new();
    for part in s.split(['\\', '/']) {
        let part = part.trim();
        match part {
            "" | "." => {}
            ".." => return None,
            p if p.len() > 255
                || p.ends_with('.')
                || p.chars().any(|c| {
                    c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|')
                })
                || is_dos_device(p.split('.').next().unwrap_or(p)) =>
            {
                return None;
            }
            p => out.push(p.to_owned()),
        }
    }
    Some(out)
}

/// The regular files below the package folder, by lower-case relative path
/// (`a/b.sys`). Symlinks and other special files are recorded as unusable.
struct Tree {
    root: PathBuf,
    /// Lower-case `/`-joined path → (actual `/`-joined path, size), or
    /// `None` for something that is not a regular file.
    entries: HashMap<String, Option<(String, u64)>>,
}

impl Tree {
    fn scan(root: &Path) -> Result<Self, SourceError> {
        let mut entries = HashMap::new();
        let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
        while let Some((dir, prefix)) = stack.pop() {
            for e in std::fs::read_dir(&dir)? {
                let e = e?;
                if entries.len() >= MAX_SCANNED_ENTRIES {
                    return Err(bad("too many files in the extracted package"));
                }
                let Some(name) = e.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let rel = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                let ft = e.file_type()?;
                let lower = rel.to_ascii_lowercase();
                if ft.is_dir() {
                    stack.push((e.path(), rel));
                    entries.insert(lower, None);
                } else if ft.is_file() {
                    let size = e.metadata()?.len();
                    entries.insert(lower, Some((rel, size)));
                } else {
                    entries.insert(lower, None);
                }
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
            entries,
        })
    }

    /// The file `rel` names: (zip name, path, size), or `None` if the
    /// package does not have it (or has a folder, link or device there).
    fn find(&self, rel: &[String]) -> Option<(String, PathBuf, u64)> {
        let key = rel.join("/").to_ascii_lowercase();
        let (name, size) = self.entries.get(&key)?.clone()?;
        let path = self.root.join(&name);
        Some((name, path, size))
    }
}

fn write_zip(
    out: &File,
    files: &BTreeMap<String, (PathBuf, u64)>,
    manifest: &BundleManifest,
) -> Result<(), SourceError> {
    let zerr = |e: zip::result::ZipError| SourceError::Io(io::Error::other(e));
    let mut zip = ZipWriter::new(io::BufWriter::new(out));
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(6))
        .last_modified_time(DateTime::default())
        .unix_permissions(0o644)
        .system(System::Unix);
    let mut buf = vec![0u8; 256 * 1024];
    for (name, (path, size)) in files {
        // ZIP64 only where needed, so small bundles stay plain zips.
        let large = *size >= u64::from(u32::MAX) / 2;
        zip.start_file(name.as_str(), opts.large_file(large))
            .map_err(zerr)?;
        let mut f = File::open(path)?;
        let mut copied = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            copied += n as u64;
            if copied > *size {
                return Err(bad(format!("{name} grew while it was being bundled")));
            }
            zip.write_all(&buf[..n])?;
        }
        if copied != *size {
            return Err(bad(format!("{name} shrank while it was being bundled")));
        }
    }
    zip.start_file(BUNDLE_MANIFEST, opts).map_err(zerr)?;
    let json = serde_json::to_vec_pretty(manifest).map_err(|e| bad(e.to_string()))?;
    zip.write_all(&json)?;
    let mut w = zip.finish().map_err(zerr)?;
    w.flush()?;
    w.get_ref().sync_all()?;
    Ok(())
}

/// What a bundle's INF says in `[Version]`: the values Windows ranks by,
/// and that the PC checks. Some upstreams do not list them (AMD's feed has
/// a release date but no driver version), so the depot reads them from the
/// bundle once it has one.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InfFacts {
    /// `DriverVer` version.
    pub version: Option<detent_core::version::DriverVersion>,
    /// `DriverVer` date.
    pub date: Option<detent_core::version::DriverDate>,
    /// `Provider`.
    pub provider: Option<String>,
    /// What the INF installs when every model agrees.
    #[serde(
        default,
        skip_serializing_if = "detent_core::PackageEffect::is_unknown"
    )]
    pub effect: detent_core::PackageEffect,
}

/// Reads [`InfFacts`] from a bundle zip (its manifest names the INF).
pub fn inf_facts(zip_path: &Path) -> Result<InfFacts, SourceError> {
    let zerr = |e: zip::result::ZipError| bad(format!("bundle: {e}"));
    let mut z = zip::ZipArchive::new(File::open(zip_path)?).map_err(zerr)?;
    let manifest: BundleManifest = {
        let mut buf = Vec::new();
        z.by_name(BUNDLE_MANIFEST)
            .map_err(zerr)?
            .take(64 * 1024)
            .read_to_end(&mut buf)?;
        serde_json::from_slice(&buf).map_err(|e| bad(format!("bundle manifest: {e}")))?
    };
    let mut raw = Vec::new();
    z.by_name(&manifest.inf)
        .map_err(zerr)?
        .take(MAX_INF_BYTES)
        .read_to_end(&mut raw)?;
    let parsed = Inf::parse(&decode(&raw));
    let v = detent_wu::inf::version_info(&parsed);
    let effect = detent_wu::inf::package_effect(&parsed);
    Ok(InfFacts {
        version: v.version,
        date: v.date,
        provider: v.provider,
        effect,
    })
}

/// Lowercase hex SHA-256 and size of a file.
pub fn hash_file(path: &Path) -> io::Result<(String, u64)> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut len = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        len += n as u64;
        h.update(&buf[..n]);
    }
    Ok((hex::encode(h.finalize()), len))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const INF: &str = "\
[Version]\r
Signature=\"$WINDOWS NT$\"\r
Provider=%P%\r
CatalogFile.NTamd64=acme64.cat\r
CatalogFile.NTx86=%CAT32%\r
DriverVer=01/02/2024,1.2.3.4\r
\r
[SourceDisksNames]\r
1=%Disk%,,,\\x86\r
[SourceDisksNames.amd64]\r
1=%Disk%,,,amd64\r
[SourceDisksFiles.amd64]\r
acme.sys=1\r
[SourceDisksFiles.x86]\r
acme.sys=1\r
[SourceDisksFiles]\r
common.dll=1,common\r
\r
[Acme.NTamd64]\r
CopyFiles=Acme.Copy,@extra.bin\r
[Acme.Copy]\r
acme.sys\r
renamed.dat,orig.dat\r
missing.sys\r
\r
[Strings]\r
P=\"Acme\"\r
CAT32=acme32.cat\r
Disk=\"Disk\"\r
";

    fn put(root: &Path, rel: &str, body: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    /// A package folder: the INF below `pkg/`, and the files it names.
    fn package(inf: &str) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("pkg");
        put(&root, "acme.inf", inf.as_bytes());
        put(&root, "ACME64.CAT", b"cat64");
        put(&root, "acme32.cat", b"cat32");
        put(&root, "amd64/acme.sys", b"sys64");
        put(&root, "x86/acme.sys", b"sys32");
        put(&root, "x86/common/common.dll", b"common");
        put(&root, "extra.bin", b"extra");
        put(&root, "orig.dat", b"orig");
        put(&root, "unrelated.txt", b"not referenced");
        d
    }

    fn prov() -> Provenance {
        Provenance {
            source: "https://example.invalid/pkg".into(),
            upstream_sha256: None,
            fetched_at: "2026-12-21T00:00:00Z".into(),
        }
    }

    fn write(d: &Path, shelf: &Path) -> Result<Bundle, SourceError> {
        write_bundle(
            shelf,
            &d.join("pkg/acme.inf"),
            "sdio:x/acme.inf",
            UpstreamKind::Sdio,
            prov(),
        )
    }

    fn names(b: &Bundle) -> Vec<String> {
        let z = zip::ZipArchive::new(File::open(&b.path).unwrap()).unwrap();
        z.file_names().map(|n| n.unwrap().into_owned()).collect()
    }

    #[test]
    fn bundle_has_the_inf_and_everything_it_names() {
        let d = package(INF);
        let shelf = d.path().join("shelf");
        let b = write(d.path(), &shelf).unwrap();
        assert_eq!(b.path, shelf.join(format!("{}.zip", b.sha256)));
        assert_eq!(b.size_bytes, std::fs::metadata(&b.path).unwrap().len());
        assert_eq!(
            names(&b),
            [
                "ACME64.CAT",
                "acme.inf",
                "acme32.cat",
                "amd64/acme.sys",
                "extra.bin",
                "orig.dat",
                "x86/acme.sys",
                "x86/common/common.dll",
                "detent-bundle.json",
            ]
        );
        let mut z = zip::ZipArchive::new(File::open(&b.path).unwrap()).unwrap();
        let m: BundleManifest =
            serde_json::from_reader(z.by_name(BUNDLE_MANIFEST).unwrap()).unwrap();
        assert_eq!(m.inf, "acme.inf");
        assert_eq!(m.offer_id, "sdio:x/acme.inf");
        // Only the finished bundle is left on the shelf.
        assert_eq!(std::fs::read_dir(&shelf).unwrap().count(), 1);
    }

    #[test]
    fn one_bundle_holds_a_packages_infs() {
        let inf = |cat: &str, sys: &str| {
            format!(
                "[Version]\r\nSignature=\"$WINDOWS NT$\"\r\nCatalogFile={cat}\r\n\
                 DriverVer=03/04/2025,2.0.0.0\r\n[SourceDisksNames]\r\n1=Disk\r\n\
                 [SourceDisksFiles]\r\n{sys}=1\r\n"
            )
        };
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("pkg");
        put(&root, "audio/a.inf", inf("a.cat", "a.sys").as_bytes());
        put(&root, "audio/a.cat", b"a");
        put(&root, "audio/a.sys", b"a");
        put(&root, "net/x64/b.inf", inf("b.cat", "b.sys").as_bytes());
        put(&root, "net/x64/b.cat", b"b");
        put(&root, "net/x64/b.sys", b"b");
        // Names a catalog the package lacks: left out.
        put(&root, "odd/c.inf", inf("missing.cat", "c.sys").as_bytes());
        put(&root, "odd/c.sys", b"c");
        let shelf = d.path().join("shelf");
        let infs = [
            root.join("audio/a.inf"),
            root.join("net/x64/b.inf"),
            root.join("odd/c.inf"),
        ];
        let b = write_bundle_infs(&shelf, &infs, "hp:sp1", UpstreamKind::Hp, prov()).unwrap();
        assert_eq!(
            names(&b),
            [
                "audio/a.cat",
                "audio/a.inf",
                "audio/a.sys",
                "net/x64/b.cat",
                "net/x64/b.inf",
                "net/x64/b.sys",
                "detent-bundle.json",
            ]
        );
        let mut z = zip::ZipArchive::new(File::open(&b.path).unwrap()).unwrap();
        let m: BundleManifest =
            serde_json::from_reader(z.by_name(BUNDLE_MANIFEST).unwrap()).unwrap();
        assert_eq!(m.inf, "audio/a.inf");
        assert_eq!(m.infs, ["audio/a.inf", "net/x64/b.inf"]);
        assert_eq!(
            inf_facts(&b.path).unwrap().version,
            Some("2.0.0.0".parse().unwrap())
        );
        // The first INF must be usable.
        assert!(write_bundle_infs(&shelf, &infs[2..], "hp:sp1", UpstreamKind::Hp, prov()).is_err());
        // One INF: no `infs` list in the manifest.
        let one = write_bundle(&shelf, &infs[1], "hp:sp1", UpstreamKind::Hp, prov()).unwrap();
        let mut z = zip::ZipArchive::new(File::open(&one.path).unwrap()).unwrap();
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut z.by_name(BUNDLE_MANIFEST).unwrap(), &mut raw).unwrap();
        assert!(!raw.contains("infs"), "{raw}");
    }

    #[test]
    fn bundle_is_deterministic() {
        let a = package(INF);
        let b = package(INF);
        // Different mtimes and permissions on disk must not matter.
        std::fs::write(b.path().join("pkg/extra.bin"), b"extra").unwrap();
        let ba = write(a.path(), &a.path().join("shelf")).unwrap();
        let bb = write(b.path(), &b.path().join("shelf")).unwrap();
        assert_eq!(ba.sha256, bb.sha256);
        assert_eq!(
            std::fs::read(&ba.path).unwrap(),
            std::fs::read(&bb.path).unwrap()
        );
        // Writing it again reuses the bundle.
        let again = write(a.path(), &a.path().join("shelf")).unwrap();
        assert_eq!(again, ba);
        // A changed file changes the hash.
        std::fs::write(b.path().join("pkg/orig.dat"), b"orig2").unwrap();
        assert_ne!(
            write(b.path(), &b.path().join("shelf")).unwrap().sha256,
            ba.sha256
        );
    }

    #[test]
    fn facts_come_from_the_bundled_inf() {
        let d = package(INF);
        let b = write(d.path(), &d.path().join("shelf")).unwrap();
        let f = inf_facts(&b.path).unwrap();
        assert_eq!(f.version, Some("1.2.3.4".parse().unwrap()));
        assert_eq!(
            f.date,
            Some(detent_core::version::DriverDate::new(2024, 1, 2).unwrap())
        );
        assert_eq!(f.provider.as_deref(), Some("Acme"));
    }

    #[test]
    fn traversal_is_refused() {
        for evil in [
            "[SourceDisksNames]\r\n9=d,,,..\\..\r\n[SourceDisksFiles]\r\nevil.sys=9\r\n",
            "[SourceDisksFiles]\r\n..\\evil.sys=1\r\n",
            "[SourceDisksFiles]\r\nC:\\evil.sys=1\r\n",
            "[SourceDisksFiles]\r\nNUL=1\r\n",
            "[X]\r\nCopyFiles=@..\\..\\evil.sys\r\n",
        ] {
            let d = package(&format!("{INF}{evil}"));
            let err = write(d.path(), &d.path().join("shelf")).unwrap_err();
            assert!(matches!(err, SourceError::BadData(_)), "{evil}: {err}");
        }
        let d = package(&INF.replace("acme64.cat", "..\\acme64.cat"));
        assert!(write(d.path(), &d.path().join("shelf")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed() {
        let d = package(INF);
        let outside = d.path().join("secret");
        std::fs::write(&outside, b"secret").unwrap();
        let link = d.path().join("pkg/extra.bin");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let b = write(d.path(), &d.path().join("shelf")).unwrap();
        assert!(!names(&b).contains(&"extra.bin".to_owned()));
    }

    #[test]
    fn a_package_without_its_catalog_is_refused() {
        let d = package(INF);
        std::fs::remove_file(d.path().join("pkg/ACME64.CAT")).unwrap();
        std::fs::remove_file(d.path().join("pkg/acme32.cat")).unwrap();
        let err = write(d.path(), &d.path().join("shelf")).unwrap_err();
        assert!(err.to_string().contains("no catalog"), "{err}");
    }

    #[test]
    fn manifest_name_collision_is_refused() {
        let d = package(&format!("{INF}[X]\r\nCopyFiles=@Detent-Bundle.json\r\n"));
        put(&d.path().join("pkg"), "detent-bundle.json", b"{}");
        assert!(write(d.path(), &d.path().join("shelf")).is_err());
    }

    #[test]
    fn undecorated_source_disks_files_uses_decorated_disk_names() {
        // Shape of AMD's display INF (u0206598.inf): `[SourceDisksNames.amd64]`
        // points disk 1 at `.\B026847`, while `[SourceDisksFiles]` is
        // undecorated. Also checks multi-arch `[SourceDisksNames.<arch>]`
        // (amdfendr.inf, print drivers) and undecorated + arch override.
        let amd_inf = "\
[Version]\r\n\
Signature=\"$Windows NT$\"\r\n\
Provider=%ATI%\r\n\
DriverVer=11/30/2026, 31.0.21927.6001\r\n\
CatalogFile=u0206598.cat\r\n\
[SourceDisksNames.amd64]\r\n\
1 = %DiskId%,,,.\\B026847\r\n\
[SourceDisksFiles]\r\n\
amdkmdag.sys=1\r\n\
aticfxstub32.dll=1\r\n\
[DS.Graphics]\r\n\
amdkmdag.sys\r\n\
[Install]\r\n\
CopyFiles=DS.Graphics\r\n\
[Strings]\r\n\
ATI=\"Advanced Micro Devices, Inc.\"\r\n\
DiskId=\"AMD Disk\"\r\n";
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("pkg");
        put(&root, "u0206598.inf", amd_inf.as_bytes());
        put(&root, "u0206598.cat", b"cat");
        put(&root, "B026847/amdkmdag.sys", b"kmd");
        put(&root, "B026847/aticfxstub32.dll", b"cfx");
        put(&root, "B026847/ccc2_install.exe", b"unreferenced installer");
        let shelf = d.path().join("shelf");
        let b = write_bundle(
            &shelf,
            &root.join("u0206598.inf"),
            "amd:consumer_legacy:26.12.1",
            UpstreamKind::Amd,
            prov(),
        )
        .unwrap();
        assert_eq!(
            names(&b),
            [
                "B026847/amdkmdag.sys",
                "B026847/aticfxstub32.dll",
                "u0206598.cat",
                "u0206598.inf",
                "detent-bundle.json",
            ]
        );

        // Multi-arch disk names with undecorated `[SourceDisksFiles]` and an
        // undecorated default overridden for one architecture.
        let multi_inf = "\
[Version]\r\n\
Signature=\"$Windows NT$\"\r\n\
CatalogFile=m.cat\r\n\
[SourceDisksNames]\r\n\
2 = Disk,,,common\r\n\
[SourceDisksNames.x86]\r\n\
1 = Disk,,,x86\r\n\
[SourceDisksNames.amd64]\r\n\
1 = Disk,,,amd64\r\n\
2 = Disk,,,amd64_override\r\n\
[SourceDisksFiles]\r\n\
drv.sys = 1\r\n\
shared.dll = 2\r\n";
        let d2 = tempfile::tempdir().unwrap();
        let r2 = d2.path().join("pkg");
        put(&r2, "m.inf", multi_inf.as_bytes());
        put(&r2, "m.cat", b"cat");
        put(&r2, "x86/drv.sys", b"32");
        put(&r2, "amd64/drv.sys", b"64");
        put(&r2, "common/shared.dll", b"c");
        put(&r2, "amd64_override/shared.dll", b"o");
        let b2 = write_bundle(
            &d2.path().join("shelf"),
            &r2.join("m.inf"),
            "sdio:x/m.inf",
            UpstreamKind::Sdio,
            prov(),
        )
        .unwrap();
        assert_eq!(
            names(&b2),
            [
                "amd64/drv.sys",
                "amd64_override/shared.dll",
                "common/shared.dll",
                "m.cat",
                "m.inf",
                "x86/drv.sys",
                "detent-bundle.json",
            ]
        );

        // Traversal in a decorated `[SourceDisksNames.amd64]` referenced from
        // undecorated `[SourceDisksFiles]` is still refused.
        let evil = amd_inf.replace(".\\B026847", "..\\..");
        let d3 = tempfile::tempdir().unwrap();
        let r3 = d3.path().join("pkg");
        put(&r3, "u0206598.inf", evil.as_bytes());
        put(&r3, "u0206598.cat", b"cat");
        let err = write_bundle(
            &d3.path().join("shelf"),
            &r3.join("u0206598.inf"),
            "amd:evil",
            UpstreamKind::Amd,
            prov(),
        )
        .unwrap_err();
        assert!(matches!(err, SourceError::BadData(_)), "{err}");
    }

    #[test]
    fn a_package_missing_all_its_source_files_is_refused() {
        let inf = "\
[Version]\r\n\
Signature=\"$Windows NT$\"\r\n\
CatalogFile=x.cat\r\n\
[SourceDisksNames.amd64]\r\n\
1 = Disk,,,B026847\r\n\
[SourceDisksFiles]\r\n\
amdkmdag.sys = 1\r\n";
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("pkg");
        put(&root, "x.inf", inf.as_bytes());
        put(&root, "x.cat", b"cat");
        let err = write_bundle(
            &d.path().join("shelf"),
            &root.join("x.inf"),
            "amd:broken",
            UpstreamKind::Amd,
            prov(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("source files"), "{err}");

        // A registry-only INF with no `[SourceDisksFiles]` still bundles fine.
        let reg_only = "[Version]\r\nSignature=\"$Windows NT$\"\r\nCatalogFile=x.cat\r\n";
        put(&root, "reg.inf", reg_only.as_bytes());
        let b = write_bundle(
            &d.path().join("shelf"),
            &root.join("reg.inf"),
            "amd:reg",
            UpstreamKind::Amd,
            prov(),
        )
        .unwrap();
        assert_eq!(names(&b), ["reg.inf", "x.cat", "detent-bundle.json"]);
    }
}
