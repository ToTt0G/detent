//! A small, defensive INF reader for what the helper and the inventory need
//! from an INF they did not index themselves:
//!
//! - [`version_info`]: `[Version]`'s `Provider`, `DriverVer`, `Class`,
//!   `ClassGuid` and `CatalogFile*` (with `%strkey%` substitution from
//!   `[Strings]`), e.g. for an extension INF already in `%windir%\INF`;
//! - [`source_files`]: every file the package's `[SourceDisksFiles]`
//!   sections name for x64, with its folder from `[SourceDisksNames]`, so
//!   the helper can check each one hashes into the signed catalog;
//! - [`extension_infs`]: the INF names in a device's
//!   `DEVPKEY_Device_ExtendedConfigurationIds`.
//!
//! Pure functions over bytes; unit-tested on any OS. INF files are untrusted
//! input: sizes are capped, unknown syntax is skipped, nothing is executed.

use detent_core::{
    device::EXTENSION_CLASS_GUID,
    ids::ClassGuid,
    version::{DriverDate, DriverVersion},
};

/// Largest INF we read (real ones are well under 2 MiB).
pub const MAX_INF_BYTES: usize = 8 * 1024 * 1024;
/// Most files [`source_files`] returns.
pub const MAX_SOURCE_FILES: usize = 20_000;

/// INF bytes as text: UTF-16LE with a BOM, UTF-8 (BOM optional), otherwise
/// Latin-1 (the ANSI code page; only display strings are non-ASCII).
#[must_use]
pub fn decode(bytes: &[u8]) -> String {
    let bytes = &bytes[..bytes.len().min(MAX_INF_BYTES)];
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

/// One `key = value` (or bare) line of a section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The key (before `=`), unquoted and trimmed; `None` for a bare line.
    pub key: Option<String>,
    /// The comma-separated values, unquoted and trimmed.
    pub values: Vec<String>,
}

/// Parsed sections, in file order; names keep their case (compare with
/// [`Inf::section`], which ignores it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inf {
    sections: Vec<(String, Vec<Line>)>,
    /// `[Strings]` (then `[Strings.<lang>]`) keys, lowercased → first value:
    /// one lookup per `%key%`, not a scan of every line.
    strings: std::collections::HashMap<String, String>,
}

/// Longest text [`Inf::substitute`] returns: `%a%%a%…` with a long `a` must
/// not turn an 8 MiB INF into gigabytes.
pub const MAX_SUBSTITUTED: usize = 32 * 1024;

/// Splits on `sep` outside double quotes, dropping a `;` comment outside quotes.
fn split_unquoted(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ';' if !quoted => break,
            c if c == sep && !quoted => out.push(std::mem::take(&mut cur).trim().to_owned()),
            c => cur.push(c),
        }
    }
    out.push(cur.trim().to_owned());
    out
}

/// Where the first `=` outside quotes is.
fn eq_outside_quotes(s: &str) -> Option<usize> {
    let mut quoted = false;
    for (i, c) in s.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ';' if !quoted => return None,
            '=' if !quoted => return Some(i),
            _ => {}
        }
    }
    None
}

/// Whether `s` has a `;` comment (outside quotes).
fn has_comment(s: &str) -> bool {
    let mut quoted = false;
    s.chars().any(|c| {
        quoted ^= c == '"';
        c == ';' && !quoted
    })
}

impl Inf {
    /// Parses INF text. Line continuations (`\` at the end) are joined; a
    /// `\` that ends a comment is not one, or the comment would hide the next
    /// line (and the file it names) from the catalog check.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut sections: Vec<(String, Vec<Line>)> = Vec::new();
        let mut pending = String::new();
        for raw in text.lines() {
            let raw = raw.trim_end_matches('\r');
            if let Some(stripped) = raw.trim_end().strip_suffix('\\')
                && !has_comment(raw)
            {
                pending.push_str(stripped);
                continue;
            }
            pending.push_str(raw);
            let line = std::mem::take(&mut pending);
            let t = line.trim();
            if t.is_empty() || t.starts_with(';') {
                continue;
            }
            if let Some(rest) = t.strip_prefix('[') {
                if let Some(end) = rest.find(']') {
                    sections.push((rest[..end].trim().to_owned(), Vec::new()));
                }
                continue;
            }
            let Some((_, lines)) = sections.last_mut() else {
                continue;
            };
            let (key, value) = match eq_outside_quotes(t) {
                Some(i) => (
                    split_unquoted(&t[..i], '\u{0}').into_iter().next(),
                    &t[i + 1..],
                ),
                None => (None, t),
            };
            lines.push(Line {
                key: key.filter(|k| !k.is_empty()),
                values: split_unquoted(value, ','),
            });
        }
        let mut strings = std::collections::HashMap::new();
        for exact in [true, false] {
            for (n, lines) in &sections {
                let n = n.to_ascii_lowercase();
                let wanted = if exact {
                    n == "strings"
                } else {
                    n.starts_with("strings.")
                };
                if !wanted {
                    continue;
                }
                for l in lines {
                    if let (Some(k), Some(v)) = (l.key.as_deref(), l.values.first()) {
                        strings
                            .entry(k.to_ascii_lowercase())
                            .or_insert_with(|| v.clone());
                    }
                }
            }
        }
        Self { sections, strings }
    }

    /// The lines of every section named `name` (case-insensitive; INF
    /// sections with the same name merge).
    pub fn section<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Line> + 'a {
        self.sections
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .flat_map(|(_, l)| l.iter())
    }

    /// Every section name, in file order, as written (a name repeated in
    /// the file appears once per occurrence).
    pub fn section_names(&self) -> impl Iterator<Item = &str> + '_ {
        self.sections.iter().map(|(n, _)| n.as_str())
    }

    /// The first value of `key` in `section`, `%strkey%` substituted.
    #[must_use]
    pub fn value(&self, section: &str, key: &str) -> Option<String> {
        self.section(section)
            .find(|l| {
                l.key
                    .as_deref()
                    .is_some_and(|k| k.eq_ignore_ascii_case(key))
            })
            .and_then(|l| l.values.first())
            .map(|v| self.substitute(v))
    }

    /// All values of `key` in `section`, substituted.
    #[must_use]
    pub fn values(&self, section: &str, key: &str) -> Option<Vec<String>> {
        self.section(section)
            .find(|l| {
                l.key
                    .as_deref()
                    .is_some_and(|k| k.eq_ignore_ascii_case(key))
            })
            .map(|l| l.values.iter().map(|v| self.substitute(v)).collect())
    }

    /// Replaces `%key%` tokens with their `[Strings]` value (any
    /// `[Strings.<lang>]` too, the undecorated section first). `%%` is a
    /// literal `%`. Unknown keys stay as they are. The result is cut at
    /// [`MAX_SUBSTITUTED`] bytes.
    #[must_use]
    pub fn substitute(&self, s: &str) -> String {
        let mut out = String::new();
        let mut rest = s;
        while let Some(start) = rest.find('%') {
            if out.len() > MAX_SUBSTITUTED {
                return truncated(out);
            }
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let Some(end) = after.find('%') else {
                out.push_str(&rest[start..]);
                return truncated(out);
            };
            let key = &after[..end];
            if key.is_empty() {
                out.push('%');
            } else if let Some(v) = self.string(key) {
                out.push_str(v);
            } else {
                out.push('%');
                out.push_str(key);
                out.push('%');
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        truncated(out)
    }

    fn string(&self, key: &str) -> Option<&str> {
        self.strings
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// `s` cut to at most [`MAX_SUBSTITUTED`] bytes, on a character boundary.
fn truncated(mut s: String) -> String {
    if s.len() > MAX_SUBSTITUTED {
        let mut end = MAX_SUBSTITUTED;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// What `[Version]` says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionInfo {
    /// `Provider`.
    pub provider: Option<String>,
    /// `DriverVer` date.
    pub date: Option<DriverDate>,
    /// `DriverVer` version.
    pub version: Option<DriverVersion>,
    /// `Class`.
    pub class: Option<String>,
    /// `ClassGuid`.
    pub class_guid: Option<ClassGuid>,
    /// `CatalogFile.NTamd64`, else `CatalogFile.NT`, else `CatalogFile`.
    pub catalog: Option<String>,
}

impl VersionInfo {
    /// `Class=Extension` (by GUID, or by name when the GUID is missing).
    #[must_use]
    pub fn is_extension(&self) -> bool {
        match &self.class_guid {
            Some(g) => g.as_str() == EXTENSION_CLASS_GUID,
            None => self
                .class
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case("Extension")),
        }
    }
}

/// Reads `[Version]`.
#[must_use]
pub fn version_info(inf: &Inf) -> VersionInfo {
    let get = |k: &str| {
        inf.value("Version", k)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let driver_ver = inf.values("Version", "DriverVer").unwrap_or_default();
    let date = driver_ver
        .first()
        .and_then(|d| DriverDate::parse(d.trim()).ok());
    let version = driver_ver.get(1).and_then(|v| v.trim().parse().ok());
    VersionInfo {
        provider: get("Provider"),
        date,
        version,
        class: get("Class"),
        class_guid: get("ClassGuid").and_then(|g| ClassGuid::new(g).ok()),
        catalog: get("CatalogFile.NTamd64")
            .or_else(|| get("CatalogFile.NT"))
            .or_else(|| get("CatalogFile")),
    }
}

/// Whether `stem` (a name up to its first `.`) is a DOS reserved device name
/// Win32 opens instead of a file (`CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`,
/// `LPT0`–`LPT9`, superscripts ¹²³, `CONIN$`, `CONOUT$`).
fn is_dos_device(stem: &str) -> bool {
    let s = stem.trim_end_matches([' ', '.']).to_lowercase();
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

/// `a\b\..\c` style folder text → safe relative components, or `None` if it
/// tries to leave the package (`..`, a drive, a root, a DOS device name,
/// wildcards or control characters).
fn safe_components(s: &str) -> Option<Vec<String>> {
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

/// The files `[SourceDisksFiles]` and `[SourceDisksFiles.amd64]` name, as
/// package-relative paths (components), joined with their disk's folder
/// from `[SourceDisksNames(.amd64)]` and the optional subdirectory. Entries
/// that would leave the package, or an INF naming more than
/// [`MAX_SOURCE_FILES`] files, are an error (`Err(...)`): a signed package
/// never needs them and failing closed ensures no file is silently omitted
/// from the catalog hash check.
pub fn source_files(inf: &Inf) -> Result<Vec<Vec<String>>, String> {
    // Disk id → folder, `.amd64` first; the first line for an id wins.
    let mut disks: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for sec in ["SourceDisksNames.amd64", "SourceDisksNames"] {
        for l in inf.section(sec) {
            if let Some(k) = l.key.as_deref() {
                disks
                    .entry(k.trim().to_ascii_lowercase())
                    .or_insert_with(|| {
                        l.values
                            .get(3)
                            .map(|p| inf.substitute(p))
                            .unwrap_or_default()
                    });
            }
        }
    }
    let disk_path = |id: &str| disks.get(&id.to_ascii_lowercase()).cloned();
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<Vec<String>> = Vec::new();
    for sec in ["SourceDisksFiles", "SourceDisksFiles.amd64"] {
        for l in inf.section(sec) {
            let Some(name) = l.key.as_deref().map(|k| inf.substitute(k)) else {
                continue;
            };
            let disk = l.values.first().map_or("", |s| s.as_str()).trim();
            let sub = l
                .values
                .get(1)
                .map(|s| inf.substitute(s))
                .unwrap_or_default();
            let folder = disk_path(disk).unwrap_or_default();
            let mut path = safe_components(&folder).ok_or_else(|| name.clone())?;
            path.extend(safe_components(&sub).ok_or_else(|| name.clone())?);
            let file = safe_components(&name).ok_or_else(|| name.clone())?;
            if file.is_empty() {
                continue;
            }
            path.extend(file);
            if seen.insert(path.join("\\").to_ascii_lowercase()) {
                if out.len() >= MAX_SOURCE_FILES {
                    return Err(format!(
                        "too many source files (more than {MAX_SOURCE_FILES})"
                    ));
                }
                out.push(path);
            }
        }
    }
    Ok(out)
}

/// Most text [`unreached_files`] looks at, section names included: neither
/// `%a%,%a%,…` with a long `a`, nor thousands of names that are each a prefix
/// of thousands of sections, may turn an 8 MiB INF into gigabytes.
const MAX_WALKED_BYTES: usize = 2 * MAX_INF_BYTES;

/// Whether `name` (lower case) is `base` or `base` with a decoration
/// (`base.ntamd64`).
fn is_or_decorates(name: &str, base: &str) -> bool {
    name.strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// The files among `files` (from [`source_files`]) that nothing Windows
/// installs from this INF refers to, by index.
///
/// Vendors build one INF text for many products and leave the source files
/// and install sections of the others in it: NVIDIA's 582 driver for older
/// GeForce cards lists `nvngx_dlssg.dll` and copies it in a section that no
/// device in `[Manufacturer]` leads to. Windows' import skips such files,
/// and their catalog may not cover them.
///
/// Starting from `[Manufacturer]` and the sections Windows runs by name, any
/// value (or key) that is also a section's name leads to that section and to
/// all its decorated variants, for every architecture. That reaches more
/// than Windows does, on purpose: when in doubt a file counts as reached.
/// An INF without devices, or one too big to walk, has no unreached files.
fn unreached_files(inf: &Inf, files: &[Vec<String>]) -> std::collections::HashSet<usize> {
    use std::collections::{BTreeMap, HashSet};

    const ROOTS: [&str; 6] = [
        "version",
        "manufacturer",
        "defaultinstall",
        "defaultuninstall",
        "classinstall32",
        "interfaceinstall32",
    ];
    // These name every file or section without installing any.
    const LISTS: [&str; 4] = [
        "sourcedisksfiles",
        "sourcedisksnames",
        "destinationdirs",
        "strings",
    ];
    let none = HashSet::new;
    if inf.section("Manufacturer").next().is_none() {
        return none();
    }
    let mut sections: BTreeMap<String, Vec<&[Line]>> = BTreeMap::new();
    for (name, lines) in &inf.sections {
        let name = name.to_ascii_lowercase();
        if !LISTS.iter().any(|l| is_or_decorates(&name, l)) {
            sections.entry(name).or_default().push(lines);
        }
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut todo: Vec<String> = ROOTS.iter().map(|r| (*r).to_owned()).collect();
    let mut walked: HashSet<&str> = HashSet::new();
    let mut named: HashSet<String> = HashSet::new();
    let mut budget = MAX_WALKED_BYTES;
    while let Some(base) = todo.pop() {
        // `base`, then every `base.…`.
        let decorated = format!("{base}.");
        let reached = sections.get_key_value(&base).into_iter().chain(
            sections
                .range(decorated.clone()..)
                .take_while(|(n, _)| n.starts_with(&decorated)),
        );
        for (name, bodies) in reached {
            let Some(left) = budget.checked_sub(name.len() + 1) else {
                return none();
            };
            budget = left;
            if !walked.insert(name) {
                continue;
            }
            for l in bodies.iter().copied().flatten() {
                for v in l.key.iter().chain(&l.values) {
                    let text = inf.substitute(v).to_ascii_lowercase();
                    let Some(left) = budget.checked_sub(text.len() + 1) else {
                        return none();
                    };
                    budget = left;
                    let text = text.trim().trim_start_matches('@').trim();
                    if seen.contains(text) {
                        continue;
                    }
                    // `%13%\x.dll`, or a command line naming one.
                    for part in std::iter::once(text).chain(text.split_whitespace()) {
                        let part = part.trim_matches('"');
                        let file = part.rsplit(['\\', '/']).next().unwrap_or(part);
                        if !named.contains(file) {
                            named.insert(file.to_owned());
                        }
                    }
                    seen.insert(text.to_owned());
                    todo.push(text.to_owned());
                }
            }
        }
    }
    files
        .iter()
        .enumerate()
        .filter(|(_, rel)| {
            rel.last()
                .is_some_and(|n| !named.contains(&n.to_ascii_lowercase()))
        })
        .map(|(i, _)| i)
        .collect()
}

/// The files of an extracted package that must hash into its catalog
/// ([`package_members`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageMembers {
    /// The catalog the INF names.
    pub catalog: std::path::PathBuf,
    /// The INF and every file its `[SourceDisksFiles]` name that is in the
    /// package, except [`unused`](Self::unused) ones.
    pub members: Vec<std::path::PathBuf>,
    /// Files in the package that `[SourceDisksFiles]` name but nothing
    /// Windows installs refers to: leftovers of the vendor's other
    /// products. The catalog may not cover them. One it does not cover must
    /// be **removed** before the package goes to Windows, so that it is as
    /// good as [`missing`](Self::missing) even if this is wrong about it.
    pub unused: Vec<std::path::PathBuf>,
    /// Files the INF names that the package does not contain (relative,
    /// `\`-separated). Vendors list files for other products or variants
    /// in one INF (NVIDIA's display INF does); a missing file cannot be
    /// installed, and if a section Windows installs needs one, Windows
    /// fails the install. Reported, not fatal.
    pub missing: Vec<String>,
}

/// Whether `m` is a Windows reparse point (junction, mount point, symlink,
/// etc.). Always `false` off Windows, where `file_type().is_symlink()` covers
/// links.
fn is_reparse_point(m: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        let _ = m;
        false
    }
}

/// The files of an extracted package that must hash into its catalog:
/// the INF itself and every file its `[SourceDisksFiles]` name that exists
/// below the INF's folder; those no install section leads to are listed
/// apart ([`PackageMembers::unused`]). Fails if the INF names no catalog, the catalog
/// is missing, a named path is not a regular file, or a name would leave
/// the package.
pub fn package_members(inf_path: &std::path::Path) -> Result<PackageMembers, String> {
    // Not followed: a link would let the files checked differ from the
    // package's own.
    let meta =
        std::fs::symlink_metadata(inf_path).map_err(|e| format!("{}: {e}", inf_path.display()))?;
    if meta.file_type().is_symlink()
        || is_reparse_point(&meta)
        || !meta.is_file()
        || meta.len() > MAX_INF_BYTES as u64
    {
        return Err(format!("{} is not a usable INF file", inf_path.display()));
    }
    let bytes = std::fs::read(inf_path).map_err(|e| format!("{}: {e}", inf_path.display()))?;
    let inf = Inf::parse(&decode(&bytes));
    let dir = inf_path
        .parent()
        .ok_or_else(|| "the INF has no folder".to_owned())?;
    let catalog_name = version_info(&inf).catalog.ok_or_else(|| {
        "the INF names no catalog (.cat) file, so it cannot be verified".to_owned()
    })?;
    let catalog_rel = safe_components(&catalog_name)
        .ok_or_else(|| format!("unsafe catalog name {catalog_name:?}"))?;
    let catalog = plain_file(dir, &catalog_rel)?
        .ok_or_else(|| format!("the catalog {catalog_name} is not in the package"))?;
    let mut members = vec![inf_path.to_path_buf()];
    let mut unused = Vec::new();
    let mut missing = Vec::new();
    let files = source_files(&inf).map_err(|n| format!("invalid source files entry: {n}"))?;
    let unreached = unreached_files(&inf, &files);
    for (i, rel) in files.iter().enumerate() {
        match plain_file(dir, rel)? {
            None => missing.push(rel.join("\\")),
            // The catalog itself is never optional, whatever lists it.
            Some(path) if unreached.contains(&i) && path != catalog => unused.push(path),
            Some(path) => members.push(path),
        }
    }
    Ok(PackageMembers {
        catalog,
        members,
        unused,
        missing,
    })
}

/// `rel` below `dir`, if it is there: a regular file reached through real
/// folders only. A link or junction anywhere on the way, or a folder where
/// the file should be, is an error; it would lead outside the package.
fn plain_file(dir: &std::path::Path, rel: &[String]) -> Result<Option<std::path::PathBuf>, String> {
    let mut path = dir.to_path_buf();
    for (i, c) in rel.iter().enumerate() {
        path.push(c);
        let m = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", rel.join("\\"))),
        };
        let leaf = i + 1 == rel.len();
        if m.file_type().is_symlink()
            || is_reparse_point(&m)
            || (leaf && !m.is_file())
            || (!leaf && !m.is_dir())
        {
            return Err(format!("{} is not a regular file", rel.join("\\")));
        }
    }
    Ok((!rel.is_empty()).then_some(path))
}

/// The INF names (e.g. `oem77.inf`) in `DEVPKEY_Device_ExtendedConfigurationIds`
/// entries, lower case, without duplicates. Entries look like
/// `oem77.inf:<hash>:<section>:<version>:<hardware id>`; only a leading plain
/// file name ending in `.inf` is accepted.
#[must_use]
pub fn extension_infs(config_ids: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in config_ids {
        let name = id.split(':').next().unwrap_or("").trim();
        let ok = name.len() > 4
            && name.len() <= 64
            && name.to_ascii_lowercase().ends_with(".inf")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        let name = name.to_ascii_lowercase();
        if ok && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Whether `name` is a third-party package's published name in the driver
/// store (`oem12.inf`): the only packages Detent removes or backs up.
#[must_use]
pub fn is_published_inf(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.len() > 7
        && l.len() < 20
        && l.starts_with("oem")
        && l.ends_with(".inf")
        && l[3..l.len() - 4].bytes().all(|b| b.is_ascii_digit())
}

/// Classifies what `inf` actually installs by inspecting every model's
/// install sections (`AddService`, `CopyFiles`, `AddReg`, `Include`/`Needs`,
/// `.CoInstallers`, `.Software`).
///
/// Conservative on purpose: returns a non-`Unknown` effect only when every
/// model in `[Manufacturer]` agrees and nothing is ambiguous. Mixed or
/// unreadable INFs return [`PackageEffect::Unknown`] (treated as a real
/// driver).
#[must_use]
pub fn package_effect(inf: &Inf) -> detent_core::PackageEffect {
    use detent_core::PackageEffect;
    use std::collections::HashSet;

    // Collect every Models section named by `[Manufacturer]`.
    let mut model_sections: Vec<String> = Vec::new();
    for line in inf.section("Manufacturer") {
        let Some(base) = line.values.first().map(|v| inf.substitute(v)) else {
            continue;
        };
        let base = base.trim();
        if base.is_empty() {
            continue;
        }
        if line.values.len() <= 1 {
            model_sections.push(base.to_owned());
        } else {
            for dec in &line.values[1..] {
                let dec = inf.substitute(dec);
                let dec = dec.trim();
                if dec.is_empty() {
                    model_sections.push(base.to_owned());
                } else {
                    model_sections.push(format!("{base}.{dec}"));
                }
            }
        }
    }
    if model_sections.is_empty() {
        return PackageEffect::Unknown;
    }

    // Collect distinct install section names referenced by models.
    let mut installs: Vec<String> = Vec::new();
    let mut seen_installs: HashSet<String> = HashSet::new();
    for ms in &model_sections {
        for line in inf.section(ms) {
            let Some(sec) = line.values.first().map(|v| inf.substitute(v)) else {
                continue;
            };
            let sec = sec.trim();
            if !sec.is_empty() && seen_installs.insert(sec.to_ascii_lowercase()) {
                installs.push(sec.to_owned());
            }
        }
    }
    if installs.is_empty() {
        return PackageEffect::Unknown;
    }

    // Classify each install section (checking the section itself and any
    // `.NT` / `.NTamd64` / `.NTx86` / `.NTarm64` variants present in `inf`).
    let mut overall: Option<PackageEffect> = None;
    for base in &installs {
        let eff = classify_install_section(inf, base);
        if eff == PackageEffect::Unknown {
            return PackageEffect::Unknown;
        }
        match overall {
            None => overall = Some(eff),
            Some(prev) if prev == eff => {}
            Some(_) => return PackageEffect::Unknown,
        }
    }
    overall.unwrap_or(PackageEffect::Unknown)
}

/// Windows inbox INF names commonly delegated to by thin vendor wrappers
/// (`Include = input.inf`, `Needs = HID_Inst.NT`, etc.).
const INBOX_INFS: [&str; 12] = [
    "input.inf",
    "machine.inf",
    "msmouse.inf",
    "keyboard.inf",
    "hidserv.inf",
    "usb.inf",
    "usbport.inf",
    "wdmaudio.inf",
    "wdma_usb.inf",
    "hdaudio.inf",
    "monitor.inf",
    "bth.inf",
];

fn classify_install_section(inf: &Inf, base: &str) -> detent_core::PackageEffect {
    use detent_core::PackageEffect;

    let base_lc = base.to_ascii_lowercase();
    let mut variants: Vec<String> = Vec::new();
    for (name, _) in &inf.sections {
        let n_lc = name.to_ascii_lowercase();
        let stem = n_lc
            .strip_suffix(".services")
            .or_else(|| n_lc.strip_suffix(".coinstallers"))
            .or_else(|| n_lc.strip_suffix(".software"))
            .unwrap_or(&n_lc);
        let is_variant = stem == base_lc
            || stem
                .strip_prefix(&base_lc)
                .is_some_and(|rest| matches!(rest, ".nt" | ".ntamd64" | ".ntx86" | ".ntarm64"));
        if is_variant && !variants.iter().any(|v| v == stem) {
            variants.push(stem.to_owned());
        }
    }
    if variants.is_empty() {
        return PackageEffect::Unknown;
    }

    let mut has_real_service = false;
    let mut has_null_service = false;
    let mut has_sys_copy = false;
    let mut has_non_sys_copy = false;
    let mut has_non_empty_addreg = false;
    let mut delegates_to_inbox = false;
    let mut needs_no_drv = false;
    let mut has_coinstaller_or_software = false;

    for sec in &variants {
        for line in inf.section(sec) {
            let Some(k) = line.key.as_deref() else {
                continue;
            };
            let kl = k.to_ascii_lowercase();
            match kl.as_str() {
                "include" => {
                    for v in &line.values {
                        let f = inf.substitute(v).trim().to_ascii_lowercase();
                        if INBOX_INFS.contains(&f.as_str()) {
                            delegates_to_inbox = true;
                        }
                    }
                }
                "needs" => {
                    for v in &line.values {
                        let n = inf.substitute(v).trim().to_ascii_lowercase();
                        if n == "no_drv" || n.starts_with("no_drv.") {
                            needs_no_drv = true;
                        }
                    }
                }
                "copyfiles" => {
                    for v in &line.values {
                        let target = inf.substitute(v).trim().to_owned();
                        if let Some(single) = target.strip_prefix('@') {
                            let s = single.trim().to_ascii_lowercase();
                            if s.ends_with(".sys") {
                                has_sys_copy = true;
                            } else if !s.is_empty() {
                                has_non_sys_copy = true;
                            }
                        } else if !target.is_empty() {
                            for cf in inf.section(&target) {
                                let name = cf
                                    .key
                                    .as_deref()
                                    .or_else(|| cf.values.first().map(String::as_str))
                                    .map(|s| inf.substitute(s).trim().to_ascii_lowercase())
                                    .unwrap_or_default();
                                if name.ends_with(".sys") {
                                    has_sys_copy = true;
                                } else if !name.is_empty() {
                                    has_non_sys_copy = true;
                                }
                            }
                        }
                    }
                }
                "addreg" => {
                    for v in &line.values {
                        let target = inf.substitute(v).trim().to_owned();
                        if !target.is_empty() && inf.section(&target).next().is_some() {
                            has_non_empty_addreg = true;
                        }
                    }
                }
                "addsoftware" => {
                    has_coinstaller_or_software = true;
                }
                _ => {}
            }
        }

        // Check `<sec>.Services`.
        let svc_sec = format!("{sec}.Services");
        for line in inf.section(&svc_sec) {
            if line
                .key
                .as_deref()
                .is_some_and(|k| k.eq_ignore_ascii_case("AddService"))
            {
                let name = line
                    .values
                    .first()
                    .map(|v| inf.substitute(v))
                    .unwrap_or_default();
                if name.trim().is_empty() {
                    has_null_service = true;
                } else {
                    has_real_service = true;
                }
            }
            if line
                .key
                .as_deref()
                .is_some_and(|k| k.eq_ignore_ascii_case("Needs"))
            {
                for v in &line.values {
                    let n = inf.substitute(v).trim().to_ascii_lowercase();
                    if n == "no_drv.services" || n.starts_with("no_drv.") {
                        needs_no_drv = true;
                    }
                }
            }
        }

        // Check `<sec>.CoInstallers` and `<sec>.Software`.
        if inf.section(&format!("{sec}.CoInstallers")).next().is_some()
            || inf.section(&format!("{sec}.Software")).next().is_some()
        {
            has_coinstaller_or_software = true;
        }
    }

    if has_real_service || has_sys_copy {
        return PackageEffect::Driver;
    }
    if delegates_to_inbox && (has_coinstaller_or_software || has_non_sys_copy) {
        return PackageEffect::InboxWrapper;
    }
    if (has_null_service || needs_no_drv)
        && !has_non_sys_copy
        && !has_non_empty_addreg
        && !has_coinstaller_or_software
    {
        return PackageEffect::NameOnly;
    }
    if has_non_empty_addreg || has_non_sys_copy {
        return PackageEffect::Driver;
    }
    PackageEffect::Unknown
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const EXT: &str = r#"
; SteelSeries extension (shape of the real one)
[Version]
Signature   = "$WINDOWS NT$"
Class       = Extension
ClassGuid   = {e2f84ce7-8efa-411c-aa69-97454ca4cb57}
ExtensionId = {6ac8c8b5-1f4c-4f4a-a2c2-1d1b8b0f2a11}
Provider    = %ProviderName%
DriverVer   = 05/02/2023,1.0.19.0 ; trailing comment
CatalogFile = ssext.cat
CatalogFile.NTamd64 = ssext64.cat
PnpLockdown = 1

[SourceDisksNames]
1 = %DiskName%,,,""
2 = %DiskName%,,,\x64

[SourceDisksFiles]
ssext.dll = 2
readme.txt = 1,docs

[SourceDisksFiles.amd64]
ssext.dll = 2
"quoted name.sys" = 1

[Strings]
ProviderName = "SteelSeries ApS"
DiskName = "SteelSeries ""Disk"""
"#;

    #[test]
    fn reads_version_with_strings() {
        let inf = Inf::parse(EXT);
        let v = version_info(&inf);
        assert_eq!(v.provider.as_deref(), Some("SteelSeries ApS"));
        assert_eq!(v.version.unwrap().to_string(), "1.0.19.0");
        assert_eq!(v.date.unwrap().to_string(), "2023-05-02");
        assert!(v.is_extension());
        assert_eq!(v.catalog.as_deref(), Some("ssext64.cat"));
        assert_eq!(
            inf.value("Strings", "DiskName").as_deref(),
            Some("SteelSeries \"Disk\"")
        );
    }

    #[test]
    fn lists_source_files_with_folders() {
        let inf = Inf::parse(EXT);
        let files = source_files(&inf).unwrap();
        let joined: Vec<String> = files.iter().map(|p| p.join("\\")).collect();
        assert_eq!(
            joined,
            vec!["x64\\ssext.dll", "docs\\readme.txt", "quoted name.sys"]
        );
    }

    #[test]
    fn source_files_may_not_leave_the_package() {
        let inf = Inf::parse("[SourceDisksNames]\n1=d,,,..\\..\n[SourceDisksFiles]\nevil.sys=1\n");
        assert_eq!(source_files(&inf), Err("evil.sys".into()));
        let inf = Inf::parse("[SourceDisksFiles]\nC:\\evil.sys=1\n");
        assert!(source_files(&inf).is_err());
        // DOS reserved device names and ADS are refused.
        for bad in ["NUL=1", "CON.sys=1", "COM1=1", "a:stream=1", "bad.=1"] {
            let inf = Inf::parse(&format!("[SourceDisksFiles]\n{bad}\n"));
            assert!(source_files(&inf).is_err(), "{bad}");
        }
    }

    /// The shape of NVIDIA's 582.78 INF: one text for all products, where
    /// `Section900` and what it copies belong to cards not in this driver.
    const LEFTOVERS: &str = r#"
[Version]
Class       = Display
CatalogFile = nv.cat
[Manufacturer]
%NV% = Devices,NTamd64.10.0...17134
[Devices.NTamd64.10.0...17134]
%D% = Section021, PCI\VEN_10DE&DEV_1C03
[Section021]
CopyFiles = Common_Copy, @Direct.dll
AddReg    = Common_Reg
[Section021.Services]
AddService = svc, 2, Svc_Inst
[Svc_Inst]
ServiceBinary = %13%\svc.sys
[Section900]
CopyFiles = New_Copy
AddReg    = New_Reg
[Common_Copy]
base.dll,,,
renamed.dll,%SRC%
[Common_Reg]
HKR,,Tool,,"%13%\tool.exe -quiet"
[New_Copy]
dlssg.dll,,,
[New_Reg]
HKR,,Enc,,"%13%\av1.dll"
[DestinationDirs]
New_Copy = 13
[SourceDisksFiles]
base.dll = 1
source.dll = 1
direct.dll = 1
svc.sys = 1
tool.exe = 1
dlssg.dll = 1
av1.dll = 1
[Strings]
NV  = "NVIDIA"
SRC = "Source.dll"
D   = "GeForce"
"#;

    fn unreached(text: &str) -> Vec<String> {
        let inf = Inf::parse(text);
        let files = source_files(&inf).unwrap();
        let mut left: Vec<String> = unreached_files(&inf, &files)
            .into_iter()
            .map(|i| files[i].join("\\"))
            .collect();
        left.sort();
        left
    }

    #[test]
    fn files_no_device_leads_to_are_unreached() {
        assert_eq!(unreached(LEFTOVERS), ["av1.dll", "dlssg.dll"]);
        // One more device, and they are needed.
        let used = LEFTOVERS.replace(
            "[Section021]",
            "%D% = Section900, PCI\\VEN_10DE&DEV_2684\n[Section021]",
        );
        assert!(unreached(&used).is_empty());
        // So are they when only a decorated variant leads there.
        let decorated =
            format!("{LEFTOVERS}\n[Section021.NT.HW]\nCopyFiles=New_Copy\nAddReg=New_Reg\n");
        assert!(unreached(&decorated).is_empty());
    }

    #[test]
    fn without_devices_every_file_counts() {
        let inf = "[SourceDisksFiles]\na.sys=1\n[Other]\nCopyFiles=X\n";
        assert!(unreached(inf).is_empty());
    }

    #[test]
    fn an_inf_too_big_to_walk_has_no_unreached_files() {
        let mut text = String::from("[SourceDisksFiles]\na.sys=1\n[Manufacturer]\nx=");
        text.push_str(&"%a%,".repeat(100_000));
        text.push_str(&format!("\n[Strings]\na=\"{}\"\n", "x".repeat(1000)));
        let started = std::time::Instant::now();
        assert!(unreached(&text).is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn nested_section_names_do_not_blow_up_the_walk() {
        // 8000 names, each a prefix of 600 long section names.
        let mut text = String::from(
            "[Strings]\nd=\"................................................................\"\n",
        );
        text.push_str("[SourceDisksFiles]\na.sys=1\n[Manufacturer]\n");
        for n in 1..8000 {
            text.push_str(&format!(
                "x{}{}\n",
                "%d%".repeat(n / 64),
                ".".repeat(n % 64)
            ));
        }
        for i in 0..600 {
            text.push_str(&format!("[x{}{i}]\n", ".".repeat(8000)));
        }
        assert!(text.len() < MAX_INF_BYTES);
        let started = std::time::Instant::now();
        assert!(unreached(&text).is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }

    #[test]
    fn a_comment_ending_in_a_backslash_hides_nothing() {
        let inf = Inf::parse(
            "[SourceDisksFiles]\n; from C:\\x\\\na.sys=1\nb.sys=1 ; D:\\\nc.sys=1,\\\nsub\n",
        );
        assert_eq!(
            source_files(&inf).unwrap(),
            [vec!["a.sys"], vec!["b.sys"], vec!["sub", "c.sys"]]
        );
    }

    #[test]
    fn section_names_in_file_order() {
        let inf = Inf::parse("[Version]\nA=1\n[SourceDisksFiles.x86]\nb.sys=1\n[version]\n");
        let names: Vec<&str> = inf.section_names().collect();
        assert_eq!(names, ["Version", "SourceDisksFiles.x86", "version"]);
    }

    #[test]
    fn source_files_fails_closed_above_cap() {
        let mut text = String::from("[SourceDisksFiles]\n");
        for i in 0..=MAX_SOURCE_FILES {
            text.push_str(&format!("f{i}.sys=1\n"));
        }
        let inf = Inf::parse(&text);
        let err = source_files(&inf).unwrap_err();
        assert!(err.contains("too many source files"), "{err}");
    }

    #[test]
    fn substitute_truncates_unmatched_percent() {
        let inf = Inf::parse("");
        let long = format!("%{}", "a".repeat(MAX_SUBSTITUTED + 500));
        assert_eq!(inf.substitute(&long).len(), MAX_SUBSTITUTED);
    }

    #[test]
    fn utf16_and_latin1_decode() {
        let mut b = vec![0xFF, 0xFE];
        for u in "[Version]\r\nProvider=Ä\r\n".encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        let inf = Inf::parse(&decode(&b));
        assert_eq!(inf.value("version", "provider").as_deref(), Some("Ä"));
        assert_eq!(decode(&[b'a', 0xC4]), "aÄ");
    }

    #[test]
    fn function_driver_is_not_an_extension() {
        let inf = Inf::parse(
            "[Version]\nClass=Display\nClassGuid={4d36e968-e325-11ce-bfc1-08002be10318}\n",
        );
        assert!(!version_info(&inf).is_extension());
        let by_name = Inf::parse("[Version]\nClass=Extension\n");
        assert!(version_info(&by_name).is_extension());
    }

    #[test]
    fn continuation_lines_join() {
        let inf = Inf::parse("[Version]\nDriverVer = 01/02/2024,\\\n 3.4.5.6\n");
        assert_eq!(version_info(&inf).version.unwrap().to_string(), "3.4.5.6");
    }

    #[test]
    fn extension_config_ids() {
        let ids = vec![
            r"oem77.inf:3a1c9f0e8b2d4c11:SteelSeries_Install:1.0.19.0:USB\VID_1038&PID_1702".into(),
            r"OEM77.INF:x".into(),
            r"..\evil.inf:x".into(),
            "nonsense".into(),
            r"usb.inf:abc".into(),
        ];
        assert_eq!(extension_infs(&ids), vec!["oem77.inf", "usb.inf"]);
    }

    #[test]
    fn substitution_is_capped_and_indexed() {
        // 200k `%a%` tokens over a 1 KB string: capped, and fast (one map
        // lookup per token, not a scan of [Strings]).
        let mut text = String::from("[Version]\nProvider=");
        text.push_str(&"%a%".repeat(200_000));
        text.push_str("\n[Strings]\n");
        for i in 0..20_000 {
            text.push_str(&format!("k{i}=v\n"));
        }
        text.push_str(&format!("a=\"{}\"\n", "x".repeat(1000)));
        let inf = Inf::parse(&text);
        let started = std::time::Instant::now();
        let p = inf.value("Version", "Provider").unwrap();
        assert!(p.len() <= MAX_SUBSTITUTED);
        assert!(p.starts_with("xxx"));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // Case-insensitive keys; the undecorated [Strings] wins.
        let inf = Inf::parse("[Strings.0409]\nK=lang\n[Strings]\nk=plain\n");
        assert_eq!(inf.substitute("%K%"), "plain");
        let inf = Inf::parse("[Strings.0409]\nK=lang\n");
        assert_eq!(inf.substitute("<%k%>"), "<lang>");
    }

    #[test]
    fn package_members_lists_inf_and_files() {
        /// Removes the folder even when an assertion fails.
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = std::env::temp_dir().join(format!("detent-wu-inf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _cleanup = Cleanup(dir.clone());
        std::fs::create_dir_all(dir.join("x64")).unwrap();
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        std::fs::write(dir.join("ext.inf"), EXT).unwrap();
        std::fs::write(dir.join("ssext64.cat"), b"cat").unwrap();
        std::fs::write(dir.join("x64").join("ssext.dll"), b"dll").unwrap();
        std::fs::write(dir.join("docs").join("readme.txt"), b"t").unwrap();
        let p = package_members(&dir.join("ext.inf")).unwrap();
        assert_eq!(p.missing, vec!["quoted name.sys".to_owned()]);
        assert_eq!(p.members.len(), 3);
        std::fs::write(dir.join("quoted name.sys"), b"s").unwrap();
        let p = package_members(&dir.join("ext.inf")).unwrap();
        assert!(p.missing.is_empty());
        assert_eq!(p.catalog, dir.join("ssext64.cat"));
        assert_eq!(p.members.len(), 4);
        assert_eq!(p.members[0], dir.join("ext.inf"));
        // A named directory is refused.
        std::fs::remove_file(dir.join("quoted name.sys")).unwrap();
        std::fs::create_dir(dir.join("quoted name.sys")).unwrap();
        assert!(
            package_members(&dir.join("ext.inf"))
                .unwrap_err()
                .contains("not a regular file")
        );
        std::fs::write(dir.join("nv.inf"), LEFTOVERS).unwrap();
        std::fs::write(dir.join("nv.cat"), b"cat").unwrap();
        for f in ["base.dll", "dlssg.dll"] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        let p = package_members(&dir.join("nv.inf")).unwrap();
        assert_eq!(p.members, [dir.join("nv.inf"), dir.join("base.dll")]);
        assert_eq!(p.unused, [dir.join("dlssg.dll")]);
        assert!(p.missing.contains(&"av1.dll".to_owned()));
        std::fs::write(dir.join("nocat.inf"), "[Version]\nClass=Net\n").unwrap();
        assert!(
            package_members(&dir.join("nocat.inf"))
                .unwrap_err()
                .contains("no catalog")
        );
        // Links are not followed: not for a folder on the way, the catalog
        // or the INF itself.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            std::fs::remove_dir(dir.join("quoted name.sys")).unwrap();
            let outside = dir.join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("ssext.dll"), b"other").unwrap();
            std::fs::remove_dir_all(dir.join("x64")).unwrap();
            symlink(&outside, dir.join("x64")).unwrap();
            let err = package_members(&dir.join("ext.inf")).unwrap_err();
            assert!(err.contains("not a regular file"), "{err}");
            std::fs::remove_file(dir.join("x64")).unwrap();
            std::fs::create_dir(dir.join("x64")).unwrap();
            std::fs::write(dir.join("x64").join("ssext.dll"), b"dll").unwrap();
            assert!(package_members(&dir.join("ext.inf")).is_ok());
            std::fs::rename(dir.join("ssext64.cat"), outside.join("ssext64.cat")).unwrap();
            symlink(outside.join("ssext64.cat"), dir.join("ssext64.cat")).unwrap();
            assert!(package_members(&dir.join("ext.inf")).is_err());
            std::fs::remove_file(dir.join("ssext64.cat")).unwrap();
            std::fs::rename(outside.join("ssext64.cat"), dir.join("ssext64.cat")).unwrap();
            symlink(dir.join("ext.inf"), dir.join("link.inf")).unwrap();
            assert!(
                package_members(&dir.join("link.inf"))
                    .unwrap_err()
                    .contains("not a usable INF")
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn published_names() {
        for ok in ["oem1.inf", "OEM124.INF"] {
            assert!(super::is_published_inf(ok), "{ok}");
        }
        for bad in [
            "oem.inf",
            "oemx.inf",
            "usb.inf",
            r"..\oem1.inf",
            "oem1.inf.bak",
            "oem1.in",
        ] {
            assert!(!super::is_published_inf(bad), "{bad}");
        }
    }

    #[test]
    fn package_effect_classifies_null_wrapper_driver_and_mixed_infs() {
        use detent_core::PackageEffect;

        // AMDInterface.inf style: commented-out AddReg, empty AddService.
        let amd_null = Inf::parse(
            "[Version]\nClass=System\n\
             [Manufacturer]\n%AMD%=AMD,NTamd64.10.0...20348\n\
             [AMD.NTamd64.10.0...20348]\n%Dev%=AMDPCI64,PCI\\VEN_1022&DEV_1452\n\
             [AMDPCI64]\nAddReg=Install.AddReg\n\
             [Install.AddReg]\n; commented out\n\
             [AMDPCI64.Services]\nAddService = , 0x00000002\n",
        );
        assert_eq!(package_effect(&amd_null), PackageEffect::NameOnly);

        // CorsairHIDCoInstaller.inf style: delegates to input.inf + CoInstaller + EXE.
        let corsair = Inf::parse(
            "[Version]\nClass=HIDClass\n\
             [Manufacturer]\n%C%=Corsair,NTamd64\n\
             [Corsair.NTamd64]\n%Dev%=DevInstall,USB\\VID_1B1C&PID_0C0B\n\
             [DevInstall.NTamd64]\nInclude=input.inf\nNeeds=HID_Inst.NT\nCopyFiles=PromptCopy\n\
             [PromptCopy]\nCUEInstallPrompt.exe\n\
             [DevInstall.NTamd64.Services]\nInclude=input.inf\nNeeds=HID_Inst.NT.Services\n\
             [DevInstall.NTamd64.CoInstallers]\nAddReg=CoAddReg\n\
             [CoAddReg]\nHKR,,CoInstallers32,0x00010000,\"CorsairHIDCoInstaller64.dll,CorsairHIDCoInstaller\"\n",
        );
        assert_eq!(package_effect(&corsair), PackageEffect::InboxWrapper);

        // Real kernel driver (AMDPCIDev.inf style).
        let real = Inf::parse(
            "[Version]\nClass=System\n\
             [Manufacturer]\n%AMD%=AMD,NTamd64\n\
             [AMD.NTamd64]\n%Dev%=AMDPCIDev_Inst,PCI\\VEN_1022&DEV_1455\n\
             [AMDPCIDev_Inst.NTamd64]\nCopyFiles=Copy\n\
             [Copy]\nAMDPCIDev.sys\n\
             [AMDPCIDev_Inst.NTamd64.Services]\nAddService=AMDPCIDev,0x00000002,Svc\n",
        );
        assert_eq!(package_effect(&real), PackageEffect::Driver);

        // Monitor / EDID INF with real AddReg entries: NOT NameOnly.
        let monitor = Inf::parse(
            "[Version]\nClass=Monitor\n\
             [Manufacturer]\n%M%=Mon,NTamd64\n\
             [Mon.NTamd64]\n%Dev%=MonInst,MONITOR\\DEL4000\n\
             [MonInst]\nAddReg=Mon.AddReg\n\
             [Mon.AddReg]\nHKR,\"MODES\\2560,1440\",Mode1,,\"30-90,50-75,+,+\"\n\
             [MonInst.Services]\nAddService = , 0x00000002\n",
        );
        assert_eq!(package_effect(&monitor), PackageEffect::Driver);

        // Mixed INF (one null model, one real driver model): Unknown (fail safe).
        let mixed = Inf::parse(
            "[Version]\nClass=System\n\
             [Manufacturer]\n%M%=M,NTamd64\n\
             [M.NTamd64]\n%A%=NullSec,PCI\\VEN_1&DEV_1\n%B%=RealSec,PCI\\VEN_1&DEV_2\n\
             [NullSec.Services]\nAddService = , 0x00000002\n\
             [RealSec.Services]\nAddService = RealSvc, 0x00000002, Svc\n",
        );
        assert_eq!(package_effect(&mixed), PackageEffect::Unknown);

        // Empty/malformed INF: Unknown.
        assert_eq!(
            package_effect(&Inf::parse("[Version]\n")),
            PackageEffect::Unknown
        );
    }
}
