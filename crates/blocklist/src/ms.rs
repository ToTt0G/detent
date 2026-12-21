//! Microsoft's recommended driver block rules, read from the App Control
//! policy XML Microsoft publishes (`DriverPolicy_Enforced.xml` in
//! <https://aka.ms/VulnerableDriverBlockList>), and checked against the
//! files of a driver package.
//!
//! The policy denies kernel files three ways, and each is checked:
//!
//! - **Hash** rules (`<Deny Hash=…>`): the file's Authenticode SHA-1 or
//!   SHA-256. Page-hash rules are kept too; they never equal a whole-file
//!   hash, so they cost nothing.
//! - **File attribute** rules (`<FileAttrib>`, and `<Deny>` rules without a
//!   hash): an `OriginalFilename`, `InternalName`, `ProductName` or
//!   `FileDescription` from the version resource, with a file-version
//!   range. In the policy each one hangs off a denied signer; Detent
//!   ignores the signer and blocks on the attributes alone, which is
//!   stricter than Windows. A rule with only a minimum version is treated
//!   as covering every version.
//! - **Signer** rules (a denied `<Signer>` without file attributes): a
//!   certificate's TBS hash, plus the leaf's common name (`CertPublisher`)
//!   or Microsoft's OEM name for hardware-signed drivers (`CertOemID`) when
//!   the rule names one. They are checked against each file's embedded
//!   signature and each catalog (`.cat`) in the package. Any certificate
//!   in the signature may carry the name, again stricter than Windows. A
//!   rule naming an OEM is never widened: Microsoft's hardware-signing CA
//!   signs nearly every driver, so without the OEM it would block them all.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use detent_core::version::DriverVersion;

use crate::{
    pe::{self, PeError, PeFacts, VersionInfo},
    sig::SignerFacts,
};

const NS: &str = "urn:schemas-microsoft-com:sipolicy";
/// Largest policy XML accepted (today's is ~0.5 MiB).
pub const MAX_XML: usize = 16 << 20;
/// Largest catalog read.
const MAX_CATALOG: u64 = 32 << 20;

/// The policy XML could not be used.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyError {
    /// Larger than [`MAX_XML`].
    #[error("Microsoft's driver blocklist is larger than {} MiB", MAX_XML >> 20)]
    TooLarge,
    /// Not XML, or not an App Control policy.
    #[error("Microsoft's driver blocklist could not be read: {0}")]
    Malformed(String),
}

/// Which version-resource field a file rule names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    OriginalFilename,
    InternalName,
    ProductName,
    FileDescription,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileRule {
    id: String,
    field: Field,
    value: String,
    min: Option<DriverVersion>,
    max: Option<DriverVersion>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SignerRule {
    id: String,
    tbs: Vec<u8>,
    publisher: Option<String>,
    oem: Option<String>,
}

/// Microsoft's driver block rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MsPolicy {
    /// The policy's own version (`VersionEx`).
    pub version: String,
    hashes: HashMap<Vec<u8>, String>,
    files: Vec<FileRule>,
    signers: Vec<SignerRule>,
}

/// A package file the policy blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The file.
    pub file: PathBuf,
    /// The policy rule's id.
    pub rule: String,
}

impl Hit {
    /// One plain sentence's worth: what blocked it.
    #[must_use]
    pub fn reason(&self) -> String {
        let name = self.file.file_name().map_or_else(
            || self.file.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        format!("{name} is on Microsoft's vulnerable driver blocklist")
    }
}

/// A file could not be checked.
#[derive(Debug, thiserror::Error)]
#[error("{}: {source}", file.display())]
pub struct ScanError {
    /// The file.
    pub file: PathBuf,
    /// Why.
    #[source]
    pub source: PeError,
}

fn hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.is_empty() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn malformed(why: impl Into<String>) -> PolicyError {
    PolicyError::Malformed(why.into())
}

fn version_attr(
    n: roxmltree::Node<'_, '_>,
    name: &str,
) -> Result<Option<DriverVersion>, PolicyError> {
    n.attribute(name)
        .map(|v| {
            v.parse()
                .map_err(|_| malformed(format!("bad {name} {v:?}")))
        })
        .transpose()
}

fn file_rule(n: roxmltree::Node<'_, '_>) -> Result<Option<FileRule>, PolicyError> {
    let id = n
        .attribute("ID")
        .ok_or_else(|| malformed("a file rule without an ID"))?;
    let field = [
        ("FileName", Field::OriginalFilename),
        ("InternalName", Field::InternalName),
        ("ProductName", Field::ProductName),
        ("FileDescription", Field::FileDescription),
    ]
    .into_iter()
    .find_map(|(attr, f)| n.attribute(attr).map(|v| (f, v)));
    let Some((field, value)) = field else {
        return Ok(None); // e.g. a FilePath rule: not something a package has
    };
    if value == "*" || value.is_empty() {
        return Err(malformed(format!("{id} denies every file")));
    }
    Ok(Some(FileRule {
        id: id.to_owned(),
        field,
        value: value.to_owned(),
        min: version_attr(n, "MinimumFileVersion")?,
        max: version_attr(n, "MaximumFileVersion")?,
    }))
}

impl MsPolicy {
    /// Parses `DriverPolicy_Enforced.xml`.
    ///
    /// # Errors
    /// Too large, not XML, not an App Control policy, or a rule Detent
    /// can't read (a policy that is read only in part is refused whole).
    pub fn parse(xml: &[u8]) -> Result<Self, PolicyError> {
        if xml.len() > MAX_XML {
            return Err(PolicyError::TooLarge);
        }
        let text = std::str::from_utf8(xml).map_err(|_| malformed("not UTF-8"))?;
        let text = text.trim_start_matches('\u{FEFF}');
        let doc = roxmltree::Document::parse(text).map_err(|e| malformed(e.to_string()))?;
        let root = doc.root_element();
        if !root.has_tag_name((NS, "SiPolicy")) {
            return Err(malformed("not an App Control policy"));
        }
        let el = |name: &'static str| {
            root.descendants()
                .filter(move |n| n.has_tag_name((NS, name)))
        };
        let mut policy = Self {
            version: el("VersionEx")
                .next()
                .and_then(|n| n.text())
                .unwrap_or_default()
                .trim()
                .to_owned(),
            ..Self::default()
        };

        let mut attribs: HashMap<&str, FileRule> = HashMap::new();
        for n in el("Deny") {
            let id = n
                .attribute("ID")
                .ok_or_else(|| malformed("a Deny rule without an ID"))?;
            if let Some(h) = n.attribute("Hash") {
                let bytes = hex(h).ok_or_else(|| malformed(format!("bad hash in {id}")))?;
                policy.hashes.insert(bytes, id.to_owned());
            } else if let Some(rule) = file_rule(n)? {
                policy.files.push(rule);
            }
        }
        for n in el("FileAttrib") {
            if let Some(rule) = file_rule(n)? {
                attribs.insert(n.attribute("ID").unwrap_or_default(), rule);
            }
        }

        let denied: HashSet<&str> = el("DeniedSigner")
            .filter_map(|n| n.attribute("SignerId"))
            .collect();
        let mut used = HashSet::new();
        for s in el("Signer") {
            let id = s
                .attribute("ID")
                .ok_or_else(|| malformed("a Signer without an ID"))?;
            if !denied.contains(id) {
                continue;
            }
            let child =
                |name: &'static str| s.children().filter(move |c| c.has_tag_name((NS, name)));
            let refs: Vec<&str> = child("FileAttribRef")
                .filter_map(|r| r.attribute("RuleID"))
                .collect();
            if refs.is_empty() {
                let Some(root_cert) = child("CertRoot").next() else {
                    return Err(malformed(format!("{id} names no certificate")));
                };
                if root_cert.attribute("Type") != Some("TBS") {
                    continue; // well-known roots: Microsoft's own, never on a denylist
                }
                let tbs = root_cert
                    .attribute("Value")
                    .and_then(hex)
                    .ok_or_else(|| malformed(format!("bad TBS in {id}")))?;
                let value = |name| {
                    child(name)
                        .next()
                        .and_then(|c| c.attribute("Value"))
                        .map(str::to_owned)
                };
                policy.signers.push(SignerRule {
                    id: id.to_owned(),
                    tbs,
                    publisher: value("CertPublisher"),
                    oem: value("CertOemID"),
                });
            } else {
                for r in refs {
                    if used.insert(r) {
                        let rule = attribs.get(r).ok_or_else(|| {
                            malformed(format!("{id} refers to a missing rule {r}"))
                        })?;
                        policy.files.push(rule.clone());
                    }
                }
            }
        }
        if policy.hashes.is_empty() && policy.files.is_empty() && policy.signers.is_empty() {
            return Err(malformed("no deny rules"));
        }
        Ok(policy)
    }

    /// Numbers of hash, file-attribute and signer rules.
    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize) {
        (self.hashes.len(), self.files.len(), self.signers.len())
    }

    /// The first rule a PE file's facts break.
    #[must_use]
    pub fn check_pe(&self, facts: &PeFacts) -> Option<&str> {
        for h in [&facts.sha1, &facts.sha256] {
            if let Some(id) = self.hashes.get(h) {
                return Some(id);
            }
        }
        if let Some(v) = &facts.version
            && let Some(r) = self.files.iter().find(|r| file_matches(r, v))
        {
            return Some(&r.id);
        }
        facts
            .signatures
            .iter()
            .filter_map(|s| SignerFacts::parse(s).ok())
            .find_map(|s| self.check_signer(&s))
    }

    /// The first signer rule a signature breaks.
    #[must_use]
    pub fn check_signer(&self, s: &SignerFacts) -> Option<&str> {
        let named = |want: &Option<String>, have: &[String]| {
            want.as_ref()
                .is_none_or(|w| have.iter().any(|h| h.trim().eq_ignore_ascii_case(w.trim())))
        };
        self.signers
            .iter()
            .find(|r| {
                s.tbs_hashes.contains(&r.tbs)
                    && named(&r.publisher, &s.common_names)
                    && named(&r.oem, &s.program_names)
            })
            .map(|r| r.id.as_str())
    }

    /// Checks every file of a package: PE files (by content, whatever
    /// their name) against all three kinds of rules, catalogs (`.cat`)
    /// against the signer rules. Other files are skipped.
    ///
    /// # Errors
    /// A file could not be read, or is a malformed PE file or signature:
    /// it can't be shown to be off the list, so the caller refuses.
    pub fn screen(&self, files: &[PathBuf]) -> Result<Option<Hit>, ScanError> {
        for file in files {
            let err = |source| ScanError {
                file: file.clone(),
                source,
            };
            let rule = if is_catalog(file) {
                let blob = read_capped(file, MAX_CATALOG).map_err(err)?;
                let s = SignerFacts::parse(&blob)
                    .map_err(|_| err(PeError::Malformed("unreadable catalog signature")))?;
                self.check_signer(&s).map(str::to_owned)
            } else if pe::is_pe(file).map_err(|e| err(e.into()))? {
                let facts = pe::read(file).map_err(err)?;
                for s in &facts.signatures {
                    SignerFacts::parse(s)
                        .map_err(|_| err(PeError::Malformed("unreadable embedded signature")))?;
                }
                self.check_pe(&facts).map(str::to_owned)
            } else {
                None
            };
            if let Some(rule) = rule {
                return Ok(Some(Hit {
                    file: file.clone(),
                    rule,
                }));
            }
        }
        Ok(None)
    }
}

fn is_catalog(p: &Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("cat"))
}

fn read_capped(p: &Path, max: u64) -> Result<Vec<u8>, PeError> {
    use std::io::Read;
    let f = std::fs::File::open(p)?;
    if f.metadata()?.len() > max {
        return Err(PeError::TooLarge);
    }
    let mut out = Vec::new();
    f.take(max).read_to_end(&mut out)?;
    Ok(out)
}

fn file_matches(r: &FileRule, v: &VersionInfo) -> bool {
    let values = match r.field {
        Field::OriginalFilename => &v.original_filename,
        Field::InternalName => &v.internal_name,
        Field::ProductName => &v.product_name,
        Field::FileDescription => &v.file_description,
    };
    if !values.iter().any(|x| x.eq_ignore_ascii_case(&r.value)) {
        return false;
    }
    // A minimum without a maximum covers every version (see the module
    // docs); a file without a version can't show it is outside the range.
    match (v.file_version, r.max) {
        (Some(fv), Some(max)) => r.min.is_none_or(|min| min <= fv) && fv <= max,
        _ => true,
    }
}

#[cfg(test)]
mod tests;
