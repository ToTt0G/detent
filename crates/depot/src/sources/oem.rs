//! What the Dell, HP and Lenovo upstreams share. All three publish one
//! catalog per PC model, so they are indexed **on demand**: a subscriber's
//! SMBIOS identity picks the model, its catalog is read and its offers are
//! kept.
//!
//! - [`Models`]: the models subscribers have named (`work_dir/seen.json`)
//!   and each model's offers (`work_dir/models/<key>.json`), reused for a
//!   day ([`MODEL_TTL_SECS`]). [`Indexer::refresh`](crate::source::Indexer::refresh)
//!   re-reads every model named in the last [`FORGET_AFTER_DAYS`] days, so a
//!   new driver is found without the PC reporting again.
//! - [`pick_infs_for_arch`]: one OEM package often holds the same driver for
//!   several architectures, and an INF per device family; the bundle holds
//!   every INF that lists the offer's ids **and** has models for the
//!   offer's architecture, the best first.
//! - [`download_checked`]: a payload download, refused unless its size and
//!   SHA-256 are the ones the vendor's catalog published.
//! - Small parsers for what all three catalogs carry: UTF-16 XML, loose
//!   version strings, architecture names.

use std::{
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use detent_catalog::net::AllowList;
use detent_core::{ids::HardwareId, version::DriverVersion};
use serde::{Deserialize, Serialize};

use super::catalog::shared::{self, JsonState, from_catalog};
use crate::source::{Ctx, IndexedOffer, SourceError};

/// A model's offers are read again after this long.
pub(crate) const MODEL_TTL_SECS: i64 = 24 * 3600;
/// Models no inventory has named for this long are no longer read.
pub(crate) const FORGET_AFTER_DAYS: i64 = 60;
/// Most models remembered per upstream.
pub(crate) const MAX_MODELS: usize = 64;
/// Largest catalog XML read (Dell's per-model files are ~10 MB as UTF-16).
pub(crate) const MAX_XML_BYTES: u64 = 64 * 1024 * 1024;

/// One model a subscriber has, by the upstream's key for it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Seen {
    key: String,
    /// Days since 1970 when an inventory last named it.
    last_seen: i64,
}

/// One model's offers as last read.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Cached {
    /// Unix seconds.
    fetched: i64,
    offers: Vec<IndexedOffer>,
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Whether `key` is usable as a file name and a cache key: 1–64 of
/// `A-Z a-z 0-9 . _ -`, not starting with a dot.
#[must_use]
pub(crate) fn safe_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && !key.starts_with('.')
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The models an upstream has been asked about, and their cached offers.
#[derive(Debug, Clone)]
pub(crate) struct Models {
    ctx: Ctx,
    seen: JsonState,
}

impl Models {
    /// The models of the upstream whose working folder `ctx` names.
    #[must_use]
    pub(crate) fn new(ctx: &Ctx) -> Self {
        Self {
            ctx: ctx.clone(),
            seen: JsonState::new(ctx, "seen.json"),
        }
    }

    /// Notes that an inventory named `key` today.
    pub(crate) fn remember(&self, key: &str) -> Result<(), SourceError> {
        let day = now() / 86_400;
        let seen = merge_seen(self.seen.load(), Some(key), day);
        self.seen.save(&seen)
    }

    /// Every model named in the last [`FORGET_AFTER_DAYS`] days (the list
    /// is pruned as it is read).
    pub(crate) fn keys(&self) -> Result<Vec<String>, SourceError> {
        let seen = merge_seen(self.seen.load(), None, now() / 86_400);
        self.seen.save(&seen)?;
        Ok(seen.into_iter().map(|s| s.key).collect())
    }

    /// `key`'s offers: the cached ones if younger than [`MODEL_TTL_SECS`],
    /// else `read()`'s, which are then cached. A failed read falls back to
    /// an older cache, if there is one, rather than losing the model's
    /// offers until the next refresh.
    pub(crate) fn offers(
        &self,
        key: &str,
        read: impl FnOnce() -> Result<Vec<IndexedOffer>, SourceError>,
    ) -> Result<Vec<IndexedOffer>, SourceError> {
        if !safe_key(key) {
            return Err(SourceError::BadData(format!("unusable model key {key:?}")));
        }
        let state = JsonState::new(&self.ctx, &format!("models/{key}.json"));
        let cached: Option<Cached> = state.load();
        let now = now();
        if let Some(c) = &cached
            && (0..MODEL_TTL_SECS).contains(&(now - c.fetched))
        {
            return Ok(c.offers.clone());
        }
        match read() {
            Ok(offers) => {
                state.save(&Cached {
                    fetched: now,
                    offers: offers.clone(),
                })?;
                Ok(offers)
            }
            Err(e) => cached.map(|c| c.offers).ok_or(e),
        }
    }
}

/// `seen` with `new` (if any) marked as named on `day`, old entries dropped
/// and the list capped (most recently named kept).
fn merge_seen(mut seen: Vec<Seen>, new: Option<&str>, day: i64) -> Vec<Seen> {
    if let Some(key) = new {
        match seen.iter_mut().find(|s| s.key == key) {
            Some(s) => s.last_seen = s.last_seen.max(day),
            None => seen.push(Seen {
                key: key.to_owned(),
                last_seen: day,
            }),
        }
    }
    seen.retain(|s| day - s.last_seen <= FORGET_AFTER_DAYS && safe_key(&s.key));
    seen.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.cmp(b)));
    seen.truncate(MAX_MODELS);
    seen.sort();
    seen
}

/// Whether SMBIOS manufacturer `m` names `vendor` (case-insensitive word,
/// e.g. `Dell Inc.` for `dell`, `HP`/`Hewlett-Packard` for `hp`).
#[must_use]
pub(crate) fn made_by(m: Option<&str>, vendors: &[&str]) -> bool {
    let Some(m) = m else { return false };
    let m = m.to_ascii_lowercase();
    m.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .any(|w| vendors.contains(&w))
}

/// `"x64"`, `"64"`, `"AMD64"`, `"x86"`, `"ARM64"` … as the depot's
/// architecture names.
#[must_use]
pub(crate) fn arch_name(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "x64" | "64" | "amd64" | "64-bit" | "x86_64" => Some("amd64"),
        "x86" | "32" | "32-bit" | "i386" => Some("x86"),
        "arm64" | "aarch64" => Some("arm64"),
        _ => None,
    }
}

/// The leading dotted number of `s` as a driver version (`"1.2.3.4 A00"` →
/// 1.2.3.4); `None` if it has more than four parts or none.
#[must_use]
pub(crate) fn loose_version(s: &str) -> Option<DriverVersion> {
    let head: String = s
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let head = head.trim_end_matches('.');
    if head.is_empty() {
        return None;
    }
    head.parse().ok()
}

/// A hardware id from a vendor catalog, upper case; `None` for anything
/// that is not one (wildcards included).
#[must_use]
pub(crate) fn vendor_hwid(s: &str) -> Option<HardwareId> {
    let s = s.trim();
    if s.is_empty() || s.contains(['*', '?', ' ']) || !s.contains('\\') {
        return None;
    }
    shared::hwid(&s.to_ascii_uppercase())
}

/// XML bytes as text: UTF-16 (with a byte-order mark, as Dell writes it) or
/// UTF-8 (a BOM dropped).
pub(crate) fn xml_text(bytes: &[u8]) -> Result<String, SourceError> {
    let bad = || SourceError::BadData("catalog XML is not valid UTF-8 or UTF-16".into());
    let utf16 = |b: &[u8], le: bool| -> Result<String, SourceError> {
        let (pairs, rest) = b.as_chunks::<2>();
        if !rest.is_empty() {
            return Err(bad());
        }
        let units = pairs.iter().map(|&c| {
            if le {
                u16::from_le_bytes(c)
            } else {
                u16::from_be_bytes(c)
            }
        });
        char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .map_err(|_| bad())
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, true),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, false),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8(rest.to_vec()).map_err(|_| bad()),
        _ => String::from_utf8(bytes.to_vec()).map_err(|_| bad()),
    }
}

/// Parses catalog XML (DTDs refused, as roxmltree does by default).
pub(crate) fn parse_xml(text: &str) -> Result<roxmltree::Document<'_>, SourceError> {
    roxmltree::Document::parse(text).map_err(|e| SourceError::BadData(format!("catalog XML: {e}")))
}

/// The child elements of `node` named `name` (namespace ignored).
pub(crate) fn children<'a, 'i>(
    node: roxmltree::Node<'a, 'i>,
    name: &'static str,
) -> impl Iterator<Item = roxmltree::Node<'a, 'i>> {
    node.children()
        .filter(move |c| c.is_element() && c.tag_name().name() == name)
}

/// The first child element of `node` named `name`.
#[must_use]
pub(crate) fn child<'a, 'i>(
    node: roxmltree::Node<'a, 'i>,
    name: &'static str,
) -> Option<roxmltree::Node<'a, 'i>> {
    children(node, name).next()
}

/// The trimmed text of `node`'s first child named `name`, if not empty.
#[must_use]
pub(crate) fn child_text(node: roxmltree::Node<'_, '_>, name: &'static str) -> Option<String> {
    child(node, name)
        .and_then(|c| c.text())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
}

/// A lowercase 64-digit hex SHA-256, if `s` is one.
#[must_use]
pub(crate) fn sha256_hex(s: &str) -> Option<String> {
    let s = s.trim();
    (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

/// Downloads `url` to `dest` and checks it is `size` bytes (when known)
/// with SHA-256 `sha256`; a file that is not is deleted and refused.
/// `max` caps the download either way.
#[allow(clippy::too_many_arguments, reason = "one call site per upstream")]
pub(crate) fn download_checked(
    ctx: &Ctx,
    url: &str,
    hosts: &AllowList,
    dest: &Path,
    size: Option<u64>,
    sha256: &str,
    max: u64,
    cancel: &AtomicBool,
) -> Result<(), SourceError> {
    if size.is_some_and(|s| s > max) {
        return Err(SourceError::BadData(format!("{url}: too large")));
    }
    let got = shared::net(ctx)
        .download(
            url,
            hosts,
            dest,
            size.unwrap_or(max),
            &|done, total| ctx.progress.report(done, total),
            cancel,
        )
        .map_err(from_catalog)?;
    let (hash, _) = shared::hash_file(dest)?;
    if size.is_some_and(|s| s != got) || hash != sha256 {
        let _ = std::fs::remove_file(dest);
        return Err(SourceError::Hash(format!(
            "{url}: {got} bytes with SHA-256 {hash}, the catalog says {} and {sha256}",
            size.map_or_else(|| "any size".to_owned(), |s| s.to_string())
        )));
    }
    Ok(())
}

/// How well an INF suits `arch`: 2 if its `[Manufacturer]` decorates a
/// models section for it (`NTamd64…`), 1 if it decorates none (any
/// architecture), 0 if it only names others.
fn arch_fit(inf: &detent_wu::inf::Inf, arch: &str) -> u8 {
    let want = format!("nt{arch}");
    let mut decorated = false;
    for line in inf.section("Manufacturer") {
        for d in line.values.iter().skip(1) {
            let d = d.trim().to_ascii_lowercase();
            let platform = d.split('.').next().unwrap_or("");
            if matches!(
                platform,
                "ntamd64" | "ntx86" | "ntarm64" | "ntarm" | "ntia64"
            ) {
                decorated = true;
                if platform == want {
                    return 2;
                }
            }
        }
    }
    u8::from(!decorated)
}

/// The INF of the package extracted into `dir` that a bundle for an offer
/// listing `hwids` for `arch` is cut from: among the INFs listing any of
/// the ids (or, failing that, ids they start with), one with models for
/// `arch`, then the one listing the most ids, then the first by path.
/// `None` if no INF lists any or none suits `arch`.
#[cfg(test)]
pub(crate) fn pick_inf_for_arch(
    dir: &Path,
    hwids: &[HardwareId],
    arch: &str,
) -> Result<Option<PathBuf>, SourceError> {
    Ok(pick_infs_for_arch(dir, hwids, arch)?.and_then(|v| v.into_iter().next()))
}

/// Every INF of the package extracted into `dir` that lists any of
/// `hwids` (or, failing that, ids they start with) and suits `arch`, best
/// first: models for `arch`, then the most ids, then by path. A package often has an INF
/// per device family, and an offer for the package lists all their ids;
/// [`crate::bundle::write_bundle_infs`] bundles them together. `None` if
/// there is none.
pub(crate) fn pick_infs_for_arch(
    dir: &Path,
    hwids: &[HardwareId],
    arch: &str,
) -> Result<Option<Vec<PathBuf>>, SourceError> {
    let ids: Vec<&str> = hwids.iter().map(HardwareId::as_str).collect();
    let mut found = detent_catalog::package::infs_listing(dir, &ids).map_err(from_catalog)?;
    if found.is_empty() {
        found = detent_catalog::package::infs_listing_prefixes(dir, &ids).map_err(from_catalog)?;
    }
    let mut fits: Vec<((u8, usize), usize, PathBuf)> = Vec::new();
    for (i, (rel, n)) in found.into_iter().enumerate() {
        let rel = detent_catalog::extract::safe_relative(&rel)
            .ok_or_else(|| SourceError::BadData(format!("unsafe INF path {rel:?}")))?;
        let path = dir.join(rel);
        let bytes = read_capped(&path, crate::bundle::MAX_INF_BYTES)?;
        let fit = arch_fit(
            &detent_wu::inf::Inf::parse(&detent_wu::inf::decode(&bytes)),
            arch,
        );
        if fit > 0 {
            fits.push(((fit, n), i, path));
        }
    }
    // Best fit and most ids first; `found` is sorted by path, so ties keep
    // that order.
    fits.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    Ok((!fits.is_empty()).then(|| fits.into_iter().map(|(_, _, p)| p).collect()))
}

/// Reads at most `max` bytes of `path`; more is an error.
pub(crate) fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, SourceError> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path)?
        .take(max + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(SourceError::BadData(format!(
            "{} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

/// The architecture an offer was made for (its first OS range's), amd64
/// if it names none.
#[must_use]
pub(crate) fn offer_arch(offer: &IndexedOffer) -> &str {
    offer.os.first().map_or("amd64", |r| r.arch.as_str())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn ctx(dir: &Path) -> Ctx {
        Ctx {
            work_dir: dir.join("work"),
            shelf_dir: dir.join("shelf"),
            temp_dir: dir.join("tmp"),
            user_agent: "test".into(),
            progress: crate::source::Progress::default(),
        }
    }

    #[test]
    fn keys_are_checked() {
        assert!(safe_key("0C00"));
        assert!(safe_key("896d_64_11.0.24h2"));
        for bad in ["", "../x", ".hidden", "a/b", "a b", &"x".repeat(65)] {
            assert!(!safe_key(bad), "{bad:?}");
        }
    }

    #[test]
    fn seen_models_merge_expire_and_cap() {
        let s = |k: &str, d| Seen {
            key: k.into(),
            last_seen: d,
        };
        let merged = merge_seen(vec![s("0C00", 10), s("0A9D", 1)], Some("0C00"), 70);
        assert_eq!(merged, vec![s("0C00", 70)]);
        let many: Vec<Seen> = (0..100).map(|i| s(&format!("{i:04X}"), i)).collect();
        assert_eq!(merge_seen(many, None, 99).len(), MAX_MODELS.min(61));
        assert_eq!(merge_seen(vec![s("../x", 5)], None, 5), vec![]);
    }

    #[test]
    fn model_offers_are_cached_and_kept_on_failure() {
        let root = tempfile::tempdir().unwrap();
        let c = ctx(root.path());
        let models = Models::new(&c);
        let calls = std::cell::Cell::new(0);
        let read = || {
            calls.set(calls.get() + 1);
            Ok(Vec::new())
        };
        models.offers("0C00", read).unwrap();
        models.offers("0C00", read).unwrap();
        assert_eq!(calls.get(), 1);
        // Stale: read again; a failure falls back to the old offers.
        let path = root.path().join("work/models/0C00.json");
        fs::write(&path, r#"{"fetched":0,"offers":[]}"#).unwrap();
        assert!(
            models
                .offers("0C00", || Err(SourceError::Network("down".into())))
                .unwrap()
                .is_empty()
        );
        assert!(
            models
                .offers("FFFF", || Err(SourceError::Network("down".into())))
                .is_err()
        );
        assert!(models.offers("../x", read).is_err());
        models.remember("0C00").unwrap();
        models.remember("0A9D").unwrap();
        assert_eq!(models.keys().unwrap(), ["0A9D", "0C00"]);
    }

    #[test]
    fn small_parsers() {
        assert!(made_by(Some("Dell Inc."), &["dell"]));
        assert!(made_by(Some("Hewlett-Packard"), &["hp", "hewlett-packard"]));
        assert!(made_by(Some("HP"), &["hp"]));
        assert!(!made_by(Some("Shopping Inc"), &["hp"]));
        assert!(!made_by(None, &["dell"]));
        assert_eq!(arch_name("x64"), Some("amd64"));
        assert_eq!(arch_name("ARM64"), Some("arm64"));
        assert_eq!(arch_name("ia64"), None);
        assert_eq!(
            loose_version("1.88.4843.0").unwrap().to_string(),
            "1.88.4843.0"
        );
        assert_eq!(
            loose_version("6.0.9655.1 A 2").unwrap().to_string(),
            "6.0.9655.1"
        );
        assert_eq!(loose_version("01.20.02").unwrap().to_string(), "1.20.2.0");
        assert_eq!(loose_version("RTK20390.SPS50887"), None);
        assert_eq!(loose_version("1.2.3.4.5"), None);
        assert_eq!(
            vendor_hwid("pci\\ven_8086&dev_51e8").unwrap().as_str(),
            "PCI\\VEN_8086&DEV_51E8"
        );
        assert_eq!(vendor_hwid("USB\\VID_*"), None);
        assert_eq!(vendor_hwid("INTC1055"), None);
        assert!(sha256_hex(&"A".repeat(64)).is_some());
        assert!(sha256_hex("abc").is_none());
    }

    #[test]
    fn xml_text_reads_utf16_and_utf8() {
        let mut le = vec![0xFF, 0xFE];
        for u in "<a>é</a>".encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(xml_text(&le).unwrap(), "<a>é</a>");
        assert_eq!(xml_text(b"\xEF\xBB\xBF<a/>").unwrap(), "<a/>");
        assert!(xml_text(&[0xFF, 0xFE, 0x00]).is_err());
        let doc =
            parse_xml(r#"<?xml version="1.0" encoding="utf-16"?><r xmlns="x"><k> v </k></r>"#)
                .unwrap();
        assert_eq!(child_text(doc.root_element(), "k").as_deref(), Some("v"));
        assert!(parse_xml("<!DOCTYPE r [<!ENTITY e 'x'>]><r>&e;</r>").is_err());
    }

    fn inf(manufacturer: &str, ids: &[&str]) -> String {
        let mut s =
            format!("[Version]\nSignature=\"$WINDOWS NT$\"\n[Manufacturer]\n%M%={manufacturer}\n");
        let section = manufacturer.split(',').next().unwrap().trim();
        for deco in manufacturer.split(',').skip(1) {
            s.push_str(&format!("[{section}.{}]\n", deco.trim()));
            for id in ids {
                s.push_str(&format!("%D%=Inst,{id}\n"));
            }
        }
        if !manufacturer.contains(',') {
            s.push_str(&format!("[{section}]\n"));
            for id in ids {
                s.push_str(&format!("%D%=Inst,{id}\n"));
            }
        }
        s.push_str("[Strings]\nM=\"m\"\nD=\"d\"\n");
        s
    }

    #[test]
    fn the_inf_for_the_offer_architecture_is_picked() {
        let root = tempfile::tempdir().unwrap();
        let d = root.path();
        for (dir, m) in [
            ("a_x86", "Models,NTx86"),
            ("b_x64", "Models,NTamd64.10.0...19041"),
            ("c_arm", "Models,NTarm64"),
        ] {
            fs::create_dir_all(d.join(dir)).unwrap();
            fs::write(
                d.join(dir).join("drv.inf"),
                inf(m, &["PCI\\VEN_8086&DEV_51E8&SUBSYS_0B231028"]),
            )
            .unwrap();
        }
        let ids = [shared::hwid("PCI\\VEN_8086&DEV_51E8").unwrap()];
        assert_eq!(
            pick_inf_for_arch(d, &ids, "amd64").unwrap().unwrap(),
            d.join("b_x64").join("drv.inf")
        );
        assert_eq!(
            pick_inf_for_arch(d, &ids, "x86").unwrap().unwrap(),
            d.join("a_x86").join("drv.inf")
        );
        fs::remove_dir_all(d.join("c_arm")).unwrap();
        assert_eq!(pick_inf_for_arch(d, &ids, "arm64").unwrap(), None);
        // An undecorated INF suits any architecture.
        fs::create_dir_all(d.join("z_any")).unwrap();
        fs::write(
            d.join("z_any/any.inf"),
            inf("Models", &["PCI\\VEN_8086&DEV_51E8"]),
        )
        .unwrap();
        assert_eq!(
            pick_inf_for_arch(d, &ids, "arm64").unwrap().unwrap(),
            d.join("z_any").join("any.inf")
        );
    }
}
