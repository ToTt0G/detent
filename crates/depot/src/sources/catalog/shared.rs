//! What the Microsoft Update Catalog, NVIDIA, AMD and Intel upstreams share.
//! All four build on `detent_catalog` (its HTTP client with per-host
//! allow-lists and size caps, its CAB and 7z extraction with path checks),
//! so the glue lives in one place:
//!
//! - [`run_blocking`]: their network and archive work is blocking; it runs on
//!   a thread of its own, and dropping the future raises the cancel flag
//!   the work checks between steps (the seam requires cancel-safety).
//! - [`from_catalog`]: `detent_catalog`'s errors as the seam's.
//! - [`Scratch`]: a fresh folder under `Ctx::temp_dir`, removed on drop, so a
//!   fetch never leaves a multi-GB installer behind, whether it succeeds,
//!   fails or is cancelled.
//! - [`pick_inf`]: which INF of an extracted package a bundle is cut from.
//! - [`JsonState`]: a small JSON file in `Ctx::work_dir`, written atomically.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use detent_catalog::{
    error::SourceError as CatalogError,
    net::{Net, UreqTransport},
};
use detent_core::{
    ids::{ClassGuid, HardwareId},
    version::DriverDate,
};
use serde::{Serialize, de::DeserializeOwned};
use sha2::Digest;

use crate::source::{Ctx, SourceError};

/// The display adapter setup class.
pub(crate) const DISPLAY_CLASS: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";

/// The `Extension` setup class.
pub(crate) const EXTENSION_CLASS: &str = detent_core::device::EXTENSION_CLASS_GUID;

/// Most bytes of a JSON state file we read back.
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;

/// `detent_catalog`'s error as the seam's.
pub(crate) fn from_catalog(e: CatalogError) -> SourceError {
    match e {
        CatalogError::Network { .. } | CatalogError::Http { .. } => {
            SourceError::Network(e.to_string())
        }
        CatalogError::HashMismatch => SourceError::Hash(e.to_string()),
        CatalogError::Io { source, .. } => SourceError::Io(source),
        CatalogError::Unexpected { .. }
        | CatalogError::NotAllowed(_)
        | CatalogError::TooLarge { .. }
        | CatalogError::Mismatch(_)
        | CatalogError::Verification(_)
        | CatalogError::Archive { .. } => SourceError::BadData(e.to_string()),
        CatalogError::Unavailable(_) | CatalogError::Cancelled => SourceError::Other(e.to_string()),
    }
}

/// Runs `f` on a thread of its own. Dropping the returned future sets the
/// flag `f` gets; `f` should pass it to every download and extraction.
pub(crate) async fn run_blocking<T, F>(name: &str, f: F) -> Result<T, SourceError>
where
    T: Send + 'static,
    F: FnOnce(&AtomicBool) -> Result<T, SourceError> + Send + 'static,
{
    match detent_catalog::blocking::run(name, move |cancel| Ok(f(cancel))).await {
        Ok(r) => r,
        Err(e) => Err(from_catalog(e)),
    }
}

/// The HTTP client every one of these upstreams uses, sending the depot's
/// user agent.
pub(crate) fn net(ctx: &Ctx) -> Net {
    Net::new(Arc::new(UreqTransport::with_user_agent(&ctx.user_agent)))
}

/// A fresh, empty folder under `Ctx::temp_dir`, removed with everything in
/// it when dropped.
#[derive(Debug)]
pub(crate) struct Scratch {
    dir: tempfile::TempDir,
}

impl Scratch {
    /// A new scratch folder named after `tag`.
    pub(crate) fn new(ctx: &Ctx, tag: &str) -> Result<Self, SourceError> {
        fs::create_dir_all(&ctx.temp_dir)?;
        let dir = tempfile::Builder::new()
            .prefix(&format!("{tag}-"))
            .tempdir_in(&ctx.temp_dir)?;
        Ok(Self { dir })
    }

    /// The folder.
    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }
}

/// The INF of the package extracted into `dir` that a bundle for an offer
/// listing `hwids` is cut from: the INF that lists the most of them, the
/// first by path on a tie. `None` if no INF lists any.
pub(crate) fn pick_inf(dir: &Path, hwids: &[HardwareId]) -> Result<Option<PathBuf>, SourceError> {
    pick_inf_with(dir, hwids, detent_catalog::package::infs_listing)
}

/// [`pick_inf`] for ids that are device prefixes (an INF's
/// `PCI\VEN_8086&DEV_2723&SUBSYS_…` lists `PCI\VEN_8086&DEV_2723`).
pub(crate) fn pick_inf_by_prefix(
    dir: &Path,
    hwids: &[HardwareId],
) -> Result<Option<PathBuf>, SourceError> {
    pick_inf_with(dir, hwids, detent_catalog::package::infs_listing_prefixes)
}

type Listing = fn(&Path, &[&str]) -> Result<Vec<(String, usize)>, CatalogError>;

fn pick_inf_with(
    dir: &Path,
    hwids: &[HardwareId],
    listing: Listing,
) -> Result<Option<PathBuf>, SourceError> {
    let ids: Vec<&str> = hwids.iter().map(HardwareId::as_str).collect();
    let found = listing(dir, &ids).map_err(from_catalog)?;
    // `infs_listing` is sorted by path; keep the first of the best.
    let mut best: Option<(String, usize)> = None;
    for (rel, n) in found {
        if best.as_ref().is_none_or(|(_, b)| n > *b) {
            best = Some((rel, n));
        }
    }
    let Some((rel, _)) = best else {
        return Ok(None);
    };
    let rel = detent_catalog::extract::safe_relative(&rel)
        .ok_or_else(|| SourceError::BadData(format!("unsafe INF path {rel:?}")))?;
    Ok(Some(dir.join(rel)))
}

/// Lowercase hex SHA-256 and SHA-1 of a file, in one read.
pub(crate) fn hash_file(path: &Path) -> Result<(String, String), SourceError> {
    let mut f = fs::File::open(path)?;
    let mut s256 = sha2::Sha256::new();
    let mut s1 = sha1::Sha1::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        s256.update(&buf[..n]);
        s1.update(&buf[..n]);
    }
    Ok((hex::encode(s256.finalize()), hex::encode(s1.finalize())))
}

/// Now, RFC 3339, for a bundle's provenance.
pub(crate) fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

/// A hardware id, if `s` is one.
pub(crate) fn hwid(s: &str) -> Option<HardwareId> {
    HardwareId::new(s).ok()
}

/// A class GUID constant of this module.
pub(crate) fn class(guid: &str) -> Option<ClassGuid> {
    ClassGuid::new(guid).ok()
}

/// `m/d/yyyy` (US order, as AMD and the catalog write dates).
pub(crate) fn us_date(s: &str) -> Option<DriverDate> {
    let s = s.trim();
    s.contains('/').then(|| DriverDate::parse(s).ok()).flatten()
}

/// A small JSON file in an upstream's `work_dir`. Missing or unreadable
/// state is the default (it is a cache of what to ask, never a verdict);
/// writes go to a temp file that is then renamed over the old one.
#[derive(Debug, Clone)]
pub(crate) struct JsonState {
    path: PathBuf,
}

impl JsonState {
    /// `<work_dir>/<name>`.
    pub(crate) fn new(ctx: &Ctx, name: &str) -> Self {
        Self {
            path: ctx.work_dir.join(name),
        }
    }

    /// The stored value, or the default.
    pub(crate) fn load<T: DeserializeOwned + Default>(&self) -> T {
        let Ok(f) = fs::File::open(&self.path) else {
            return T::default();
        };
        let mut buf = Vec::new();
        if f.take(MAX_STATE_BYTES + 1).read_to_end(&mut buf).is_err()
            || buf.len() as u64 > MAX_STATE_BYTES
        {
            return T::default();
        }
        serde_json::from_slice(&buf).unwrap_or_default()
    }

    /// Stores `value`.
    pub(crate) fn save<T: Serialize>(&self, value: &T) -> Result<(), SourceError> {
        let dir = self
            .path
            .parent()
            .ok_or_else(|| SourceError::Other("state file has no folder".into()))?;
        fs::create_dir_all(dir)?;
        let body = serde_json::to_vec_pretty(value)
            .map_err(|e| SourceError::Other(format!("state: {e}")))?;
        let tmp = tempfile::NamedTempFile::new_in(dir)?;
        fs::write(tmp.path(), body)?;
        tmp.persist(&self.path)
            .map_err(|e| SourceError::Io(e.error))?;
        Ok(())
    }
}

/// A sample PC for the live checks (`cargo test -- --ignored`): a GTX 1060,
/// an Intel Wi-Fi 6 AX200, a Realtek ALC897 codec and a Radeon RX 6800.
#[cfg(test)]
pub(crate) fn sample_inventory() -> detent_depot_proto::Inventory {
    let dev = |inst: &str, class: &str, guid: &str, hw: &[&str], compat: &[&str]| {
        serde_json::json!({
            "instance_id": inst,
            "hardware_ids": hw,
            "compatible_ids": compat,
            "class_guid": guid,
            "class_name": class,
            "name": class,
            "manufacturer": null,
            "installed": null,
            "problem_code": null,
        })
    };
    let devices = serde_json::json!([
        dev(
            "PCI\\VEN_10DE&DEV_1C03&SUBSYS_85AE1043&REV_A1\\4&1",
            "Display",
            DISPLAY_CLASS,
            &[
                "PCI\\VEN_10DE&DEV_1C03&SUBSYS_85AE1043&REV_A1",
                "PCI\\VEN_10DE&DEV_1C03&SUBSYS_85AE1043",
                "PCI\\VEN_10DE&DEV_1C03&CC_030000",
            ],
            &["PCI\\VEN_10DE&DEV_1C03&REV_A1", "PCI\\VEN_10DE&DEV_1C03"],
        ),
        dev(
            "PCI\\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A\\4&2",
            "Net",
            "{4d36e972-e325-11ce-bfc1-08002be10318}",
            &[
                "PCI\\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A",
                "PCI\\VEN_8086&DEV_2723&SUBSYS_00848086",
            ],
            &["PCI\\VEN_8086&DEV_2723&REV_1A", "PCI\\VEN_8086&DEV_2723"],
        ),
        dev(
            "HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10438735&REV_1000\\4&3",
            "MEDIA",
            "{4d36e96c-e325-11ce-bfc1-08002be10318}",
            &[
                "HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10438735&REV_1000",
                "HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10438735",
            ],
            &["HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897"],
        ),
        dev(
            "PCI\\VEN_1002&DEV_73BF&SUBSYS_0E3A1002&REV_C1\\4&4",
            "Display",
            DISPLAY_CLASS,
            &[
                "PCI\\VEN_1002&DEV_73BF&SUBSYS_0E3A1002&REV_C1",
                "PCI\\VEN_1002&DEV_73BF&SUBSYS_0E3A1002",
            ],
            &["PCI\\VEN_1002&DEV_73BF&REV_C1", "PCI\\VEN_1002&DEV_73BF"],
        ),
    ]);
    serde_json::from_value(serde_json::json!({
        "devices": devices,
        "target": { "major": 10, "minor": 0, "build": 26100, "arch": "amd64", "laptop": false, "marker": "" },
    }))
    .unwrap()
}

/// A context in a fresh temp folder for the live checks; the folder goes
/// with the returned guard.
#[cfg(test)]
pub(crate) fn live_ctx() -> (tempfile::TempDir, Ctx) {
    let root = tempfile::tempdir().unwrap();
    let ctx = Ctx {
        work_dir: root.path().join("work"),
        shelf_dir: root.path().join("shelf"),
        temp_dir: root.path().join("tmp"),
        user_agent: "Detent-depot-test (+https://github.com/ToTt0G/detent)".into(),
        progress: crate::source::Progress::default(),
    };
    (root, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sample_inventory_parses() {
        assert_eq!(sample_inventory().devices.len(), 4);
    }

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
    fn scratch_is_removed_on_drop() {
        let root = tempfile::tempdir().unwrap();
        let c = ctx(root.path());
        let s = Scratch::new(&c, "x").unwrap();
        let p = s.path().to_owned();
        fs::write(p.join("big.exe"), b"x").unwrap();
        drop(s);
        assert!(!p.exists());
    }

    #[test]
    fn state_round_trips_and_tolerates_damage() {
        let root = tempfile::tempdir().unwrap();
        let c = ctx(root.path());
        let st = JsonState::new(&c, "s.json");
        assert_eq!(st.load::<Vec<u32>>(), Vec::<u32>::new());
        st.save(&vec![1u32, 2]).unwrap();
        assert_eq!(st.load::<Vec<u32>>(), vec![1, 2]);
        fs::write(root.path().join("work/s.json"), b"{not json").unwrap();
        assert_eq!(st.load::<Vec<u32>>(), Vec::<u32>::new());
    }

    #[test]
    fn picks_the_inf_listing_most_ids() {
        let root = tempfile::tempdir().unwrap();
        let d = root.path();
        let inf = |ids: &[&str]| {
            let mut s = String::from(
                "[Version]\nSignature=\"$WINDOWS NT$\"\n[Manufacturer]\n%M%=Models,NTamd64\n[Models.NTamd64]\n",
            );
            for id in ids {
                s.push_str(&format!("%D%=Inst,{id}\n"));
            }
            s.push_str("[Strings]\nM=\"m\"\nD=\"d\"\n");
            s
        };
        fs::create_dir_all(d.join("a")).unwrap();
        fs::create_dir_all(d.join("b")).unwrap();
        fs::write(d.join("a/one.inf"), inf(&["PCI\\VEN_1&DEV_1"])).unwrap();
        fs::write(
            d.join("b/two.inf"),
            inf(&["PCI\\VEN_1&DEV_1", "PCI\\VEN_1&DEV_2"]),
        )
        .unwrap();
        fs::write(d.join("b/other.inf"), inf(&["PCI\\VEN_9&DEV_9"])).unwrap();
        let ids = [
            hwid("PCI\\VEN_1&DEV_1").unwrap(),
            hwid("PCI\\VEN_1&DEV_2").unwrap(),
        ];
        assert_eq!(
            pick_inf(d, &ids).unwrap().unwrap(),
            d.join("b").join("two.inf")
        );
        assert_eq!(
            pick_inf(d, &ids[..1]).unwrap().unwrap(),
            d.join("a").join("one.inf")
        );
        assert_eq!(
            pick_inf(d, &[hwid("PCI\\VEN_5&DEV_5").unwrap()]).unwrap(),
            None
        );
    }

    #[test]
    fn dates_and_errors() {
        assert_eq!(us_date("12/16/2026").unwrap().to_string(), "2026-12-16");
        assert_eq!(us_date("2026-12-16"), None);
        assert!(matches!(
            from_catalog(CatalogError::HashMismatch),
            SourceError::Hash(_)
        ));
        assert!(matches!(
            from_catalog(CatalogError::NotAllowed("http://x".into())),
            SourceError::BadData(_)
        ));
    }
}
