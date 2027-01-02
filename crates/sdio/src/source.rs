// SPDX-License-Identifier: GPL-3.0-or-later

//! [`PackSource`]: the `Source` seam over SDIO driver packs already on disk.
//!
//! - `scan` loads the packs' indexes (once, cached), runs SDIO's matcher for
//!   every device and yields SDIO's pick per device as a
//!   [`CandidateSource::Pack`] candidate. Packs that can't be used are
//!   reported as `Err` items; the other packs still count.
//! - `download` extracts the driver's folder from the pack into
//!   `<staging>/<manifest id>` (nothing is downloaded: the pack is local).
//! - `verify` re-reads the extracted INF and catalog ([`crate::verify`]).
//!
//! The manifest id is `<pack file name>-<position in the pack's index>`,
//! e.g. `DP_LAN_Realtek_25071.7z-1234`. The helper resolves it against its
//! own load of the same packs; nothing else from the caller is trusted.
//!
//! Loading indexes and extracting are blocking file work. Index loading and
//! extraction run on a thread of their own so the futures stay responsive
//! and cancel-safe (dropping the download future stops the extraction and
//! removes its partial output).

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use detent_core::{
    Candidate, CandidateSource, Device, ManifestId, SignerClass, UntrustedText,
    device::{MatchRank, SourceKind},
    ids::ClassGuid,
    source::{Failure, FailureKind, ProgressFn, Source, Staged},
};
use futures::{FutureExt, StreamExt, channel::oneshot, future::BoxFuture, stream::BoxStream};

use crate::{
    collection::Collection,
    error::PackError,
    extract::extract_folder,
    index::{Entry, field},
    matcher::{DeviceIds, Match, Target, find_matches, pick},
    verify::{Claim, VerifiedPackage, text, verify_package},
};

/// Driver packs in SDIO folders the user chose.
#[derive(Debug)]
pub struct PackSource {
    roots: Vec<PathBuf>,
    target: Target,
    staging: Option<PathBuf>,
    loaded: Mutex<Option<Arc<Collection>>>,
}

impl PackSource {
    /// Packs under the SDIO folders `roots` (each holding `drivers\` and
    /// `indexes\SDIO\`), matched for `target`.
    #[must_use]
    pub fn new(roots: Vec<PathBuf>, target: Target) -> Self {
        Self {
            roots,
            target,
            staging: None,
            loaded: Mutex::new(None),
        }
    }

    /// Where `download` extracts drivers. In the helper this is the
    /// admin-only staging folder (`%ProgramData%\Detent\staging`). Without
    /// one, `download` fails.
    #[must_use]
    pub fn with_staging(mut self, dir: PathBuf) -> Self {
        self.staging = Some(dir);
        self
    }

    /// The packs, loading them on first use (blocking).
    pub fn collection(&self) -> Arc<Collection> {
        let mut slot = self
            .loaded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.get_or_insert_with(|| Arc::new(Collection::load(&self.roots)))
            .clone()
    }

    /// Loads the packs on a worker thread (the first time) without blocking
    /// the caller's executor.
    async fn collection_async(&self) -> Result<Arc<Collection>, Failure> {
        if let Some(c) = self
            .loaded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            return Ok(c);
        }
        let roots = self.roots.clone();
        let c = run_blocking(move |_| Ok::<_, PackError>(Arc::new(Collection::load(&roots))))
            .await
            .map_err(|e| e.into_failure(FailureKind::Other))?;
        let mut slot = self
            .loaded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(slot.get_or_insert(c).clone())
    }

    /// SDIO's pick for each device, plus one `Err` per unusable pack.
    /// Blocking; `scan` is the async form.
    #[must_use]
    pub fn scan_blocking(&self, devices: &[Device]) -> Vec<Result<Candidate, Failure>> {
        scan_collection(&self.collection(), devices, &self.target)
    }

    /// Resolves a manifest id to its pack and index entry.
    fn resolve<'c>(
        c: &'c Collection,
        manifest: &ManifestId,
    ) -> Result<(&'c crate::collection::Pack, Entry<'c>), PackError> {
        let unknown = || PackError::UnknownEntry(manifest.to_string());
        let (pack, pos) = manifest.as_str().rsplit_once('-').ok_or_else(unknown)?;
        let pos: u32 = pos.parse().map_err(|_| unknown())?;
        let pack = c.pack(pack).ok_or_else(unknown)?;
        let entry = pack.index.entry(pos).ok_or_else(unknown)?;
        Ok((pack, entry))
    }

    fn manifest_of(candidate: &Candidate) -> Result<&ManifestId, PackError> {
        match &candidate.source {
            CandidateSource::Pack { manifest_id, .. } => Ok(manifest_id),
            _ => Err(PackError::UnknownEntry(format!(
                "{} is not a driver-pack candidate",
                candidate.id
            ))),
        }
    }

    /// The staging name of `candidate`: its manifest id (a validated name,
    /// never a path), plus the device hash when identical devices are each
    /// offered the same entry, so their extractions don't replace each other.
    fn token(candidate: &Candidate) -> Result<String, PackError> {
        let manifest = Self::manifest_of(candidate)?;
        Ok(format!("{manifest}{}", device_suffix(&candidate.id)))
    }

    /// The staging folder of a staged candidate, after checking the token.
    fn staged_dir(&self, candidate: &Candidate, staged: &Staged) -> Result<PathBuf, PackError> {
        let token = Self::token(candidate)?;
        if staged.candidate != candidate.id || staged.token != token {
            return Err(PackError::Mismatch(
                "staged token does not belong to this candidate".into(),
            ));
        }
        let staging = self
            .staging
            .as_ref()
            .ok_or_else(|| PackError::Mismatch("no staging folder configured".into()))?;
        Ok(staging.join(token))
    }

    fn stage_plan(&self, candidate: &Candidate) -> Result<(PathBuf, String, PathBuf), PackError> {
        let manifest = Self::manifest_of(candidate)?;
        let staging = self
            .staging
            .as_ref()
            .ok_or_else(|| PackError::Mismatch("no staging folder configured".into()))?;
        let c = self.collection();
        let (pack, entry) = Self::resolve(&c, manifest)?;
        Ok((
            pack.path.clone(),
            text(entry.inf_path()),
            staging.join(Self::token(candidate)?),
        ))
    }

    /// Verifies a staged candidate and returns what the helper needs for
    /// the signature check and install (blocking).
    pub fn verify_package(
        &self,
        candidate: &Candidate,
        staged: &Staged,
    ) -> Result<VerifiedPackage, PackError> {
        let dir = self.staged_dir(candidate, staged)?;
        let c = self.collection();
        let (_, entry) = Self::resolve(&c, Self::manifest_of(candidate)?)?;
        let claim = Claim {
            inf: format!("{}{}", text(entry.inf_path()), text(entry.inf_name())),
            hwid: text(entry.hwid()),
            version: candidate.version,
            date: candidate.date,
            provider: candidate.provider.clone(),
            class_guid: candidate.class_guid.clone(),
        };
        verify_package(&dir, &claim, &self.target)
    }
}

/// `-<hash>` when `id` is device-qualified (`<base>::<8 hex>`, see
/// `CandidateId::for_device`), else nothing. Staging names carry it, so two
/// identical devices offered the same package each download and extract
/// into their own files instead of truncating, appending to or deleting
/// each other's (and one installing what the other re-extracted after its
/// checks). Only lowercase hex gets through: the result is part of a path.
#[must_use]
pub fn device_suffix(id: &detent_core::CandidateId) -> String {
    match id
        .as_str()
        .split_once(detent_core::CandidateId::DEVICE_SEPARATOR)
    {
        Some((_, h))
            if !h.is_empty() && h.len() <= 16 && h.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            format!("-{}", h.to_ascii_lowercase())
        }
        _ => String::new(),
    }
}

/// Extracts into `dest`, replacing an older extraction of the same entry.
fn stage(
    pack: &Path,
    folder: &str,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    cancel: &AtomicBool,
) -> Result<(), PackError> {
    if std::fs::symlink_metadata(dest).is_ok() {
        // `remove_dir_all` removes a link itself, never its target.
        std::fs::remove_dir_all(dest).map_err(|e| PackError::io(dest, e))?;
    }
    extract_folder(pack, folder, dest, progress, cancel).map(|_| ())
}

/// Runs `f` on its own thread; dropping the returned future sets the flag
/// `f` gets, so it can stop early.
fn run_blocking<T, F>(f: F) -> impl Future<Output = Result<T, PackError>>
where
    T: Send + 'static,
    F: FnOnce(&AtomicBool) -> Result<T, PackError> + Send + 'static,
{
    struct CancelOnDrop(Arc<AtomicBool>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = oneshot::channel();
    let flag = cancel.clone();
    let spawned = std::thread::Builder::new()
        .name("detent-sdio".into())
        .spawn(move || {
            let _ = tx.send(f(&flag));
        });
    let guard = CancelOnDrop(cancel);
    async move {
        let _guard = guard;
        spawned.map_err(|e| PackError::io("<thread>", e))?;
        rx.await.unwrap_or(Err(PackError::Cancelled))
    }
}

/// One candidate per device (SDIO's pick), plus the collection's problems.
fn scan_collection(
    c: &Collection,
    devices: &[Device],
    target: &Target,
) -> Vec<Result<Candidate, Failure>> {
    let mut out: Vec<Result<Candidate, Failure>> = c
        .problems
        .iter()
        .map(|p| Err(Failure::new(FailureKind::Other, p.to_string(), false)))
        .collect();
    let packs: Vec<(&str, &crate::index::Index)> = c
        .packs
        .iter()
        .map(|p| (p.name.as_str(), &p.index))
        .collect();
    for d in devices {
        let hw: Vec<&[u8]> = d
            .hardware_ids
            .iter()
            .map(|h| h.as_str().as_bytes())
            .collect();
        let compat: Vec<&[u8]> = d
            .compatible_ids
            .iter()
            .map(|h| h.as_str().as_bytes())
            .collect();
        if hw.is_empty() && compat.is_empty() {
            continue;
        }
        let ids = DeviceIds {
            hardware: &hw,
            compatible: &compat,
        };
        let matches = find_matches(&packs, &ids, target);
        let working = d.installed.is_some() && d.problem_code.is_none_or(|p| p == 0);
        if let Some(m) = pick(&matches, working) {
            out.push(candidate(d, m));
        }
    }
    out
}

/// Builds the candidate for a pick.
fn candidate(device: &Device, m: &Match<'_>) -> Result<Candidate, Failure> {
    let e = &m.entry;
    let manifest_id = ManifestId::new(format!("{}-{}", m.pack_name, e.hwid_index()))
        .map_err(|err| Failure::new(FailureKind::Other, err.to_string(), false))?;
    let inf_path = format!("{}{}", text(e.inf_path()), text(e.inf_name()));
    let source = CandidateSource::Pack {
        pack: m.pack_name.to_owned(),
        inf_path: inf_path.clone(),
        manifest_id,
    };
    let pos = u8::try_from(m.dev_pos).unwrap_or(u8::MAX);
    let provider = Some(e.field(field::PROVIDER))
        .filter(|p| !p.is_empty())
        .map(text);
    let install_sec = text(e.install());
    let effect = if detent_core::effect::is_null_install_section(&install_sec) {
        detent_core::PackageEffect::NameOnly
    } else {
        detent_core::effect::known_effect(&inf_path, provider.as_deref())
    };
    Ok(Candidate {
        id: source.candidate_id(),
        device: device.instance_id.clone(),
        source,
        version: e.version().version(),
        date: e.version().date(),
        provider,
        // Already on disk.
        size_bytes: 0,
        // The index only tells us the catalog's OSAttr covers this OS, i.e.
        // it claims a Microsoft signature (WHQL or attestation; the
        // OSAttr can't tell). Claim the weaker one; without it, `Unknown`
        // (never offered). The helper's WinVerifyTrust is what counts.
        signer: if m.catalog_valid() {
            SignerClass::Attestation
        } else {
            SignerClass::Unknown
        },
        match_rank: Some(if m.ishw {
            MatchRank::HardwareId(pos)
        } else {
            MatchRank::CompatibleId(pos)
        }),
        class_guid: ClassGuid::new(text(e.field(field::CLASS_GUID))).ok(),
        title: UntrustedText::new(text(e.desc())),
        reboot_likely: false,
        effect,
    })
}

impl Source for PackSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Pack
    }

    fn scan<'a>(&'a self, devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        futures::stream::once(async move {
            match self.collection_async().await {
                Ok(c) => scan_collection(&c, devices, &self.target),
                Err(f) => vec![Err(f)],
            }
        })
        .flat_map(futures::stream::iter)
        .boxed()
    }

    fn download<'a>(
        &'a self,
        candidate: &'a Candidate,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        async move {
            let fail = |e: PackError| e.into_failure(FailureKind::Other);
            self.collection_async().await?;
            let (pack, folder, dest) = self.stage_plan(candidate).map_err(fail)?;
            let token = Self::token(candidate).map_err(fail)?;
            run_blocking(move |cancel| stage(&pack, &folder, &dest, &*progress, cancel))
                .await
                .map_err(fail)?;
            Ok(Staged {
                candidate: candidate.id.clone(),
                token,
            })
        }
        .boxed()
    }

    fn verify<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        async move {
            self.collection_async().await?;
            self.verify_package(candidate, staged)
                .map(|_| ())
                .map_err(|e| e.into_failure(FailureKind::Verification))
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use detent_core::{DeviceInstanceId, HardwareId};
    use futures::executor::block_on;

    use super::*;
    use crate::{
        extract::tests::{make_pack, temp_dir},
        index::builder::Builder,
        inf,
        sdw::tests::encode,
        verify::tests::{INF, cat},
    };

    fn device(hwids: &[&str], installed: bool) -> Device {
        Device {
            instance_id: DeviceInstanceId::new("PCI\\VEN_1&DEV_2\\3&0&0").unwrap(),
            hardware_ids: hwids.iter().map(|h| HardwareId::new(*h).unwrap()).collect(),
            compatible_ids: vec![HardwareId::new("PCI\\CC_0200").unwrap()],
            class_guid: None,
            class_name: Some("Net".into()),
            name: UntrustedText::new("Ethernet Controller"),
            manufacturer: None,
            installed: installed.then(|| detent_core::InstalledDriver {
                inf_name: "oem1.inf".into(),
                provider: "Old".into(),
                version: None,
                date: None,
                signer: SignerClass::Whql,
                match_rank: None,
            }),
            problem_code: (!installed).then_some(28),
            extensions: Vec::new(),
        }
    }

    /// An SDIO folder with one pack holding `INF` + its catalog, indexed by
    /// our INF port the way SDIO indexes it.
    fn sdio_folder(tag: &str, os_attr: &str) -> PathBuf {
        let root = temp_dir(tag);
        fs::create_dir_all(root.join("drivers")).unwrap();
        fs::create_dir_all(root.join("indexes/SDIO")).unwrap();
        let catalog = cat(os_attr);
        make_pack(
            &root.join("drivers/DP_Test_1.7z"),
            &[
                ("acme/x64/net.inf", INF.as_bytes()),
                ("acme/x64/x.cat", &catalog),
                ("acme/x64/net.sys", b"MZ driver"),
                ("other/y.inf", b"[Version]\r\n"),
            ],
            true,
        );
        let mut b = Builder::new();
        let mut cats: [Option<Vec<u8>>; field::COUNT] = Default::default();
        cats[field::CATALOG_FILE_NTAMD64] = Some(os_attr.as_bytes().to_vec());
        b.add_inf(
            b"acme\\x64\\",
            b"net.inf",
            &inf::parse(INF.as_bytes()),
            &cats,
        );
        fs::write(
            root.join("indexes/SDIO/DP_Test_1.bin"),
            encode(&b.payload()),
        )
        .unwrap();
        root
    }

    #[test]
    fn scan_download_verify() {
        let root = sdio_folder("source", "2:6.3,2:10.0");
        let staging = root.join("staging");
        fs::create_dir_all(&staging).unwrap();
        let src = PackSource::new(vec![root.clone()], Target::windows_x64(22631))
            .with_staging(staging.clone());
        let devices = [device(
            &["PCI\\VEN_1&DEV_2&SUBSYS_1", "PCI\\VEN_1&DEV_2"],
            false,
        )];
        let found: Vec<_> = block_on(src.scan(&devices).collect());
        assert_eq!(found.len(), 1, "{found:?}");
        let c = found[0].as_ref().unwrap();
        let CandidateSource::Pack {
            pack,
            inf_path,
            manifest_id,
        } = &c.source
        else {
            panic!("not a pack candidate");
        };
        assert_eq!(pack, "DP_Test_1.7z");
        assert_eq!(inf_path, "acme\\x64\\net.inf");
        // Hardware id 0 of the model line is the device's hardware id 1.
        assert_eq!(c.match_rank, Some(MatchRank::HardwareId(1)));
        assert_eq!(c.signer, SignerClass::Attestation);
        assert_eq!(c.provider.as_deref(), Some("Acme"));
        assert_eq!(c.version.unwrap().to_string(), "1.2.3.4");
        assert_eq!(c.title.as_str(), "D");

        let progress: ProgressFn = Arc::new(|_, _| {});
        let staged = block_on(src.download(c, progress.clone())).unwrap();
        assert_eq!(
            device_suffix(&c.id),
            "",
            "a single device keeps its plain id"
        );
        assert_eq!(&staged.token, manifest_id.as_str());
        assert!(
            staging
                .join(manifest_id.as_str())
                .join("acme/x64/net.sys")
                .is_file()
        );
        assert!(!staging.join(manifest_id.as_str()).join("other").exists());
        block_on(src.verify(c, &staged)).unwrap();
        let v = src.verify_package(c, &staged).unwrap();
        assert!(v.catalog.ends_with("x.cat"));

        // Staging again replaces the old extraction.
        block_on(src.download(c, progress.clone())).unwrap();

        // The same entry for a second, identical device: its own folder.
        let mut twin = c.clone();
        twin.id = c.id.for_device(
            &detent_core::DeviceInstanceId::new(r"PCI\VEN_1&DEV_2&SUBSYS_1\4&2").unwrap(),
        );
        let staged2 = block_on(src.download(&twin, progress.clone())).unwrap();
        assert_ne!(staged2.token, staged.token);
        assert!(staged2.token.starts_with(manifest_id.as_str()));
        assert!(
            staging
                .join(&staged2.token)
                .join("acme/x64/net.sys")
                .is_file()
        );
        block_on(src.verify(&twin, &staged2)).unwrap();
        // Each candidate accepts only its own token.
        assert!(src.verify_package(&twin, &staged).is_err());
        assert!(src.verify_package(c, &staged2).is_err());
        assert_eq!(device_suffix(&c.id), "");

        // A tampered candidate or token fails verification.
        let mut bad = c.clone();
        bad.version = Some(detent_core::version::DriverVersion([9, 9, 9, 9]));
        assert_eq!(
            block_on(src.verify(&bad, &staged)).unwrap_err().kind,
            FailureKind::Verification
        );
        let mut tok = staged.clone();
        tok.token = "..".into();
        assert!(block_on(src.verify(c, &tok)).is_err());
        // Tampered extracted INF.
        fs::write(
            staging.join(manifest_id.as_str()).join("acme/x64/net.inf"),
            INF.replace("1.2.3.4", "1.2.3.5"),
        )
        .unwrap();
        assert!(block_on(src.verify(c, &staged)).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn working_devices_need_a_valid_catalog() {
        let root = sdio_folder("source-cat", "2:6.1");
        let src = PackSource::new(vec![root.clone()], Target::windows_x64(22631));
        // Missing driver: SDIO still shows it (signature invalid for this OS).
        let found = src.scan_blocking(&[device(&["PCI\\VEN_1&DEV_2"], false)]);
        let c = found[0].as_ref().unwrap();
        assert_eq!(c.signer, SignerClass::Unknown);
        // Working device: hidden, like SDIO's default view.
        assert!(
            src.scan_blocking(&[device(&["PCI\\VEN_1&DEV_2"], true)])
                .is_empty()
        );
        // Unknown device: nothing.
        let mut unknown = device(&["PCI\\VEN_9&DEV_9"], false);
        unknown.compatible_ids.clear();
        assert!(src.scan_blocking(&[unknown]).is_empty());
        // Only the compatible id matches: ranked as such.
        let found = src.scan_blocking(&[device(&["PCI\\VEN_9&DEV_9"], false)]);
        assert_eq!(
            found[0].as_ref().unwrap().match_rank,
            Some(MatchRank::CompatibleId(0))
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn download_without_staging_or_pack_fails() {
        let root = sdio_folder("source-nostage", "2:10.0");
        let src = PackSource::new(vec![root.clone()], Target::windows_x64(22631));
        let found = src.scan_blocking(&[device(&["PCI\\VEN_1&DEV_2"], false)]);
        let c = found[0].as_ref().unwrap().clone();
        assert!(block_on(src.download(&c, Arc::new(|_, _| {}))).is_err());
        let src = src.with_staging(root.join("st"));
        fs::create_dir_all(root.join("st")).unwrap();
        fs::remove_file(root.join("drivers/DP_Test_1.7z")).unwrap();
        let err = block_on(src.download(&c, Arc::new(|_, _| {}))).unwrap_err();
        assert!(err.retryable, "{err:?}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn unusable_packs_are_reported() {
        let root = temp_dir("source-noindex");
        fs::create_dir_all(root.join("drivers")).unwrap();
        fs::write(root.join("drivers/DP_X_1.7z"), b"").unwrap();
        let src = PackSource::new(vec![root.clone()], Target::windows_x64(22631));
        let found = src.scan_blocking(&[device(&["PCI\\VEN_1&DEV_2"], false)]);
        assert_eq!(found.len(), 1);
        assert!(found[0].is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}
