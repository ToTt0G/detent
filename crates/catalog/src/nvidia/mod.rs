// SPDX-License-Identifier: GPL-3.0-or-later

//! [`NvidiaSource`]: NVIDIA's own driver for GeForce/RTX/Quadro GPUs.
//!
//! **Lookup.** NVIDIA's app asks `gfwsl.geforce.com`
//! (`GFEClientContent_NG.getDispDrvrByDevid`) for the newest driver for a
//! PCI device id, Windows build, 64-bit, DCH, Game Ready or Studio. We ask
//! the same, once per NVIDIA display adapter. (TinyNvidiaUpdateChecker and
//! NVCleanstall use NVIDIA's older website lookup, which needs the GPU's
//! marketing name; asking by device id avoids guessing names.) Only WHQL,
//! DCH, non-beta drivers become candidates.
//!
//! **Package.** The answer names NVIDIA's installer EXE on
//! `us.download.nvidia.com` (the only allowed host). We **never run it**:
//! it is a 7-Zip self-extracting archive, and we extract only its
//! `Display.Driver` folder ([`crate::extract::extract_sfx_folder`]). The
//! helper installs that folder's INF (`nv_dispi.inf` or similar) through the
//! same pnputil-style path, restore point, journal and rollback as every
//! other driver. NVIDIA's other components (HD Audio, PhysX, the NVIDIA
//! app) are not installed or updated.
//!
//! **Re-resolution.** `CandidateSource::Nvidia { download_id, studio,
//! hardware_id }` carries no URL. `download` asks NVIDIA again for that
//! device id and requires the same download id, so the helper never uses a
//! caller-supplied URL. If NVIDIA published a newer driver in between, the
//! download fails with "scan again".
//!
//! **Versions.** NVIDIA speaks display versions (`582.78`), Windows and
//! policy speak `32.0.15.8278`; see [`version`].
//!
//! **Swapping a GPU driver** blanks the screen for a few seconds, can crash
//! programs that use the GPU (games, browsers' GPU process, the Detent
//! window itself: PLAN S1) and sometimes needs a restart. The helper runs
//! these installs last, one at a time.

pub mod parse;
pub mod version;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use detent_core::{
    Candidate, CandidateSource, Device, SignerClass, UntrustedText,
    device::SourceKind,
    ids::{ClassGuid, HardwareId},
    source::{Failure, ProgressFn, Source, Staged},
};
use detent_sdio::matcher::{Arch, Target};
use detent_wu::helper::ExeSigner;
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::BoxStream};

use crate::{
    blocking,
    cache::{self, Cache, Ttl},
    error::SourceError,
    extract,
    net::{AllowList, Limiter, Net, Request, percent_encode},
    package::{self, DateRule, Expect, VerifiedDriver, VersionRule},
};
use parse::NvDriver;
use version::NvVersion;

const SERVICE: &str = "NVIDIA's driver lookup";
const LOOKUP: &str = "https://gfwsl.geforce.com/nvidia_web_services/controller.gfeclientcontent.NG.php/com.nvidia.services.GFEClientContent_NG.getDispDrvrByDevid/";

/// The display adapter setup class.
const DISPLAY_CLASS: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";

/// Where lookups may go.
pub const LOOKUP_HOSTS: AllowList = AllowList {
    service: SERVICE,
    hosts: &["gfwsl.geforce.com"],
    suffixes: &[],
    upgrade_http: false,
};

/// Where NVIDIA packages may come from.
pub const DOWNLOAD_HOSTS: AllowList = AllowList {
    service: "NVIDIA's download server",
    hosts: &["us.download.nvidia.com"],
    suffixes: &[],
    upgrade_http: false,
};

/// Largest installer we download (they are ~0.9 GB today).
pub const MAX_INSTALLER_BYTES: u64 = 3 * 1024 * 1024 * 1024;

/// The driver folder inside NVIDIA's installer.
pub const DRIVER_FOLDER: &str = "Display.Driver";

/// How far before NVIDIA's release date the INF's `DriverVer` date may be.
const MAX_BUILD_TO_RELEASE_DAYS: i64 = 120;

/// Settings.
#[derive(Debug, Clone)]
pub struct NvidiaConfig {
    /// The PC (build, architecture, notebook). Only x64.
    pub target: Target,
    /// Studio drivers instead of Game Ready.
    pub studio: bool,
    /// Cache folder; `None` in the helper.
    pub cache: Option<PathBuf>,
    /// Staging folder for `download`.
    pub staging: Option<PathBuf>,
}

impl NvidiaConfig {
    /// Game Ready drivers for `target`, caching in the user's profile.
    #[must_use]
    pub fn new(target: Target) -> Self {
        Self {
            target,
            studio: false,
            cache: cache::default_dir().map(|d| d.join("nvidia")),
            staging: None,
        }
    }
}

/// Authenticode signature verifier for downloaded NVIDIA installer EXEs,
/// invoked before opening or extracting the embedded 7z archive.
pub trait ExeVerifier: Send + Sync + std::fmt::Debug {
    /// Verifies `exe`'s Authenticode signature and returns the leaf signer.
    fn verify(&self, exe: &Path) -> Result<ExeSigner, String>;
}

/// Real Windows `WinVerifyTrust` verifier (`detent_wu::helper::verify_exe_signer`).
#[derive(Debug, Default)]
struct WinExeVerifier;

impl ExeVerifier for WinExeVerifier {
    fn verify(&self, exe: &Path) -> Result<ExeSigner, String> {
        detent_wu::helper::verify_exe_signer(exe)
    }
}

/// Expected NVIDIA Corporation Authenticode publisher pin (`CN` and `O`).
const NVIDIA_PUBLISHER: &str = "NVIDIA Corporation";

/// Whether `signer` matches NVIDIA Corporation's Authenticode publisher pin.
#[must_use]
pub fn is_nvidia_signer(signer: &ExeSigner) -> bool {
    signer.subject_cn == NVIDIA_PUBLISHER && signer.subject_o == NVIDIA_PUBLISHER
}

/// NVIDIA's driver lookup.
#[derive(Debug, Clone)]
pub struct NvidiaSource {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: NvidiaConfig,
    net: Net,
    cache: Cache,
    limiter: Limiter,
    verifier: Arc<dyn ExeVerifier>,
}

/// `PCI\VEN_10DE&DEV_xxxx` and the 4-hex-digit device id, if `d` is an
/// NVIDIA display adapter.
#[must_use]
pub fn nvidia_gpu(d: &Device) -> Option<(HardwareId, String)> {
    let display = d
        .class_guid
        .as_ref()
        .is_some_and(|g| g.as_str() == DISPLAY_CLASS)
        || d.class_name
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case("Display"));
    if !display {
        return None;
    }
    d.hardware_ids.iter().find_map(|id| {
        let rest = id.as_str().strip_prefix("PCI\\VEN_10DE&DEV_")?;
        let dev = rest.get(..4)?;
        if !dev.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let short = HardwareId::new(format!("PCI\\VEN_10DE&DEV_{dev}")).ok()?;
        Some((short, dev.to_owned()))
    })
}

/// The lookup for PCI device id `dev` (4 hex digits): Windows 10/11
/// (`osC` 10.0) at `target`'s build, 64-bit, DCH, Game Ready or Studio,
/// desktop or notebook, US English.
#[must_use]
pub fn lookup_url(dev: &str, target: &Target, studio: bool) -> String {
    let crd = if studio { "1" } else { "0" };
    let params = format!(
        r#"{{"dIDa":["{dev}_10DE"],"osC":"10.0","osB":"{}","is6":"1","lg":"1033","iLp":"{}","prvMd":"0","gIsB":"0","dch":"1","upCRD":"{crd}","isCRD":"{crd}"}}"#,
        target.build,
        u8::from(target.laptop),
    );
    format!("{LOOKUP}{}", percent_encode(&params))
}

impl NvidiaSource {
    /// A source over the real network.
    #[must_use]
    pub fn new(config: NvidiaConfig) -> Self {
        Self::with_net(config, Net::real())
    }

    /// A source over `net` with the real Windows Authenticode verifier.
    #[must_use]
    pub fn with_net(config: NvidiaConfig, net: Net) -> Self {
        Self::with_net_and_verifier(config, net, Arc::new(WinExeVerifier))
    }

    /// A source over `net` with a custom Authenticode verifier (test seam).
    #[must_use]
    pub fn with_net_and_verifier(
        config: NvidiaConfig,
        net: Net,
        verifier: Arc<dyn ExeVerifier>,
    ) -> Self {
        let cache = Cache::new(config.cache.clone());
        Self {
            inner: Arc::new(Inner {
                config,
                net,
                cache,
                limiter: Limiter::polite(),
                verifier,
            }),
        }
    }

    /// The newest driver NVIDIA offers for PCI device id `dev` (4 hex
    /// digits), from the cache if `cached`.
    pub fn lookup(&self, dev: &str, cached: bool) -> Result<Option<NvDriver>, SourceError> {
        self.inner.lookup(
            dev,
            &self.inner.config.target,
            cached,
            self.inner.config.studio,
        )
    }

    /// Like [`NvidiaSource::lookup`], for another PC (`target`) and channel
    /// than the configured ones: how a server asks on behalf of several PCs.
    pub fn lookup_for(
        &self,
        dev: &str,
        target: &Target,
        studio: bool,
        cached: bool,
    ) -> Result<Option<NvDriver>, SourceError> {
        self.inner.lookup(dev, target, cached, studio)
    }

    /// The installer's size from a HEAD request (cached for a month), if
    /// `url` is on [`DOWNLOAD_HOSTS`] and the server says.
    #[must_use]
    pub fn installer_size(&self, url: &str) -> Option<u64> {
        DOWNLOAD_HOSTS.check(url).and_then(|u| self.inner.size(&u))
    }

    /// Scans one device (blocking).
    pub fn scan_device(&self, d: &Device) -> Result<Option<Candidate>, SourceError> {
        self.inner.scan_device(d)
    }

    fn staging(&self) -> Result<&Path, SourceError> {
        self.inner
            .config
            .staging
            .as_deref()
            .ok_or_else(|| SourceError::Unavailable("no staging folder configured".into()))
    }

    fn claim(c: &Candidate) -> Result<(u32, bool, &HardwareId), SourceError> {
        match &c.source {
            CandidateSource::Nvidia {
                download_id,
                studio,
                hardware_id,
            } => Ok((*download_id, *studio, hardware_id)),
            _ => Err(SourceError::Mismatch(format!(
                "{} is not an NVIDIA candidate",
                c.id
            ))),
        }
    }

    /// Re-asks NVIDIA, downloads the installer and extracts its driver
    /// folder (blocking).
    pub fn download_blocking(
        &self,
        candidate: &Candidate,
        progress: &dyn Fn(u64, u64),
        cancel: &AtomicBool,
    ) -> Result<Staged, SourceError> {
        let (id, studio, hwid) = Self::claim(candidate)?;
        let staging = self.staging()?;
        let dev = hwid
            .as_str()
            .strip_prefix("PCI\\VEN_10DE&DEV_")
            .filter(|d| d.len() == 4 && d.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| SourceError::Mismatch(format!("{hwid} is not an NVIDIA GPU id")))?;
        // Ask for the candidate's own channel: the helper's download source
        // is not built per channel, and a Studio driver must be re-found
        // as a Studio driver.
        let driver = self
            .inner
            .lookup(dev, &self.inner.config.target, false, studio)?
            .ok_or_else(|| {
                SourceError::Mismatch("NVIDIA no longer offers a driver for this GPU".into())
            })?;
        if driver.id != id || driver.studio != studio {
            return Err(SourceError::Mismatch(format!(
                "NVIDIA now offers driver {} instead of the one found by the scan; scan again",
                driver.version
            )));
        }
        let url = DOWNLOAD_HOSTS
            .check(&driver.url)
            .ok_or_else(|| SourceError::NotAllowed(driver.url.clone()))?;
        let suffix = crate::device_suffix(&candidate.id);
        let token = format!("nvidia-{id}{suffix}-{}", driver.version);
        fs::create_dir_all(staging).map_err(|e| SourceError::io(staging, e))?;
        let exe = staging.join(format!("nvidia-{id}{suffix}.exe"));
        self.inner.net.download(
            &url,
            &DOWNLOAD_HOSTS,
            &exe,
            MAX_INSTALLER_BYTES,
            progress,
            cancel,
        )?;
        // Verify NVIDIA's Authenticode signature and publisher pin BEFORE
        // opening or parsing the embedded 7z archive inside the elevated
        // helper.
        let result = (|| -> Result<(), SourceError> {
            let signer = self.inner.verifier.verify(&exe).map_err(|msg| {
                SourceError::Verification(format!(
                    "NVIDIA installer Authenticode check failed: {msg}"
                ))
            })?;
            if !is_nvidia_signer(&signer) {
                return Err(SourceError::Verification(format!(
                    "NVIDIA installer is signed by {:?} ({:?}), expected {NVIDIA_PUBLISHER}",
                    signer.subject_cn, signer.subject_o
                )));
            }
            extract::extract_sfx_folder(
                &exe,
                DRIVER_FOLDER,
                &staging.join(&token),
                &|_, _| {},
                cancel,
            )?;
            Ok(())
        })();
        let _ = fs::remove_file(&exe);
        result?;
        Ok(Staged {
            candidate: candidate.id.clone(),
            token,
        })
    }

    /// Verifies the extracted driver folder (blocking).
    pub fn verify_package(
        &self,
        candidate: &Candidate,
        staged: &Staged,
    ) -> Result<VerifiedDriver, SourceError> {
        let (id, _, hwid) = Self::claim(candidate)?;
        let display: NvVersion = staged
            .token
            .strip_prefix(&format!(
                "nvidia-{id}{}-",
                crate::device_suffix(&candidate.id)
            ))
            .and_then(|v| v.parse().ok())
            .filter(|_| staged.candidate == candidate.id)
            .ok_or_else(|| {
                SourceError::Mismatch("staged token does not belong to this candidate".into())
            })?;
        let latest = candidate.date.ok_or_else(|| {
            SourceError::Verification("NVIDIA gave no release date for this driver".into())
        })?;
        let expect = Expect {
            hardware_id: hwid.clone(),
            version: VersionRule::Nvidia {
                display,
                at_least: candidate.version,
            },
            date: DateRule::Before {
                latest,
                days: MAX_BUILD_TO_RELEASE_DAYS,
            },
            provider: candidate.provider.clone(),
            signer: candidate.signer,
            folder: Some(DRIVER_FOLDER.into()),
        };
        let dir = self.staging()?.join(&staged.token);
        package::verify_dir(&dir, &expect, &self.inner.config.target)
    }
}

impl Inner {
    fn lookup(
        &self,
        dev: &str,
        target: &Target,
        cached: bool,
        studio: bool,
    ) -> Result<Option<NvDriver>, SourceError> {
        let url = lookup_url(dev, target, studio);
        let key = format!("nvidia-lookup:{url}");
        let parse = |body: &str| {
            parse::parse_lookup(body).map_err(|e| SourceError::Unexpected {
                service: SERVICE,
                message: e.0,
            })
        };
        if cached
            && let Some(body) = self.cache.get(&key, Ttl::Day)
            && let Ok(v) = parse(&body)
        {
            return Ok(v);
        }
        let (status, body) =
            self.net
                .text_any_status(Request::get(url), &LOOKUP_HOSTS, &self.limiter)?;
        // NVIDIA answers an unknown device id with 404 and its usual JSON
        // ("criteria": not supported). Its CDN sometimes answers 206 with the
        // whole body (`Content-Range: bytes 0-4410/4411`, seen for Studio
        // lookups): the JSON parses only if it is complete. Any other
        // status is an error.
        let v = match (status, parse(&body)) {
            (200 | 206, v) => v?,
            (404, Ok(None)) => None,
            _ => {
                return Err(SourceError::Http {
                    service: SERVICE,
                    status,
                });
            }
        };
        if cached {
            self.cache.put(&key, &body);
        }
        Ok(v)
    }

    fn size(&self, url: &str) -> Option<u64> {
        let key = format!("nvidia-size:{url}");
        if let Some(n) = self
            .cache
            .get(&key, Ttl::Month)
            .and_then(|s| s.parse().ok())
        {
            return Some(n);
        }
        let n = self
            .net
            .content_length(url, &DOWNLOAD_HOSTS, &self.limiter)
            .ok()
            .flatten()?;
        self.cache.put(&key, &n.to_string());
        Some(n)
    }

    fn scan_device(&self, d: &Device) -> Result<Option<Candidate>, SourceError> {
        let Some((hwid, dev)) = nvidia_gpu(d) else {
            return Ok(None);
        };
        let Some(driver) = self.lookup(&dev, &self.config.target, true, self.config.studio)? else {
            return Ok(None);
        };
        if !driver.whql || !driver.dch || driver.beta {
            return Ok(None);
        }
        let Some(url) = DOWNLOAD_HOSTS.check(&driver.url) else {
            return Err(SourceError::NotAllowed(driver.url));
        };
        let reference = d
            .installed
            .as_ref()
            .filter(|i| i.provider.to_ascii_uppercase().contains("NVIDIA"))
            .and_then(|i| i.version);
        let source = CandidateSource::Nvidia {
            download_id: driver.id,
            studio: driver.studio,
            hardware_id: hwid.clone(),
        };
        Ok(Some(Candidate {
            id: source.candidate_id(),
            device: d.instance_id.clone(),
            source,
            version: driver.version.to_windows(reference),
            date: driver.release_date,
            provider: Some("NVIDIA".into()),
            size_bytes: self.size(&url).unwrap_or(0),
            // WHQL per NVIDIA; `verify` requires the catalog file to say so.
            signer: SignerClass::Whql,
            match_rank: d.match_rank_of(&hwid),
            class_guid: ClassGuid::new(DISPLAY_CLASS).ok(),
            title: UntrustedText::new(format!("{} {}", driver.name, driver.version)),
            reboot_likely: false,
            effect: detent_core::PackageEffect::Unknown,
        }))
    }
}

impl Source for NvidiaSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Nvidia
    }

    fn scan<'a>(&'a self, devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        let gpus: Vec<Device> = devices
            .iter()
            .filter(|d| nvidia_gpu(d).is_some())
            .cloned()
            .collect();
        if gpus.is_empty() {
            return futures::stream::empty().boxed();
        }
        if self.inner.config.target.arch != Arch::Amd64 {
            return futures::stream::once(async {
                Err(
                    SourceError::Unavailable("the NVIDIA source supports x64 Windows only".into())
                        .into_failure(),
                )
            })
            .boxed();
        }
        let inner = self.inner.clone();
        let down = Arc::new(AtomicBool::new(false));
        blocking::stream("detent-nvidia", gpus, 1, move |d: Device, emit, _| {
            if down.load(Ordering::Relaxed) {
                return;
            }
            match inner.scan_device(&d) {
                Ok(Some(c)) => emit(Ok(c)),
                Ok(None) => {}
                Err(e) => {
                    if !down.swap(true, Ordering::Relaxed) {
                        emit(Err(e.into_failure()));
                    }
                }
            }
        })
        .boxed()
    }

    fn download<'a>(
        &'a self,
        candidate: &'a Candidate,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        let this = self.clone();
        let c = candidate.clone();
        blocking::run("detent-nvidia-dl", move |cancel| {
            this.download_blocking(&c, &*progress, cancel)
        })
        .map(|r| r.map_err(SourceError::into_failure))
        .boxed()
    }

    fn verify<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let this = self.clone();
        let (c, s) = (candidate.clone(), staged.clone());
        blocking::run("detent-nvidia-verify", move |_| {
            this.verify_package(&c, &s).map(|_| ())
        })
        .map(|r| r.map_err(SourceError::into_failure))
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use detent_core::{DeviceInstanceId, InstalledDriver, device::MatchRank};
    use futures::executor::block_on;

    use super::*;
    use crate::{
        extract::tests::{sfx, temp_dir},
        net::tests::MapTransport,
        package::tests::cat_bytes,
    };

    const URL: &str = "https://us.download.nvidia.com/Windows/582.78/582.78-desktop-win10-win11-64bit-international-dch-whql.exe";

    const NV_INF: &str = "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=Display\r\n\
        ClassGuid={4d36e968-e325-11ce-bfc1-08002be10318}\r\nProvider=%NVIDIA%\r\n\
        CatalogFile=NV_DISP.CAT\r\nDriverVer=09/18/2026,32.0.15.8278\r\n\
        [Manufacturer]\r\n%NVIDIA%=NVIDIA_Devices,NTamd64.10.0...16299\r\n\
        [NVIDIA_Devices.NTamd64.10.0...16299]\r\n%NVIDIA_DEV.1C03% = Section001, PCI\\VEN_10DE&DEV_1C03\r\n\
        [Section001]\r\n[Strings]\r\nNVIDIA = \"NVIDIA\"\r\nNVIDIA_DEV.1C03 = \"NVIDIA GeForce GTX 1060 6GB\"\r\n";

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn gtx1060(installed: Option<&str>) -> Device {
        let hw = [
            r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043&REV_A1",
            r"PCI\VEN_10DE&DEV_1C03&SUBSYS_85AE1043",
        ];
        let compat = [r"PCI\VEN_10DE&DEV_1C03&REV_A1", r"PCI\VEN_10DE&DEV_1C03"];
        Device {
            instance_id: DeviceInstanceId::new(format!("{}\\4&1C3D25BB&0&0019", hw[0])).unwrap(),
            hardware_ids: hw.iter().map(|h| HardwareId::new(*h).unwrap()).collect(),
            compatible_ids: compat
                .iter()
                .map(|h| HardwareId::new(*h).unwrap())
                .collect(),
            class_guid: ClassGuid::new(DISPLAY_CLASS).ok(),
            class_name: Some("Display".into()),
            name: UntrustedText::new("NVIDIA GeForce GTX 1060 6GB"),
            manufacturer: None,
            installed: installed.map(|v| InstalledDriver {
                inf_name: "oem147.inf".into(),
                provider: "NVIDIA".into(),
                version: Some(v.parse().unwrap()),
                date: None,
                signer: SignerClass::Whql,
                match_rank: Some(MatchRank::CompatibleId(1)),
            }),
            problem_code: None,
            extensions: Vec::new(),
        }
    }

    #[derive(Debug)]
    struct FixedVerifier(Result<ExeSigner, String>);

    impl ExeVerifier for FixedVerifier {
        fn verify(&self, _exe: &Path) -> Result<ExeSigner, String> {
            self.0.clone()
        }
    }

    fn nvidia_signer() -> ExeSigner {
        ExeSigner {
            subject_cn: "NVIDIA Corporation".into(),
            subject_o: "NVIDIA Corporation".into(),
            issuer_cn: "DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1".into(),
        }
    }

    fn setup_with_verifier(
        staging: Option<PathBuf>,
        verifier: Arc<dyn ExeVerifier>,
    ) -> (Arc<MapTransport>, NvidiaSource) {
        let t = Arc::new(MapTransport::default());
        let target = Target::windows_x64(26100);
        t.route(
            "GET",
            &lookup_url("1C03", &target, false),
            200,
            fixture("nvidia/gtx1060-game-ready.json"),
        );
        t.route("HEAD", URL, 200, vec![0u8; 1234]);
        let mut cfg = NvidiaConfig::new(target);
        cfg.cache = None;
        cfg.staging = staging;
        (
            t.clone(),
            NvidiaSource::with_net_and_verifier(cfg, Net::new(t), verifier),
        )
    }

    fn setup(staging: Option<PathBuf>) -> (Arc<MapTransport>, NvidiaSource) {
        setup_with_verifier(staging, Arc::new(FixedVerifier(Ok(nvidia_signer()))))
    }

    #[test]
    fn lookup_accepts_a_whole_body_the_cdn_sent_as_206() {
        let (t, src) = setup(None);
        let target = Target::windows_x64(26100);
        let url = lookup_url("1C03", &target, true);
        let body = fixture("nvidia/gtx1060-game-ready.json");
        t.route("GET", &url, 206, body.clone());
        let d = src
            .lookup_for("1C03", &target, true, false)
            .unwrap()
            .unwrap();
        assert_eq!(d.version.to_string(), "582.78");
        // A body cut short does not parse: an error, not "no driver".
        t.route("GET", &url, 206, body[..body.len() / 2].to_owned());
        assert!(src.lookup_for("1C03", &target, true, false).is_err());
    }

    #[test]
    fn scan_maps_versions_against_the_installed_driver() {
        let (t, src) = setup(None);
        let d = gtx1060(Some("32.0.15.8266"));
        let found: Vec<_> = block_on(src.scan(std::slice::from_ref(&d)).collect());
        let c = found[0].as_ref().unwrap();
        assert_eq!(c.id.as_str(), "nvidia:280034");
        assert_eq!(c.version.unwrap().to_string(), "32.0.15.8278");
        assert_eq!(c.date.unwrap().to_string(), "2026-09-30");
        assert_eq!(c.match_rank, Some(MatchRank::CompatibleId(1)));
        assert_eq!(c.size_bytes, 1234);
        assert_eq!(c.title.as_str(), "GeForce Security Update Driver 582.78");
        // Policy: newer than the installed 582.66.
        let installed = d.installed.as_ref().unwrap();
        let mut dated = installed.clone();
        dated.date = Some(detent_core::version::DriverDate::new(2026, 6, 9).unwrap());
        assert!(detent_core::policy::rank(&dated, c).is_ok());
        // Once installed, it is not offered again: its INF is older than its release.
        dated.version = c.version;
        dated.date = Some(detent_core::version::DriverDate::new(2026, 6, 25).unwrap());
        assert!(detent_core::policy::rank(&dated, c).is_err());
        assert_eq!(t.requests().len(), 2);
        // Not a GPU: nothing asked.
        let mut audio = gtx1060(None);
        audio.class_name = Some("MEDIA".into());
        audio.class_guid = None;
        assert!(block_on(src.scan(&[audio]).collect::<Vec<_>>()).is_empty());
    }

    #[test]
    fn download_extracts_display_driver_and_verify_reads_it() {
        let dir = temp_dir("nv-dl");
        let exe = sfx(
            &dir,
            &[
                ("Display.Driver/nv_dispi.inf", NV_INF.as_bytes()),
                ("Display.Driver/nv_disp.cat", &cat_bytes(true)),
                ("Display.Driver/nvlddmkm.sy_", b"driver"),
                ("HDAudio/nvhda.inf", b"[Version]\r\n"),
                ("setup.exe", b"MZ never run"),
            ],
        );
        let staging = dir.join("staging");
        let (t, src) = setup(Some(staging.clone()));
        t.route("GET", URL, 200, fs::read(&exe).unwrap());
        let d = gtx1060(Some("32.0.15.8266"));
        let c = src.scan_device(&d).unwrap().unwrap();
        let staged = block_on(src.download(&c, Arc::new(|_, _| {}))).unwrap();
        assert_eq!(staged.token, "nvidia-280034-582.78");
        let out = staging.join(&staged.token);
        assert!(out.join("Display.Driver/nv_dispi.inf").is_file());
        assert!(!out.join("setup.exe").exists() && !out.join("HDAudio").exists());
        assert!(!staging.join("nvidia-280034.exe").exists());
        let v = src.verify_package(&c, &staged).unwrap();
        assert_eq!(v.package.version.unwrap().to_string(), "32.0.15.8278");
        assert_eq!(v.signer, SignerClass::Whql);

        // The download re-asks NVIDIA: a different driver now is a mismatch.
        let mut other = c.clone();
        other.source = CandidateSource::Nvidia {
            download_id: 1,
            studio: false,
            hardware_id: HardwareId::new(r"PCI\VEN_10DE&DEV_1C03").unwrap(),
        };
        other.id = other.source.candidate_id();
        let err = src
            .download_blocking(&other, &|_, _| {}, &AtomicBool::new(false))
            .unwrap_err();
        assert!(err.to_string().contains("scan again"), "{err}");
        // A display version that the INF does not spell fails verify.
        let wrong = Staged {
            token: "nvidia-280034-582.79".into(),
            ..staged.clone()
        };
        fs::rename(&out, staging.join(&wrong.token)).unwrap();
        assert!(src.verify_package(&c, &wrong).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn studio_candidate_for_one_of_two_gpus_downloads_through_a_game_ready_source() {
        let dir = temp_dir("nv-studio");
        let exe = sfx(
            &dir,
            &[
                ("Display.Driver/nv_dispi.inf", NV_INF.as_bytes()),
                ("Display.Driver/nv_disp.cat", &cat_bytes(true)),
            ],
        );
        let staging = dir.join("staging");
        // The helper's download source: built with the default channel.
        let (t, src) = setup(Some(staging.clone()));
        let target = Target::windows_x64(26100);
        let studio =
            fixture("nvidia/gtx1060-game-ready.json").replace("\"IsCRD\": 0", "\"IsCRD\": 1");
        t.route(
            "GET",
            &lookup_url("1C03", &target, true),
            200,
            studio.into_bytes(),
        );
        t.route("GET", URL, 200, fs::read(&exe).unwrap());
        let mut c = src
            .scan_device(&gtx1060(Some("32.0.15.8266")))
            .unwrap()
            .unwrap();
        // What the helper's Studio lookup found, for the second of two GPUs.
        c.source = CandidateSource::Nvidia {
            download_id: 280_034,
            studio: true,
            hardware_id: HardwareId::new(r"PCI\VEN_10DE&DEV_1C03").unwrap(),
        };
        c.id = c
            .source
            .candidate_id()
            .for_device(&detent_core::DeviceInstanceId::new(r"PCI\VEN_10DE&DEV_1C03\4&2").unwrap());
        let staged = src
            .download_blocking(&c, &|_, _| {}, &AtomicBool::new(false))
            .unwrap();
        // Its own staging name, so the other GPU's download can't touch it.
        assert!(
            staged.token.starts_with("nvidia-280034-"),
            "{}",
            staged.token
        );
        assert!(staged.token.ends_with("-582.78"));
        assert_ne!(staged.token, "nvidia-280034-582.78");
        src.verify_package(&c, &staged).unwrap();
        // The plain token is not this candidate's.
        let plain = Staged {
            token: "nvidia-280034-582.78".into(),
            ..staged.clone()
        };
        assert!(src.verify_package(&c, &plain).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn publisher_pin_and_authenticode_reject_untrusted_exe_before_extraction() {
        assert!(is_nvidia_signer(&nvidia_signer()));
        assert!(!is_nvidia_signer(&ExeSigner {
            subject_cn: "NVIDIA Corporation".into(),
            subject_o: "Impostor Inc.".into(),
            issuer_cn: String::new(),
        }));
        assert!(!is_nvidia_signer(&ExeSigner {
            subject_cn: "Impostor Inc.".into(),
            subject_o: "NVIDIA Corporation".into(),
            issuer_cn: String::new(),
        }));
        assert!(!is_nvidia_signer(&ExeSigner {
            subject_cn: String::new(),
            subject_o: String::new(),
            issuer_cn: String::new(),
        }));

        // Even with garbage (non-7z) EXE bytes, Authenticode / publisher pin
        // rejects BEFORE find_7z runs and removes the downloaded .exe.
        for verifier in [
            Arc::new(FixedVerifier(Err("TRUST_E_NOSIGNATURE".into()))) as Arc<dyn ExeVerifier>,
            Arc::new(FixedVerifier(Ok(ExeSigner {
                subject_cn: "Evil Corp".into(),
                subject_o: "Evil Corp".into(),
                issuer_cn: String::new(),
            }))),
        ] {
            let dir = temp_dir("nv-bad-sig");
            let staging = dir.join("staging");
            let (t, src) = setup_with_verifier(Some(staging.clone()), verifier);
            t.route("GET", URL, 200, b"MZ not a 7z archive".to_vec());
            let c = src
                .scan_device(&gtx1060(Some("32.0.15.8266")))
                .unwrap()
                .unwrap();
            let err = src
                .download_blocking(&c, &|_, _| {}, &AtomicBool::new(false))
                .unwrap_err();
            assert!(
                matches!(err, SourceError::Verification(_)),
                "expected verification failure before 7z parse, got {err:?}"
            );
            assert!(!staging.join("nvidia-280034.exe").exists());
            assert!(!staging.join("nvidia-280034-582.78").exists());
            let _ = fs::remove_dir_all(dir);
        }
    }
}
