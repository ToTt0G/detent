//! Drivers Detent found in a vendor's or SDIO's catalog itself (local
//! upstreams, no driver server): the helper takes them from the **intake
//! folder** and trusts nothing about them but their hash (THREAT_MODEL,
//! "Local upstreams").
//!
//! Detent, unelevated, downloads the vendor's package, slices it into a
//! bundle and leaves it as `%ProgramData%\Detent\intake\<sha256>.zip`. The
//! helper made that folder: users may add files to it (and read, change or
//! delete only their own); they cannot list it or touch anyone else's.
//! For an [`InstallItem::InstallUpstreamDriver`] the helper:
//!
//! 1. opens `intake\<sha256>.zip` for the **request's** hash without
//!    following a link (a link, a reparse point, a folder or a file larger
//!    than [`MAX_BUNDLE_BYTES`] is refused);
//! 2. **copies it into the admin-only staging folder while hashing**, and
//!    goes on only if the copy's SHA-256 is the requested one (what the
//!    person can change afterwards in the intake folder no longer matters);
//! 3. unpacks the copy with the depot's rules (path and size limits,
//!    `detent_sources::depot::bundle::unpack`) and reads its manifest,
//!    which must be for the requested offer;
//! 4. builds the candidate **only from the INF** ([`inf_facts`]: version,
//!    date, provider, class), never from what the caller or the vendor's
//!    index said, and requires [`verify_package`]: the requested hardware
//!    id on a model line for this OS and architecture, the INF's catalog in
//!    the package with an `OSAttr` covering this build;
//! 5. offers it for each device that has that hardware id, at the rank
//!    Windows would give it, with the weakest signer class
//!    ([`SignerClass::Attestation`]) until the certificate says otherwise.
//!
//! Policy then runs on that candidate in the resolver, and again in
//! [`crate::packages`] after the signature check (every file hashed into
//! the catalog, `WinVerifyTrust`, signer class from the certificate), then
//! the install and the read-back. Policy treats these drivers as
//! repackaged, like driver packs: never storage controllers, never
//! firmware.

use std::{
    fs,
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use detent_core::{
    device::{Candidate, CandidateSource, Device, SignerClass, SourceKind, UntrustedText},
    ids::{CandidateId, DepotOfferId, HardwareId, Sha256Digest},
    source::{Failure, FailureKind, ProgressFn, Source, Staged},
};
use detent_ipc::{InstallItem, files::INTAKE_DIR};
use detent_sdio::{
    matcher::Target,
    verify::{Claim, VerifiedPackage, inf_facts, verify_package},
};
use detent_sources::depot::{
    DepotError,
    bundle::{self, Manifest},
    source::on_thread,
};
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::BoxStream};
use sha2::{Digest, Sha256};

use crate::resolve::ItemLookup;

/// The largest bundle taken from the intake folder (a GPU driver's is
/// about 1 GB).
pub const MAX_BUNDLE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Marks a staged folder unpacked completely from the bundle it names.
const UNPACKED: &str = ".detent-unpacked";

/// Local-upstream drivers from the intake folder (see the module docs).
#[derive(Debug, Clone)]
pub struct UpstreamIntake {
    intake: PathBuf,
    staging: PathBuf,
    target: Target,
}

fn verification(m: impl Into<String>) -> Failure {
    Failure::new(FailureKind::Verification, m, false)
}

fn io_failure(p: &Path, e: &std::io::Error) -> Failure {
    Failure::new(FailureKind::Other, format!("{}: {e}", p.display()), true)
}

/// The parts of an upstream candidate.
fn parts(c: &Candidate) -> Result<(&DepotOfferId, &Sha256Digest, &HardwareId), Failure> {
    match &c.source {
        CandidateSource::Upstream {
            offer_id,
            bundle_sha256: Some(sha),
            hardware_id,
            ..
        } => Ok((offer_id, sha, hardware_id)),
        _ => Err(verification("Not a driver Detent prepared from a vendor.")),
    }
}

/// Opens `path` for reading without following a link at its last
/// component (the folders above it are the helper's own). On Windows the
/// handle is the link itself if it is one, which the caller then refuses.
fn open_no_follow(path: &Path) -> std::io::Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT: open the link itself, not its target.
        o.custom_flags(0x0020_0000);
    }
    #[cfg(not(windows))]
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(std::io::Error::other("a link"));
    }
    o.open(path)
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    meta.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

impl UpstreamIntake {
    /// Takes bundles from `data_dir\intake` into `staging`.
    #[must_use]
    pub fn new(data_dir: &Path, staging: PathBuf, target: Target) -> Self {
        Self {
            intake: data_dir.join(INTAKE_DIR),
            staging,
            target,
        }
    }

    /// The staged folder's name for `c`: from its bundle's hash and its
    /// device qualifier, hex digits only (it is part of a path).
    fn token(sha: &Sha256Digest, id: &CandidateId) -> String {
        let hex: String = sha.as_str().chars().take(16).collect();
        format!(
            "upstream-{}{}",
            hex.to_ascii_lowercase(),
            detent_sdio::source::device_suffix(id)
        )
    }

    /// Copies the intake bundle `sha` to `dest` while hashing it (steps 1
    /// and 2); `dest` is removed unless the copy is `sha`.
    fn take(&self, sha: &Sha256Digest, dest: &Path, cancel: &AtomicBool) -> Result<u64, Failure> {
        let src = self.intake.join(format!("{}.zip", sha.as_str()));
        let missing = || {
            Failure::new(
                FailureKind::Other,
                "The prepared driver is gone from Detent's intake folder. Try again.",
                true,
            )
        };
        let mut file = open_no_follow(&src).map_err(|_| missing())?;
        let meta = file.metadata().map_err(|e| io_failure(&src, &e))?;
        if !meta.is_file() || is_reparse_point(&meta) {
            return Err(verification(
                "The prepared driver in Detent's intake folder is not a plain file.",
            ));
        }
        if meta.len() > MAX_BUNDLE_BYTES {
            return Err(verification("The prepared driver is implausibly large."));
        }
        let _ = fs::remove_file(dest);
        let mut copy = || -> Result<(String, u64), Failure> {
            let mut out = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dest)
                .map_err(|e| io_failure(dest, &e))?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 256 * 1024];
            let mut total = 0u64;
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return Err(Failure::new(FailureKind::Cancelled, "Cancelled.", false));
                }
                let n = file.read(&mut buf).map_err(|e| io_failure(&src, &e))?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                if total > MAX_BUNDLE_BYTES {
                    return Err(verification("The prepared driver is implausibly large."));
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n]).map_err(|e| io_failure(dest, &e))?;
            }
            out.sync_all().map_err(|e| io_failure(dest, &e))?;
            let hex: String = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            Ok((hex, total))
        };
        match copy() {
            Ok((hex, total)) if hex.eq_ignore_ascii_case(sha.as_str()) => Ok(total),
            Ok(_) => {
                let _ = fs::remove_file(dest);
                Err(verification(
                    "The prepared driver changed after Detent prepared it (its hash differs).",
                ))
            }
            Err(f) => {
                let _ = fs::remove_file(dest);
                Err(f)
            }
        }
    }

    /// Takes the bundle `sha` and unpacks it into `staging\<token>` (step
    /// 3), unless it is already there from this bundle. Returns the
    /// folder and the bundle's size.
    fn stage(
        &self,
        sha: &Sha256Digest,
        token: &str,
        cancel: &AtomicBool,
    ) -> Result<(PathBuf, u64), Failure> {
        fs::create_dir_all(&self.staging).map_err(|e| io_failure(&self.staging, &e))?;
        let dir = self.staging.join(token);
        if let Ok(done) = fs::read_to_string(dir.join(UNPACKED))
            && let Some((s, size)) = done.trim().split_once(' ')
            && s == sha.as_str()
            && let Ok(size) = size.parse::<u64>()
        {
            return Ok((dir, size));
        }
        let _ = fs::remove_dir_all(&dir);
        let zip = self.staging.join(format!("{token}.zip"));
        let size = self.take(sha, &zip, cancel)?;
        let unpacked = bundle::unpack(&zip, &dir, cancel);
        let _ = fs::remove_file(&zip);
        if let Err(e) = unpacked {
            let _ = fs::remove_dir_all(&dir);
            return Err(DepotError::into_failure(e));
        }
        fs::write(dir.join(UNPACKED), format!("{} {size}", sha.as_str()))
            .map_err(|e| io_failure(&dir, &e))?;
        Ok((dir, size))
    }

    /// The bundle's manifest, which must be for `offer_id`; its upstream.
    fn manifest(dir: &Path, offer_id: &DepotOfferId) -> Result<Manifest, Failure> {
        let man = Manifest::read(dir).map_err(DepotError::into_failure)?;
        if man.manifest.offer_id != offer_id.as_str() {
            return Err(verification(
                "The driver bundle was made for another driver.",
            ));
        }
        Ok(man)
    }

    /// The first INF in the bundle that lists `hwid` for this system,
    /// checked with a claim built from the INF itself (step 4).
    fn verified(
        &self,
        dir: &Path,
        man: &Manifest,
        hwid: &HardwareId,
    ) -> Result<VerifiedPackage, Failure> {
        let mut first_error = None;
        for inf in &man.infs {
            let checked = inf_facts(dir, inf).and_then(|f| {
                verify_package(
                    dir,
                    &Claim {
                        inf: inf.clone(),
                        hwid: hwid.as_str().to_owned(),
                        version: f.version,
                        date: f.date,
                        provider: f.provider,
                        class_guid: f.class_guid,
                    },
                    &self.target,
                )
            });
            match checked {
                Ok(v) => return Ok(v),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        Err(first_error
            .ok_or_else(|| verification("The driver bundle names no INF file."))?
            .into_failure(FailureKind::Verification))
    }

    /// Candidates for the upstream items among `items`, for `devices`
    /// (blocking; steps 1–5). An item whose bundle is missing, changed or
    /// for another driver fails the request with that reason.
    ///
    /// # Errors
    /// A bundle could not be taken or does not verify.
    pub fn lookup_blocking(
        &self,
        items: &[InstallItem],
        devices: &[Device],
        cancel: &AtomicBool,
    ) -> Result<Vec<Candidate>, Failure> {
        let mut out = Vec::new();
        for item in items {
            let InstallItem::InstallUpstreamDriver {
                offer_id,
                bundle_sha256,
                hardware_id,
            } = item
            else {
                continue;
            };
            let Some(sha) = bundle_sha256 else {
                // Never prepared: nothing to take.
                continue;
            };
            let id = CandidateId::upstream(offer_id);
            // Unpacked where the (unqualified) candidate's download will
            // find it.
            let (dir, size) = self.stage(sha, &Self::token(sha, &id), cancel)?;
            let man = Self::manifest(&dir, offer_id)?;
            let pkg = self.verified(&dir, &man, hardware_id)?;
            let upstream = detent_sources::depot::source::upstream_name(man.manifest.upstream);
            let title = format!(
                "{} driver{}",
                pkg.provider.as_deref().unwrap_or("Vendor"),
                pkg.version.map(|v| format!(" {v}")).unwrap_or_default()
            );
            for d in devices {
                let Some(rank) = d.match_rank_of(hardware_id) else {
                    continue;
                };
                out.push(Candidate {
                    id: id.clone(),
                    device: d.instance_id.clone(),
                    source: CandidateSource::Upstream {
                        upstream: upstream.clone(),
                        offer_id: offer_id.clone(),
                        bundle_sha256: Some(sha.clone()),
                        hardware_id: hardware_id.clone(),
                    },
                    version: pkg.version,
                    date: pkg.date,
                    provider: pkg.provider.clone(),
                    size_bytes: size,
                    signer: SignerClass::Attestation,
                    match_rank: Some(rank),
                    class_guid: pkg.class_guid.clone(),
                    title: UntrustedText::new(&title),
                    reboot_likely: false,
                    effect: detent_core::effect::known_effect(
                        offer_id.as_str(),
                        pkg.provider.as_deref(),
                    ),
                });
            }
        }
        Ok(out)
    }

    /// Stages `c`'s bundle (blocking): taken from the intake folder again
    /// unless the lookup already unpacked it for this candidate.
    ///
    /// # Errors
    /// Not an upstream candidate, or the bundle could not be taken.
    pub fn download_blocking(&self, c: &Candidate, cancel: &AtomicBool) -> Result<Staged, Failure> {
        let (_, sha, _) = parts(c)?;
        let token = Self::token(sha, &c.id);
        self.stage(sha, &token, cancel)?;
        Ok(Staged {
            candidate: c.id.clone(),
            token,
        })
    }

    /// Re-reads `c`'s staged bundle right before installing (blocking):
    /// the manifest for `c`'s offer, and an INF that lists `c`'s hardware
    /// id for this system with exactly `c`'s version, date, provider and
    /// class.
    ///
    /// # Errors
    /// The folder is not `c`'s, or nothing in it verifies.
    pub fn verify_package(
        &self,
        c: &Candidate,
        staged: &Staged,
    ) -> Result<VerifiedPackage, Failure> {
        let (offer_id, sha, hwid) = parts(c)?;
        let token = Self::token(sha, &c.id);
        if staged.candidate != c.id || staged.token != token {
            return Err(verification("The staged driver belongs to another driver."));
        }
        let dir = self.staging.join(&token);
        let man = Self::manifest(&dir, offer_id)?;
        let mut first_error = None;
        for inf in &man.infs {
            let claim = Claim {
                inf: inf.clone(),
                hwid: hwid.as_str().to_owned(),
                version: c.version,
                date: c.date,
                provider: c.provider.clone(),
                class_guid: c.class_guid.clone(),
            };
            match verify_package(&dir, &claim, &self.target) {
                Ok(v) => return Ok(v),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        Err(first_error
            .ok_or_else(|| verification("The driver bundle names no INF file."))?
            .into_failure(FailureKind::Verification))
    }
}

/// Shares one [`UpstreamIntake`] as a lookup and a source.
#[derive(Debug, Clone)]
pub struct SharedIntake(pub std::sync::Arc<UpstreamIntake>);

impl ItemLookup for SharedIntake {
    fn kind(&self) -> SourceKind {
        SourceKind::Upstream
    }

    fn lookup<'a>(
        &'a self,
        items: &'a [InstallItem],
        devices: &'a [Device],
    ) -> BoxFuture<'a, Result<Vec<Candidate>, Failure>> {
        let (me, items, devices) = (self.0.clone(), items.to_vec(), devices.to_vec());
        on_thread("detent-upstream-lookup", move |cancel| {
            me.lookup_blocking(&items, &devices, cancel)
        })
    }
}

impl Source for SharedIntake {
    fn kind(&self) -> SourceKind {
        SourceKind::Upstream
    }

    fn scan<'a>(&'a self, _devices: &'a [Device]) -> BoxStream<'a, Result<Candidate, Failure>> {
        // Requests are resolved through `ItemLookup`, never by scanning.
        futures::stream::empty().boxed()
    }

    fn download<'a>(
        &'a self,
        candidate: &'a Candidate,
        progress: ProgressFn,
    ) -> BoxFuture<'a, Result<Staged, Failure>> {
        let (me, c) = (self.0.clone(), candidate.clone());
        let size = c.size_bytes;
        async move {
            let staged = on_thread("detent-upstream-stage", move |cancel| {
                me.download_blocking(&c, cancel)
            })
            .await?;
            progress(size, size);
            Ok(staged)
        }
        .boxed()
    }

    fn verify<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        let (me, c, s) = (self.0.clone(), candidate.clone(), staged.clone());
        on_thread("detent-upstream-verify", move |_| {
            me.verify_package(&c, &s).map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests;
