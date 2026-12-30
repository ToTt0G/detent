//! Installing driver **packages** (driver packs, the Microsoft Update
//! Catalog, NVIDIA): everything that is not a Windows Update install.
//!
//! Windows Update installs through WUA, which checks its own packages. A
//! package from any other source is a folder of files Detent downloaded or
//! extracted into the admin-only staging folder
//! (`%ProgramData%\Detent\staging`), so the helper checks it itself, right
//! before installing, trusting nothing the candidate or the source's index
//! said ([`PackageInstaller::install`]):
//!
//! 1. **The source re-verifies the staged folder** ([`PackageCheck`]): the
//!    INF that lists the claimed hardware id on a model line for this OS
//!    and architecture, its catalog with an `OSAttr` covering this build,
//!    and the INF's real `DriverVer`, `Provider` and `ClassGuid` against
//!    the candidate (`detent_sdio::verify`, `detent_catalog::package`).
//! 2. **The device** is read again; one of its hardware or compatible ids
//!    must be among the ids the INF lists for this system.
//! 3. **Function driver or extension** comes from the INF's `ClassGuid`
//!    and must agree with the candidate.
//! 4. **Signature**: every file the INF names that is in the package must
//!    hash into the INF's catalog, and the catalog must carry a valid
//!    Microsoft driver signature for this Windows build (`WinVerifyTrust`
//!    with the driver policy, in `detent_wu::package`). The **signer class
//!    comes from the signing certificate** (its EKUs), never from the
//!    candidate. A file no install section leads to (another product's
//!    leftover) that is not in the catalog is deleted from staging instead,
//!    so Windows never sees it ([`verify_members`]).
//! 5. **Policy again**, with the INF's version and date and the
//!    certificate's signer in place of what the source claimed, and
//!    Detent's own blocklist.
//! 6. **Microsoft's vulnerable driver blocklist** against the package's
//!    files and catalog ([`crate::blocklists::screen`]).
//! 7. **Install** (`detent_wu::helper::install_package`): a function driver
//!    with `SetupCopyOEMInfW` + `DiInstallDevice` on exactly this device; an
//!    extension with `DiInstallDriverW` (see `detent_wu::package` for why).
//! 8. **Read back**: the bound driver must be the package's version, or the
//!    item fails with what Windows kept.
//!
//! [`CheckedInstaller`](crate::checked::CheckedInstaller) wraps all of this
//! with its own policy check and the journal.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use detent_blocklist::Store;
use detent_core::{
    device::{Candidate, CandidateSource, Device, EXTENSION_CLASS_GUID, SignerClass, SourceKind},
    ids::DeviceInstanceId,
    policy::{self, Blocklist, PolicyOptions},
    source::{Failure, FailureKind, InstallOutcome, Staged},
};
use detent_sdio::verify::VerifiedPackage;
use detent_wu::{
    helper::{PackageInstall, PackageKind},
    inf::PackageMembers,
};
use futures::{FutureExt, future::BoxFuture};

use crate::{checked::DeviceReader, resolve::reject_text};

/// Re-verifies a staged package for one source kind (blocking work runs on
/// a thread of its own).
pub trait PackageCheck: Send + Sync {
    /// The source kind this checks.
    fn kind(&self) -> SourceKind;

    /// The verified INF and catalog for `candidate`'s staged folder.
    fn verify_staged<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<VerifiedPackage, Failure>>;
}

/// The Windows side: catalog members, signature, install. A trait so the
/// checks around them are tested on any OS.
pub trait PackageOps: Send + Sync {
    /// The files that must hash into the INF's catalog.
    ///
    /// # Errors
    /// The INF names no catalog, or the package is malformed.
    fn members(&self, inf: &Path) -> Result<PackageMembers, String> {
        detent_wu::inf::package_members(inf)
    }

    /// `WinVerifyTrust` of the catalog and its members; the signer class
    /// from the certificate.
    fn verify_signature(
        &self,
        catalog: PathBuf,
        members: Vec<PathBuf>,
    ) -> BoxFuture<'static, Result<SignerClass, Failure>>;

    /// Installs the INF for `device` and reads the device back.
    fn install(
        &self,
        inf: PathBuf,
        device: DeviceInstanceId,
        kind: PackageKind,
    ) -> BoxFuture<'static, Result<PackageInstall, Failure>>;
}

/// [`PackageOps`] through `detent_wu::helper` (Windows).
#[derive(Debug, Default)]
pub struct WindowsPackageOps;

impl PackageOps for WindowsPackageOps {
    fn verify_signature(
        &self,
        catalog: PathBuf,
        members: Vec<PathBuf>,
    ) -> BoxFuture<'static, Result<SignerClass, Failure>> {
        detent_wu::helper::verify_package_signature(catalog, members)
    }

    fn install(
        &self,
        inf: PathBuf,
        device: DeviceInstanceId,
        kind: PackageKind,
    ) -> BoxFuture<'static, Result<PackageInstall, Failure>> {
        detent_wu::helper::install_package(inf, device, kind)
    }
}

/// Checks and installs staged packages (see the module docs).
pub struct PackageInstaller {
    /// One check per package source.
    pub checks: Vec<Arc<dyn PackageCheck>>,
    /// Signature and install.
    pub ops: Arc<dyn PackageOps>,
    /// Reads the device before and after.
    pub devices: Arc<dyn DeviceReader>,
    /// The helper's blocklists: Detent's for policy, Microsoft's for the
    /// package's files.
    pub blocklists: Arc<Store>,
    /// Policy options.
    pub policy: PolicyOptions,
    /// Admin-only staging root; when set, every verified INF, catalog and
    /// member file must lie strictly inside it (THREAT_MODEL T2).
    pub staging: Option<PathBuf>,
}

impl std::fmt::Debug for PackageInstaller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackageInstaller")
            .field(
                "checks",
                &self.checks.iter().map(|c| c.kind()).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

fn verification(message: impl Into<String>) -> Failure {
    Failure::new(FailureKind::Verification, message, false)
}

/// Whether two paths name the same file (Windows paths: case-insensitive).
fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

/// Whether `path` lies strictly inside `staging` (case-insensitive, no `..`,
/// canonicalized when on disk so links cannot escape).
fn in_staging(path: &Path, staging: &Path) -> bool {
    let norm = |p: &Path| -> Option<Vec<String>> {
        let p = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        let s = p.to_string_lossy().replace('/', "\\");
        let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
        let mut parts = Vec::new();
        for seg in s.split('\\') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return None;
            }
            parts.push(seg.to_ascii_lowercase());
        }
        Some(parts)
    };
    let (Some(p), Some(s)) = (norm(path), norm(staging)) else {
        return false;
    };
    p.len() > s.len() && p[..s.len()] == s[..]
}

/// Steps 2, 3 and 5 of the module docs, given what the package and its
/// certificate say: the candidate as the package really is, and how to
/// install it.
///
/// # Errors
/// [`FailureKind::Verification`] when the package does not fit the device
/// or the candidate; [`FailureKind::Policy`] when policy refuses the real
/// package.
pub fn checked_candidate(
    device: &Device,
    c: &Candidate,
    pkg: &VerifiedPackage,
    signer: SignerClass,
    blocklist: &Blocklist,
    options: PolicyOptions,
) -> Result<(Candidate, PackageKind), Failure> {
    // Recompute the match rank from the INF's actual hardware ids instead of
    // trusting the candidate's match_rank (which came from an untrusted index).
    let real_match_rank = pkg
        .hardware_ids
        .iter()
        .filter_map(|id| device.match_rank_of(id))
        .min();
    if real_match_rank.is_none() {
        return Err(verification(
            "The driver package is not for this device: its INF lists none of the device's ids.",
        ));
    }
    let extension = pkg
        .class_guid
        .as_ref()
        .is_some_and(|g| g.as_str().eq_ignore_ascii_case(EXTENSION_CLASS_GUID));
    if extension != c.is_extension() {
        return Err(verification(if extension {
            "The driver package is an extension driver, but was offered as a device driver."
        } else {
            "The driver package is a device driver, but was offered as an extension driver."
        }));
    }
    let real = Candidate {
        version: pkg.version,
        date: pkg.date,
        provider: pkg.provider.clone(),
        signer,
        match_rank: real_match_rank,
        class_guid: pkg.class_guid.clone(),
        ..c.clone()
    };
    policy::evaluate(device, &real, blocklist, options).map_err(|r| {
        Failure::new(
            FailureKind::Policy,
            format!(
                "Detent's helper refused this driver after checking the package: {}.",
                reject_text(&r)
            ),
            false,
        )
    })?;
    let kind = if extension {
        PackageKind::Extension
    } else {
        PackageKind::FunctionDriver
    };
    Ok((real, kind))
}

/// Step 4 of the module docs: the signer class, and every file that stays in
/// the package (its catalog included), all of them covered by the catalog.
///
/// Each of `members.members` must pass. An [unused](PackageMembers::unused)
/// file that does not pass, or is signed as something else, is deleted from
/// the staged package: nothing unsigned is ever handed to Windows, and if
/// Windows did want the file, the install fails for want of it.
///
/// # Errors
/// A required file fails the check, or an unsigned file can't be deleted.
pub(crate) async fn verify_members(
    ops: &dyn PackageOps,
    members: PackageMembers,
    what: &str,
) -> Result<(SignerClass, Vec<PathBuf>), Failure> {
    let PackageMembers {
        catalog,
        members: mut files,
        unused,
        ..
    } = members;
    let signer = ops.verify_signature(catalog.clone(), files.clone()).await?;
    let covered = |r: Result<SignerClass, Failure>| r.is_ok_and(|s| s == signer);
    if !unused.is_empty() {
        // Usually all are signed: one check. If not, find out which.
        if covered(ops.verify_signature(catalog.clone(), unused.clone()).await) {
            files.extend(unused);
        } else {
            let mut removed = Vec::new();
            for file in unused {
                if covered(
                    ops.verify_signature(catalog.clone(), vec![file.clone()])
                        .await,
                ) {
                    files.push(file);
                    continue;
                }
                let name = file.file_name().map_or_else(
                    || file.display().to_string(),
                    |n| n.to_string_lossy().into_owned(),
                );
                std::fs::remove_file(&file).map_err(|e| {
                    verification(format!(
                        "{name} is not covered by the package's signed catalog and could not be \
                         removed: {e}"
                    ))
                })?;
                removed.push(name);
            }
            if !removed.is_empty() {
                crate::log::line(format!(
                    "{what}: removed {} file(s) no device uses and the catalog does not cover: {}",
                    removed.len(),
                    removed.join(", ")
                ));
            }
        }
    }
    files.push(catalog);
    Ok((signer, files))
}

impl PackageInstaller {
    /// Whether `c` is installed here (not through Windows Update).
    #[must_use]
    pub fn handles(c: &Candidate) -> bool {
        !matches!(c.source, CandidateSource::WindowsUpdate { .. })
    }

    /// Checks and installs one staged package (module docs, steps 1–8).
    ///
    /// # Errors
    /// The first check that fails, or Windows' install error.
    pub async fn install(&self, c: &Candidate, staged: &Staged) -> Result<InstallOutcome, Failure> {
        if staged.candidate != c.id {
            return Err(verification(
                "The downloaded payload belongs to another driver.",
            ));
        }
        let kind = c.source.kind();
        let check = self
            .checks
            .iter()
            .find(|k| k.kind() == kind)
            .ok_or_else(|| {
                Failure::new(
                    FailureKind::Other,
                    "Detent's helper has no way to check drivers from this source.",
                    false,
                )
            })?;
        let pkg = check.verify_staged(c, staged).await?;
        if let Some(root) = &self.staging
            && (!in_staging(&pkg.inf, root) || !in_staging(&pkg.catalog, root))
        {
            return Err(verification(
                "The driver package is outside Detent's admin staging folder.",
            ));
        }
        let device = self.devices.read(&c.device).await?.ok_or_else(|| {
            Failure::new(
                FailureKind::Policy,
                "This device is no longer present.",
                false,
            )
        })?;
        let members = self
            .ops
            .members(&pkg.inf)
            .map_err(|e| verification(format!("The driver package can't be checked: {e}.")))?;
        if !same_path(&members.catalog, &pkg.catalog) {
            return Err(verification(
                "The driver package names two different catalog files.",
            ));
        }
        if let Some(root) = &self.staging
            && (!in_staging(&members.catalog, root)
                || members
                    .members
                    .iter()
                    .chain(&members.unused)
                    .any(|m| !in_staging(m, root)))
        {
            return Err(verification(
                "A driver package file lies outside Detent's admin staging folder.",
            ));
        }
        if !members.missing.is_empty() {
            crate::log::line(format!(
                "{}: {} file(s) the INF names are not in the package (not installed): {}",
                c.id,
                members.missing.len(),
                members.missing.join(", ")
            ));
        }
        let (signer, files) = verify_members(self.ops.as_ref(), members, &c.id.to_string()).await?;
        let lists = self.blocklists.current(std::time::SystemTime::now());
        let (real, how) = checked_candidate(&device, c, &pkg, signer, &lists.detent, self.policy)?;
        crate::blocklists::screen(self.blocklists.clone(), files).await?;
        let out = self
            .ops
            .install(pkg.inf.clone(), c.device.clone(), how)
            .await?;
        let after = out.device_after.as_ref();
        let bound_after = match how {
            PackageKind::FunctionDriver => {
                let bound = after.and_then(|d| d.installed.clone());
                let version = bound.as_ref().and_then(|b| b.version);
                if real.version.is_some() && version != real.version {
                    return Err(Failure::new(
                        FailureKind::Install,
                        format!(
                            "Windows installed the package but the device uses {} instead.",
                            match (&bound, version) {
                                (Some(b), Some(v)) => format!("{} {v}", b.provider),
                                (Some(b), None) => format!("{} (version unknown)", b.provider),
                                (None, _) => "no driver".to_owned(),
                            }
                        ),
                        false,
                    ));
                }
                bound
            }
            PackageKind::Extension => {
                after.and_then(|d| crate::checked::added_extension(&device.extensions, d, &real))
            }
        };
        Ok(InstallOutcome {
            reboot_required: out.reboot_required,
            bound_after,
        })
    }
}

/// A [`PackageCheck`] that runs a blocking verifier on its own thread.
pub struct BlockingCheck<F> {
    kind: SourceKind,
    verify: Arc<F>,
}

impl<F> std::fmt::Debug for BlockingCheck<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingCheck")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl<F> BlockingCheck<F>
where
    F: Fn(&Candidate, &Staged) -> Result<VerifiedPackage, Failure> + Send + Sync + 'static,
{
    /// A check for `kind` that calls `verify`.
    pub fn new(kind: SourceKind, verify: F) -> Self {
        Self {
            kind,
            verify: Arc::new(verify),
        }
    }
}

impl<F> PackageCheck for BlockingCheck<F>
where
    F: Fn(&Candidate, &Staged) -> Result<VerifiedPackage, Failure> + Send + Sync + 'static,
{
    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn verify_staged<'a>(
        &'a self,
        candidate: &'a Candidate,
        staged: &'a Staged,
    ) -> BoxFuture<'a, Result<VerifiedPackage, Failure>> {
        let verify = self.verify.clone();
        let (c, s) = (candidate.clone(), staged.clone());
        detent_catalog::blocking::run("detent-verify", move |_| Ok(verify(&c, &s)))
            .map(|r| {
                r.map_err(detent_catalog::error::SourceError::into_failure)
                    .and_then(|r| r)
            })
            .boxed()
    }
}

#[cfg(test)]
mod tests;
