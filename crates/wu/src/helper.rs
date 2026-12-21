//! What the elevated helper calls (WORKPLAN §1 ↔ §2).
//!
//! Every function takes only validated ids and re-reads everything else from
//! Windows itself: an install re-queries WUA for the update and SetupAPI for
//! the device, and refuses if the update is not a driver, not for that
//! device, not downloaded, or carries a licence nobody accepted. Each returns
//! a `Send` future that runs on a private thread; none of them prompts or
//! shows UI.
//!
//! | Function | Windows API | Needs admin |
//! |---|---|---|
//! | [`install_update`] | `IUpdateInstaller::Install` (quiet) | yes |
//! | [`rollback_driver`] | `DiRollbackDriver(ROLLBACK_FLAG_NO_UI)` | yes |
//! | [`create_restore_point`] | `SRSetRestorePointW`, confirmed via WMI | yes |
//! | [`set_update_hidden`] | `IUpdate::IsHidden` | yes |
//! | [`read_device`], [`read_bound_driver`] | SetupAPI (same as the inventory) | no |
//! | [`verify_package_signature`] | `WinVerifyTrust` (driver policy) per catalog member | no |
//! | [`install_package`] | `SetupCopyOEMInfW` + `DiInstallDevice`, or `DiInstallDriverW` (extensions) | yes |
//! | [`uninstall_package`] | `DiUninstallDriverW` | yes |
//! | [`driver_store_inf`] | `SetupGetInfDriverStoreLocationW` | no |
//!
//! Typical install, as the helper's `Installer` would do it:
//!
//! ```ignore
//! let before = detent_wu::helper::read_bound_driver(device.clone()).await?;   // journal "before"
//! let staged = wu_source.download(&candidate, progress).await?;               // Source
//! wu_source.verify(&candidate, &staged).await?;
//! let CandidateSource::WindowsUpdate { update_id, revision } = &candidate.source else { .. };
//! let outcome = detent_wu::helper::install_update(update_id.clone(), *revision, device).await?;
//! // outcome.bound_after is read back from Windows, never assumed
//! ```
//!
//! [`rollback_driver`] only does `DiRollbackDriver`; when Windows kept no
//! previous driver it fails with [`FailureKind::Install`] ("it may have no
//! previous driver"). There is no snapshot fallback: the helper does not
//! offer such a device for undo. `DiRollbackDriver` goes back to whatever
//! was bound before the *last* driver change, so the caller must check
//! that the bound driver is still the one its journal recorded. Running a WUA install while this process
//! also has a WUA download job open may be refused by Windows as busy
//! ([`FailureKind::ServiceUnavailable`], retryable).
//!
//! [`FailureKind::Install`]: detent_core::source::FailureKind::Install
//! [`FailureKind::ServiceUnavailable`]: detent_core::source::FailureKind::ServiceUnavailable

use std::path::{Path, PathBuf};

use detent_core::{
    device::{Device, InstalledDriver, SignerClass},
    ids::{DeviceInstanceId, UpdateId},
    journal::RestorePointStatus,
    source::{Failure, InstallOutcome, RollbackOutcome},
};
use futures::future::BoxFuture;

/// Installs Windows Update driver `update` (revision `revision`) for
/// `device`, then reads back the driver Windows bound.
pub fn install_update(
    update: UpdateId,
    revision: u32,
    device: DeviceInstanceId,
) -> BoxFuture<'static, Result<InstallOutcome, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("install", move || {
        crate::privileged::install_update(&update, revision, &device)
    });
    #[cfg(not(windows))]
    {
        drop((update, revision, device));
        crate::needs_windows()
    }
}

/// Rolls `device` back to its previous driver with `DiRollbackDriver`, then
/// reads back the driver Windows bound.
pub fn rollback_driver(
    device: DeviceInstanceId,
) -> BoxFuture<'static, Result<RollbackOutcome, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("rollback", move || {
        crate::privileged::rollback_driver(&device)
    });
    #[cfg(not(windows))]
    {
        drop(device);
        crate::needs_windows()
    }
}

/// Reads one device (present or not) as the inventory would. `None` if
/// Windows doesn't know the instance id.
pub fn read_device(
    device: DeviceInstanceId,
) -> BoxFuture<'static, Result<Option<Device>, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("read", move || crate::privileged::read_device(&device));
    #[cfg(not(windows))]
    {
        drop(device);
        crate::needs_windows()
    }
}

/// The driver bound to `device` right now (`None`: no driver, or unknown device).
pub fn read_bound_driver(
    device: DeviceInstanceId,
) -> BoxFuture<'static, Result<Option<InstalledDriver>, Failure>> {
    use futures::FutureExt;
    read_device(device)
        .map(|r| r.map(|d| d.and_then(|d| d.installed)))
        .boxed()
}

/// Creates one restore point (`DEVICE_DRIVER_INSTALL`) with `description`
/// (cut to 64 characters). Says honestly when Windows skipped it: System
/// Protection off, or a point already made in the last 24 hours.
pub fn create_restore_point(
    description: String,
) -> BoxFuture<'static, Result<RestorePointStatus, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("restore-point", move || {
        crate::privileged::create_restore_point(&description)
    });
    #[cfg(not(windows))]
    {
        drop(description);
        crate::needs_windows()
    }
}

/// Hides (`true`) or un-hides one driver update in Windows Update, so it
/// stops (or starts again) being offered and auto-installed (PLAN C4: per
/// item, only on the user's request; the global driver policy is never changed).
pub fn set_update_hidden(
    update: UpdateId,
    revision: u32,
    hidden: bool,
) -> BoxFuture<'static, Result<(), Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("hide", move || {
        crate::privileged::set_hidden(&update, revision, hidden)
    });
    #[cfg(not(windows))]
    {
        drop((update, revision, hidden));
        crate::needs_windows()
    }
}

/// Checks that every file in `members` hashes into `catalog` and that the
/// catalog carries a valid Microsoft driver signature for this Windows
/// version (`WinVerifyTrust`, `DRIVER_ACTION_VERIFY`). Returns the signer
/// class read from the signing certificate's EKUs. Needs no admin rights.
pub fn verify_package_signature(
    catalog: PathBuf,
    members: Vec<PathBuf>,
) -> BoxFuture<'static, Result<SignerClass, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("verify", move || {
        crate::package::verify_signature(&catalog, &members)
    });
    #[cfg(not(windows))]
    {
        drop((catalog, members));
        crate::needs_windows()
    }
}

/// How [`install_package`] installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageKind {
    /// A function driver, installed on exactly one device.
    FunctionDriver,
    /// An extension INF, added to the store and applied by PnP.
    Extension,
}

/// What [`install_package`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageInstall {
    /// Windows asked for a restart.
    pub reboot_required: bool,
    /// The device afterwards, read back (`None`: no longer present).
    pub device_after: Option<Device>,
}

/// Installs a verified, staged INF for `device` (see `package` module docs
/// for why each API), then reads the device back.
pub fn install_package(
    inf: PathBuf,
    device: DeviceInstanceId,
    kind: PackageKind,
) -> BoxFuture<'static, Result<PackageInstall, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("install-package", move || {
        let reboot = match kind {
            PackageKind::FunctionDriver => crate::package::install_on_device(&inf, &device)?.0,
            PackageKind::Extension => crate::package::install_extension(&inf)?,
        };
        Ok(PackageInstall {
            reboot_required: reboot,
            device_after: crate::privileged::read_device(&device)?,
        })
    });
    #[cfg(not(windows))]
    {
        drop((inf, device, kind));
        crate::needs_windows()
    }
}

/// Removes a third-party package (`oemNN.inf`) from the devices that use it
/// and from the driver store (`DiUninstallDriverW`): how an extension
/// driver Detent added is undone. Returns whether a restart is needed.
pub fn uninstall_package(published_inf: String) -> BoxFuture<'static, Result<bool, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("uninstall-package", move || {
        crate::package::uninstall_package(&published_inf)
    });
    #[cfg(not(windows))]
    {
        drop(published_inf);
        crate::needs_windows()
    }
}

/// The INF of a published package (`oemNN.inf`) in the driver store, with
/// its original name; its folder holds the whole package (how a backup
/// copies it).
pub fn driver_store_inf(published_inf: String) -> BoxFuture<'static, Result<PathBuf, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("driver-store-inf", move || {
        crate::package::driver_store_inf(&published_inf)
    });
    #[cfg(not(windows))]
    {
        drop(published_inf);
        crate::needs_windows()
    }
}

/// Who signed an executable (embedded Authenticode signature), read from the
/// leaf certificate after Windows' `WinVerifyTrust` accepted the chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExeSigner {
    /// Leaf certificate Common Name (`CN`).
    pub subject_cn: String,
    /// Leaf certificate Organization (`O`).
    pub subject_o: String,
    /// Issuing CA Common Name (`CN`), if present in the chain.
    pub issuer_cn: String,
}

/// Verifies the embedded Authenticode signature of `path` with Windows'
/// `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`, whole-chain
/// revocation check, no UI) and returns the verified leaf signer. Blocking;
/// needs no admin rights.
pub fn verify_exe_signer(path: &Path) -> Result<ExeSigner, String> {
    #[cfg(windows)]
    return crate::package::verify_exe_signer(path);
    #[cfg(not(windows))]
    {
        let _ = path;
        Err("Authenticode verification needs Windows".into())
    }
}
