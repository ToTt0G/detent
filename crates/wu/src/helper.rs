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
//! previous driver it fails with [`FailureKind::Install`] and the helper's
//! snapshot fallback takes over. Running a WUA install while this process
//! also has a WUA download job open may be refused by Windows as busy
//! ([`FailureKind::ServiceUnavailable`], retryable).
//!
//! [`FailureKind::Install`]: detent_core::source::FailureKind::Install
//! [`FailureKind::ServiceUnavailable`]: detent_core::source::FailureKind::ServiceUnavailable

use detent_core::{
    device::{Device, InstalledDriver},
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
