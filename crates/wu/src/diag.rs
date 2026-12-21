//! Raw records straight from Windows, before validation or matching. Used
//! by `wu-probe --raw` and to record the test fixtures in `tests/fixtures/`;
//! replay them with [`crate::parse::device_from_raw`] and
//! [`crate::parse::candidates_for`]. Read-only, no admin rights.

use detent_core::source::Failure;
use futures::future::BoxFuture;

use crate::parse::{RawDevice, WuDriverUpdate};

/// Every present device as SetupAPI/CfgMgr report it.
pub fn raw_devices() -> BoxFuture<'static, Result<Vec<RawDevice>, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("inventory", crate::inventory::enumerate);
    #[cfg(not(windows))]
    crate::needs_windows()
}

/// Every not-installed, not-hidden driver update Windows Update offers.
/// Takes tens of seconds; runs to completion even if the future is dropped.
pub fn raw_driver_updates() -> BoxFuture<'static, Result<Vec<WuDriverUpdate>, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("search", || crate::wua::search_driver_updates(&|| false));
    #[cfg(not(windows))]
    crate::needs_windows()
}

/// `(instance id, ExtendedConfigurationIds entries)` per device.
pub type ExtensionIds = Vec<(String, Vec<String>)>;

/// `DEVPKEY_Device_ExtendedConfigurationIds` of every present device that
/// has any, as Windows reports them.
pub fn raw_extension_config_ids() -> BoxFuture<'static, Result<ExtensionIds, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("extensions", crate::inventory::extension_config_ids);
    #[cfg(not(windows))]
    crate::needs_windows()
}
