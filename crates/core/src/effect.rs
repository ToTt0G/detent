//! What a driver package actually installs: a real driver, a name-only null
//! stub, or a wrapper over Windows' own inbox driver that adds vendor
//! software.
//!
//! Policy uses [`PackageEffect`] to hide name-only stubs when the device
//! already works (while still offering them when the device has no driver)
//! and to leave inbox wrappers out of "Install all" by default (with a
//! short reason so the person can still include them on purpose).

use serde::{Deserialize, Serialize};

/// What a driver package installs on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageEffect {
    /// Not analysed or mixed/ambiguous: treated as a real driver.
    #[default]
    Unknown,
    /// Installs a real kernel/user driver or substantive device settings.
    Driver,
    /// Null/no-op INF: binds no driver binary (`AddService = , 2` or
    /// `Needs=NO_DRV`) and changes only the device's name in Device Manager.
    NameOnly,
    /// Delegates the actual driver to a Windows inbox INF (`Include=input.inf`,
    /// etc.) and adds a vendor co-installer or software prompt.
    InboxWrapper,
}

impl PackageEffect {
    /// Whether this is [`Self::Unknown`] (used with `skip_serializing_if` so
    /// wire formats stay compact and backwards-compatible).
    #[must_use]
    pub fn is_unknown(&self) -> bool {
        *self == Self::Unknown
    }
}

/// Why an offered update is left out of "Install all" by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftOut {
    /// Firmware update: cannot be undone, requires AC power, explicit only.
    Firmware,
    /// Wraps Windows' inbox driver only to install vendor software/prompts.
    AddsSoftware,
}

impl LeftOut {
    /// Short, plain explanation shown inline and in screen-reader labels.
    #[must_use]
    pub const fn short_reason(self) -> &'static str {
        match self {
            Self::Firmware => "Firmware: can\u{2019}t be undone",
            Self::AddsSoftware => "Adds software, not a newer driver",
        }
    }

    /// Longer plain-language explanation shown in hover tooltips.
    #[must_use]
    pub const fn detail_reason(self) -> &'static str {
        match self {
            Self::Firmware => {
                "Firmware updates can\u{2019}t be undone, so Detent leaves them out by default. Click Include to install it on purpose."
            }
            Self::AddsSoftware => {
                "Uses Windows\u{2019} built-in driver and only adds vendor software. Left out by default; click Include to install it anyway."
            }
        }
    }
}

/// Whether an INF install section name clearly names a null/no-driver
/// section (used on SDIO index records before downloading the INF).
///
/// Strips any `.NT*` platform decoration first and matches only exact known
/// null-section names or unambiguous suffixes so real driver sections are
/// never misclassified.
#[must_use]
pub fn is_null_install_section(section: &str) -> bool {
    let lower = section.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let base = match lower.find(".nt") {
        Some(i) => &lower[..i],
        None => lower.as_str(),
    };
    matches!(
        base,
        "no_drv"
            | "nodrv"
            | "needs_no_drv"
            | "null_driver"
            | "null_drv"
            | "nullinst"
            | "null_inst"
            | "nulldriver"
            | "dummy_drv"
            | "dummydrv"
    ) || base.ends_with("_null")
        || base.ends_with("_no_drv")
        || base.ends_with("_nodrv")
        || base.ends_with("_nullinst")
}

/// Extracts the lowercased INF filename from a path or offer id (e.g.
/// `sdio:DP_Chipset.7z/AMD/FORCED/AMDInterface.inf` → `amdinterface.inf`).
fn inf_file_name(offer_or_inf: &str) -> Option<String> {
    let tail = offer_or_inf
        .rsplit(['/', '\\', ':'])
        .next()
        .map(str::trim)?;
    let lower = tail.to_ascii_lowercase();
    lower.ends_with(".inf").then_some(lower)
}

/// Known-package classifications for real-world packages whose SDIO index
/// install-section names (`AMDPCI64`, `DevInstall`, etc.) do not reveal that
/// they are null stubs or inbox wrappers before download.
///
/// Keyed tightly on both INF filename and provider so unrelated drivers can
/// never match.
#[must_use]
pub fn known_effect(offer_or_inf: &str, provider: Option<&str>) -> PackageEffect {
    let Some(inf) = inf_file_name(offer_or_inf) else {
        return PackageEffect::Unknown;
    };
    let prov = provider.map(str::to_ascii_lowercase).unwrap_or_default();
    match inf.as_str() {
        // AMD chipset null INF (`AddService = , 0x00000002`, zero `.sys` files):
        // only renames inbox `machine.inf` PCI host bridges / SMBUS to "AMD PCI".
        "amdinterface.inf"
            if prov.contains("advanced micro devices")
                || prov == "amd"
                || prov.starts_with("amd ") =>
        {
            PackageEffect::NameOnly
        }
        // Corsair HID CoInstaller: delegates to inbox `input.inf` and drops
        // `CUEInstallPrompt.exe` + CoInstaller DLLs into System32.
        "corsairhidcoinstaller.inf" if prov.contains("corsair") => PackageEffect::InboxWrapper,
        // Logicool/Logitech `NullInst` raw PDO interface (`AddService = , 2`):
        // offered when `LOGITECH_RAW_PDO` has no driver, hidden when working.
        "jfunkraw.inf" if prov.contains("logicool") || prov.contains("logitech") => {
            PackageEffect::NameOnly
        }
        _ => PackageEffect::Unknown,
    }
}

/// Whether Windows' current device name is a generic placeholder for a
/// device without a driver, where the candidate's model title is much more
/// helpful to show.
#[must_use]
pub fn is_placeholder_device_name(name: &str) -> bool {
    let s = name.trim();
    if s.is_empty() {
        return true;
    }
    matches!(
        s.to_ascii_lowercase().as_str(),
        "unknown device"
            | "other device"
            | "pci device"
            | "pci simple communications controller"
            | "pci encryption/decryption controller"
            | "pci data acquisition and signal processing controller"
            | "pci memory controller"
            | "sm bus controller"
            | "base system device"
            | "video controller"
            | "video controller (vga compatible)"
            | "multimedia audio controller"
            | "network controller"
            | "ethernet controller"
            | "universal serial bus (usb) controller"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_section_matching_is_exact() {
        for yes in [
            "NO_DRV",
            "NO_DRV.NTamd64",
            "Needs_NO_DRV",
            "NullInst.NT",
            "NULL_DRIVER",
            "PCI_NULL",
            "Bridge_NO_DRV.NTamd64",
        ] {
            assert!(is_null_install_section(yes), "{yes}");
        }
        for no in [
            "",
            "AMDPCI64",
            "DevInstall.NTAMD64",
            "Annulled_Inst",
            "Nullify",
            "Install",
        ] {
            assert!(!is_null_install_section(no), "{no}");
        }
    }

    #[test]
    fn known_packages_require_inf_and_provider() {
        assert_eq!(
            known_effect(
                "sdio:DP_Chipset_26111.7z/AMD/FORCED/PCI/11x64/2.0.0.24_20348/AMDInterface.inf",
                Some("Advanced Micro Devices, Inc")
            ),
            PackageEffect::NameOnly
        );
        assert_eq!(
            known_effect("AMDInterface.inf", Some("Contoso")),
            PackageEffect::Unknown
        );
        assert_eq!(
            known_effect(
                "sdio:DP_Misc_26111.7z/Corsair/FORCED/NTx64/HID_1.0.29/CorsairHIDCoInstaller.inf",
                Some("Corsair")
            ),
            PackageEffect::InboxWrapper
        );
        assert_eq!(
            known_effect("jfunkraw.inf", Some("Logicool")),
            PackageEffect::NameOnly
        );
    }

    #[test]
    fn placeholder_device_names() {
        assert!(is_placeholder_device_name(""));
        assert!(is_placeholder_device_name("Unknown device"));
        assert!(is_placeholder_device_name("PCI Device"));
        assert!(!is_placeholder_device_name("Logitech HID Device"));
        assert!(!is_placeholder_device_name("Radeon RX 590 Series"));
    }
}
