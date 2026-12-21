//! Device setup class → UI group and policy tier. **The one table.**

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{ids::ClassGuid, policy::Tier};

/// The groups the UI shows, in ring/list order (SPEC §5: Display, Network,
/// Audio, System, Storage, USB, Bluetooth, Input, Printers, Sensors).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Display,
    Network,
    Audio,
    System,
    Storage,
    Usb,
    Bluetooth,
    Input,
    Printers,
    Sensors,
    Other,
}

impl Category {
    /// Every category, in display order.
    pub const ALL: [Category; 11] = [
        Self::Display,
        Self::Network,
        Self::Audio,
        Self::System,
        Self::Storage,
        Self::Usb,
        Self::Bluetooth,
        Self::Input,
        Self::Printers,
        Self::Sensors,
        Self::Other,
    ];

    /// English UI label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Display => "Display",
            Self::Network => "Network",
            Self::Audio => "Audio",
            Self::Storage => "Storage",
            Self::Input => "Input",
            Self::Bluetooth => "Bluetooth",
            Self::Usb => "USB",
            Self::System => "System",
            Self::Printers => "Printers",
            Self::Sensors => "Sensors",
            Self::Other => "Other",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// One row of the class table.
#[derive(Debug, Clone, Copy)]
pub struct ClassInfo {
    /// Lower-case braced setup class GUID.
    pub guid: &'static str,
    /// The class name Windows reports (`Class=` in the INF).
    pub name: &'static str,
    /// UI group.
    pub category: Category,
    /// Policy tier.
    pub tier: Tier,
}

const fn row(guid: &'static str, name: &'static str, category: Category, tier: Tier) -> ClassInfo {
    ClassInfo {
        guid,
        name,
        category,
        tier,
    }
}

use Category as C;
use Tier as T;

/// Known setup classes. Anything not listed is `Other` / `Normal`.
/// Source: Microsoft "System-Defined Device Setup Classes Available to Vendors".
pub const CLASS_TABLE: &[ClassInfo] = &[
    row(
        "{4d36e968-e325-11ce-bfc1-08002be10318}",
        "Display",
        C::Display,
        T::Normal,
    ),
    row(
        "{4d36e96e-e325-11ce-bfc1-08002be10318}",
        "Monitor",
        C::Display,
        T::Normal,
    ),
    row(
        "{4d36e972-e325-11ce-bfc1-08002be10318}",
        "Net",
        C::Network,
        T::Network,
    ),
    row(
        "{4d36e973-e325-11ce-bfc1-08002be10318}",
        "NetClient",
        C::Network,
        T::Network,
    ),
    row(
        "{4d36e974-e325-11ce-bfc1-08002be10318}",
        "NetService",
        C::Network,
        T::Network,
    ),
    row(
        "{4d36e975-e325-11ce-bfc1-08002be10318}",
        "NetTrans",
        C::Network,
        T::Network,
    ),
    row(
        "{4d36e96c-e325-11ce-bfc1-08002be10318}",
        "MEDIA",
        C::Audio,
        T::Normal,
    ),
    row(
        "{c166523c-fe0c-4a94-a586-f1a80cfbbf3e}",
        "AudioEndpoint",
        C::Audio,
        T::Normal,
    ),
    row(
        "{4d36e97b-e325-11ce-bfc1-08002be10318}",
        "SCSIAdapter",
        C::Storage,
        T::BootCriticalStorage,
    ),
    row(
        "{4d36e96a-e325-11ce-bfc1-08002be10318}",
        "hdc",
        C::Storage,
        T::BootCriticalStorage,
    ),
    row(
        "{4d36e967-e325-11ce-bfc1-08002be10318}",
        "DiskDrive",
        C::Storage,
        T::BootCriticalStorage,
    ),
    row(
        "{71a27cdd-812a-11d0-bec7-08002be2092f}",
        "Volume",
        C::Storage,
        T::BootCriticalStorage,
    ),
    row(
        "{4d36e965-e325-11ce-bfc1-08002be10318}",
        "CDROM",
        C::Storage,
        T::Normal,
    ),
    row(
        "{50dd5230-ba8a-11d1-bf5d-0000f805f530}",
        "SmartCardReader",
        C::Storage,
        T::Normal,
    ),
    row(
        "{4d36e96b-e325-11ce-bfc1-08002be10318}",
        "Keyboard",
        C::Input,
        T::Normal,
    ),
    row(
        "{4d36e96f-e325-11ce-bfc1-08002be10318}",
        "Mouse",
        C::Input,
        T::Normal,
    ),
    row(
        "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}",
        "HIDClass",
        C::Input,
        T::Normal,
    ),
    row(
        "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}",
        "Bluetooth",
        C::Bluetooth,
        T::Normal,
    ),
    row(
        "{36fc9e60-c465-11cf-8056-444553540000}",
        "USB",
        C::Usb,
        T::Normal,
    ),
    row(
        "{88bae032-5a81-49f0-bc3d-a4ff138216d6}",
        "USBDevice",
        C::Usb,
        T::Normal,
    ),
    row(
        "{4d36e97d-e325-11ce-bfc1-08002be10318}",
        "System",
        C::System,
        T::Normal,
    ),
    row(
        "{50127dc3-0f36-415e-a6cc-4cb3be910b65}",
        "Processor",
        C::System,
        T::Normal,
    ),
    row(
        "{72631e54-78a4-11d0-bcf7-00aa00b7b32a}",
        "Battery",
        C::System,
        T::Normal,
    ),
    row(
        "{4d36e978-e325-11ce-bfc1-08002be10318}",
        "Ports",
        C::System,
        T::Normal,
    ),
    row(
        "{d48179be-ec20-11d1-b6b8-00c04fa372a7}",
        "SecurityDevices",
        C::System,
        T::Normal,
    ),
    row(
        "{5c4c3332-344d-483c-8739-259e934c9cc8}",
        "SoftwareComponent",
        C::System,
        T::Normal,
    ),
    row(
        "{e2f84ce7-8efa-411c-aa69-97454ca4cb57}",
        "Extension",
        C::System,
        T::Normal,
    ),
    row(
        "{f2e7dd72-6468-4e36-b6f1-6488f42c1b52}",
        "Firmware",
        C::System,
        T::Firmware,
    ),
    row(
        "{4d36e979-e325-11ce-bfc1-08002be10318}",
        "Printer",
        C::Printers,
        T::Normal,
    ),
    row(
        "{1ed2bbf9-11f0-4084-b21f-ad83a8e6dcdc}",
        "PrintQueue",
        C::Printers,
        T::Normal,
    ),
    // Still-image devices: UVC webcams (a Logitech C922 is in this class,
    // not in Camera) and scanners. Webcams are by far the common case, so
    // they group with Camera; a scanner shows there too.
    row(
        "{6bdd1fc6-810f-11d0-bec7-08002be2092f}",
        "Image",
        C::Sensors,
        T::Normal,
    ),
    row(
        "{5175d334-c371-4806-b3ba-71fd53c9258d}",
        "Sensor",
        C::Sensors,
        T::Normal,
    ),
    row(
        "{53d29ef7-377c-4d14-864b-eb3a85769359}",
        "Biometric",
        C::Sensors,
        T::Normal,
    ),
    row(
        "{ca3e7ab9-b4c3-4ae6-8251-579ef933890f}",
        "Camera",
        C::Sensors,
        T::Normal,
    ),
];

/// Looks a class up by GUID first, then by name (case-insensitive).
#[must_use]
pub fn class_info(guid: Option<&ClassGuid>, name: Option<&str>) -> Option<&'static ClassInfo> {
    if let Some(g) = guid
        && let Some(row) = CLASS_TABLE.iter().find(|r| r.guid == g.as_str())
    {
        return Some(row);
    }
    let name = name?;
    CLASS_TABLE
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case(name))
}

/// UI group for a device class.
#[must_use]
pub fn category_for(guid: Option<&ClassGuid>, name: Option<&str>) -> Category {
    class_info(guid, name).map_or(Category::Other, |r| r.category)
}

/// Policy tier for a device class.
#[must_use]
pub fn tier_for(guid: Option<&ClassGuid>, name: Option<&str>) -> Tier {
    class_info(guid, name).map_or(Tier::Normal, |r| r.tier)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(s: &str) -> ClassGuid {
        ClassGuid::new(s).unwrap()
    }

    #[test]
    fn table_guids_are_normalized_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for r in CLASS_TABLE {
            assert_eq!(ClassGuid::new(r.guid).unwrap().as_str(), r.guid);
            assert!(seen.insert(r.guid), "duplicate {}", r.guid);
        }
    }

    #[test]
    fn all_is_in_declaration_order() {
        let mut sorted = Category::ALL;
        sorted.sort();
        assert_eq!(sorted, Category::ALL);
    }

    #[test]
    fn lookups() {
        let display = g("{4D36E968-E325-11CE-BFC1-08002BE10318}");
        assert_eq!(category_for(Some(&display), None), Category::Display);
        assert_eq!(category_for(None, Some("net")), Category::Network);
        assert_eq!(tier_for(None, Some("Net")), Tier::Network);
        assert_eq!(tier_for(None, Some("Firmware")), Tier::Firmware);
        assert_eq!(
            tier_for(None, Some("SCSIAdapter")),
            Tier::BootCriticalStorage
        );
        assert_eq!(category_for(None, Some("Biometric")), Category::Sensors);
        assert_eq!(category_for(None, Some("SomethingNew")), Category::Other);
        assert_eq!(tier_for(None, None), Tier::Normal);
    }

    #[test]
    fn webcams_are_not_printers() {
        let image = g("{6bdd1fc6-810f-11d0-bec7-08002be2092f}");
        assert_eq!(category_for(Some(&image), None), Category::Sensors);
        assert_eq!(category_for(None, Some("Image")), Category::Sensors);
        assert_eq!(category_for(None, Some("Camera")), Category::Sensors);
        assert_eq!(category_for(None, Some("Printer")), Category::Printers);
    }
}
