//! What this PC tells its depot: the devices (as the device inventory
//! reads them), the Windows install as the matcher sees it, and the SMBIOS
//! identity. Fast and offline: no Windows Update search.

use detent_core::device::Device;
use detent_depot_proto::{Inventory, MatchTarget, SystemInfo};
use detent_sdio::matcher::{Arch, Target};
use detent_wu::system::SystemFacts;
use sha2::{Digest, Sha256};

/// The proto's target for a matcher [`Target`].
#[must_use]
pub fn match_target(t: &Target) -> MatchTarget {
    MatchTarget {
        major: t.major,
        minor: t.minor,
        build: t.build,
        arch: match t.arch {
            Arch::X86 => "x86",
            Arch::Amd64 => "amd64",
        }
        .to_owned(),
        laptop: t.laptop,
        marker: t.marker.clone(),
    }
}

/// The proto's SMBIOS identity. Strings are cleaned of control and
/// invisible characters and capped; Lenovo's machine type is the first four
/// characters of the model on Lenovo PCs.
#[must_use]
pub fn system_info(f: &SystemFacts) -> SystemInfo {
    let clean = |s: &Option<String>| {
        s.as_deref()
            .map(|v| detent_core::UntrustedText::new(v).as_str().to_owned())
            .filter(|v| !v.is_empty())
    };
    let manufacturer = clean(&f.manufacturer);
    let model = clean(&f.model);
    let lenovo_machine_type = match (&manufacturer, &model) {
        (Some(m), Some(model)) if m.eq_ignore_ascii_case("lenovo") => {
            let mt: String = model.chars().take(4).collect();
            (mt.len() == 4 && mt.chars().all(|c| c.is_ascii_alphanumeric()))
                .then(|| mt.to_ascii_uppercase())
        }
        _ => None,
    };
    SystemInfo {
        manufacturer,
        model,
        sku: clean(&f.sku),
        lenovo_machine_type,
        baseboard_manufacturer: clean(&f.baseboard_manufacturer),
        baseboard_product: clean(&f.baseboard_product),
    }
}

/// The inventory for `devices` on a PC like `target` with `facts`. Devices
/// are sorted by instance id, so the same PC always sends the same
/// document. Firmware is never asked for.
#[must_use]
pub fn build(devices: &[Device], target: &Target, facts: &SystemFacts) -> Inventory {
    let mut devices = devices.to_vec();
    devices.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
    Inventory {
        devices,
        target: match_target(target),
        system: system_info(facts),
        include_firmware: false,
    }
}

/// A stable hash of an inventory (SHA-256 of its JSON, hex), to post it
/// only when it changed.
#[must_use]
pub fn hash(inv: &Inventory) -> String {
    let json = serde_json::to_vec(inv).unwrap_or_default();
    super::client::hex(&Sha256::digest(&json))
}

#[cfg(test)]
mod tests {
    use detent_core::fake::FakeScenario;

    use super::*;

    #[test]
    fn inventories_are_stable_and_hash_by_content() {
        let mut devices = FakeScenario::prototype().devices;
        let t = Target::for_system(Some(26100), Some(true), Some("LENOVO"));
        let f = SystemFacts {
            build: Some(26100),
            chassis_types: vec![10],
            manufacturer: Some("LENOVO".into()),
            model: Some("21cbcto1ww\u{202e}".into()),
            sku: None,
            baseboard_manufacturer: Some("LENOVO".into()),
            baseboard_product: Some(String::new()),
        };
        let a = build(&devices, &t, &f);
        assert_eq!(a.target.build, 26100);
        assert_eq!(a.target.arch, "amd64");
        assert!(a.target.laptop);
        assert_eq!(a.system.model.as_deref(), Some("21cbcto1ww"));
        assert_eq!(a.system.lenovo_machine_type.as_deref(), Some("21CB"));
        assert_eq!(a.system.baseboard_product, None);
        assert!(!a.include_firmware);
        assert!(
            a.devices
                .windows(2)
                .all(|w| w[0].instance_id <= w[1].instance_id)
        );
        // Order of the input doesn't matter; content does.
        devices.reverse();
        let b = build(&devices, &t, &f);
        assert_eq!(hash(&a), hash(&b));
        assert_eq!(hash(&a).len(), 64);
        devices.pop();
        assert_ne!(hash(&a), hash(&build(&devices, &t, &f)));
        // Not Lenovo: no machine type.
        let dell = SystemFacts {
            manufacturer: Some("Dell Inc.".into()),
            ..f
        };
        assert_eq!(system_info(&dell).lenovo_machine_type, None);
    }
}
