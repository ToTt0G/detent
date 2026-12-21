//! Validated identifier newtypes.
//!
//! Every identifier that can cross the helper boundary is validated on
//! construction *and* on deserialization (`#[serde(try_from = "String")]`), so
//! the elevated helper never sees a path, a command or an over-long string
//! disguised as an id.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Why a string was rejected as an identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind}: {reason}")]
pub struct InvalidId {
    /// Which identifier type rejected it.
    pub kind: &'static str,
    /// Human-readable reason.
    pub reason: &'static str,
}

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident, $kind:literal, $validate:path) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Validates and normalizes `s`.
            pub fn new(s: impl Into<String>) -> Result<Self, InvalidId> {
                let s: String = s.into();
                $validate(&s)
                    .map(Self)
                    .map_err(|reason| InvalidId { kind: $kind, reason })
            }

            /// The normalized string.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidId;
            fn try_from(s: String) -> Result<Self, InvalidId> {
                Self::new(s)
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> String {
                id.0
            }
        }

        impl std::str::FromStr for $name {
            type Err = InvalidId;
            fn from_str(s: &str) -> Result<Self, InvalidId> {
                Self::new(s)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", stringify!($name), self.0)
            }
        }
    };
}

/// Windows' limit for device instance ids (`MAX_DEVICE_ID_LEN`).
pub const MAX_DEVICE_ID_LEN: usize = 200;

fn printable_ascii(s: &str, max: usize) -> Result<(), &'static str> {
    if s.is_empty() {
        return Err("empty");
    }
    if s.len() > max {
        return Err("too long");
    }
    if !s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err("non-printable or non-ASCII character");
    }
    if s.starts_with(' ') || s.ends_with(' ') {
        return Err("leading or trailing space");
    }
    Ok(())
}

fn validate_instance_id(s: &str) -> Result<String, &'static str> {
    printable_ascii(s, MAX_DEVICE_ID_LEN)?;
    // Real instance ids contain ':' and '_' (e.g. `SWD\DAFUPNPPROVIDER\UUID:RINCON_…`),
    // so only '..', '/', leading '\' (UNC/device paths), drive prefixes and ':\\'
    // are refused. Instance ids are keys, never file paths: code that derives a
    // path from one must sanitise it separately.
    if s.starts_with('\\')
        || s.contains("..")
        || s.contains('/')
        || s.contains(":\\")
        || s.as_bytes().get(1) == Some(&b':')
    {
        return Err("contains a path-like sequence");
    }
    Ok(s.to_ascii_uppercase())
}

fn validate_hardware_id(s: &str) -> Result<String, &'static str> {
    printable_ascii(s, MAX_DEVICE_ID_LEN)?;
    Ok(s.to_ascii_uppercase())
}

fn validate_update_id(s: &str) -> Result<String, &'static str> {
    let t = if s.starts_with('{') || s.ends_with('}') {
        s.strip_prefix('{')
            .and_then(|u| u.strip_suffix('}'))
            .ok_or("unbalanced braces")?
    } else {
        s
    };
    let groups: Vec<&str> = t.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    if groups.len() != 5
        || groups
            .iter()
            .zip(lens)
            .any(|(g, n)| g.len() != n || !g.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("not a GUID");
    }
    Ok(t.to_ascii_lowercase())
}

fn validate_token(s: &str) -> Result<String, &'static str> {
    printable_ascii(s, 128)?;
    if s.starts_with('.') || s.contains("..") {
        return Err("starts with '.' or contains '..'");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("only A-Z a-z 0-9 . _ - allowed");
    }
    Ok(s.to_owned())
}

fn validate_candidate_id(s: &str) -> Result<String, &'static str> {
    printable_ascii(s, 200)?;
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-:".contains(&b))
    {
        return Err("only A-Z a-z 0-9 . _ - : allowed");
    }
    Ok(s.to_owned())
}

fn validate_class_guid(s: &str) -> Result<String, &'static str> {
    validate_update_id(s).map(|g| format!("{{{g}}}"))
}

fn validate_depot_offer_id(s: &str) -> Result<String, &'static str> {
    // Opaque to Detent: the depot names offers after its upstream's own ids
    // (`sdio:<pack>/<folder>/<inf>`, `catalog:<guid>`), which may hold any
    // printable character. It is only ever sent back to the depot, as one
    // percent-encoded URL path segment.
    printable_ascii(s, 256)?;
    Ok(s.to_owned())
}

fn validate_sha256(s: &str) -> Result<String, &'static str> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not 64 hex digits");
    }
    Ok(s.to_ascii_lowercase())
}

string_id!(
    /// A PnP device instance id, e.g. `PCI\VEN_8086&DEV_51F0&...\3&11583659&0&A3`.
    /// Normalized to upper case (Windows compares them case-insensitively).
    DeviceInstanceId,
    "device instance id",
    validate_instance_id
);
string_id!(
    /// A hardware or compatible id, e.g. `PCI\VEN_10DE&DEV_2786`. Upper case.
    HardwareId,
    "hardware id",
    validate_hardware_id
);
string_id!(
    /// A Windows Update `UpdateID` (a GUID), normalized to lower case, no braces.
    UpdateId,
    "update id",
    validate_update_id
);
string_id!(
    /// A driver-pack manifest entry, as produced and verified by the helper.
    /// Opaque token: `[A-Za-z0-9._-]{1,128}`, never a path.
    ManifestId,
    "manifest id",
    validate_token
);
string_id!(
    /// Stable id for an offered driver: `wu:<update-guid>:<rev>`,
    /// `pack:<manifest-id>`, `catalog:<update-guid>` or
    /// `nvidia:<download-id>` (`nvidia-studio:<download-id>` for Studio
    /// drivers), `depot:<16 hex digits>` (a hash of the depot's offer id)
    /// or `upstream:<16 hex digits>` (the same, for an upstream Detent
    /// searched itself).
    CandidateId,
    "candidate id",
    validate_candidate_id
);
string_id!(
    /// A device setup class GUID, normalized to `{lowercase-guid}`.
    ClassGuid,
    "class guid",
    validate_class_guid
);
string_id!(
    /// An offer's id at a Detent depot (`docs/DEPOT.md`): opaque printable
    /// ASCII, at most 256 bytes. Never a path on the PC.
    DepotOfferId,
    "depot offer id",
    validate_depot_offer_id
);
string_id!(
    /// A SHA-256 digest: 64 hex digits, normalized to lower case.
    Sha256Digest,
    "sha-256 digest",
    validate_sha256
);

impl HardwareId {
    /// Whether this id names a kind of device rather than a product: a
    /// class or bare-vendor PCI id (`PCI\CC_0C03`, `PCI\VEN_8086`), a USB
    /// class id, an HD Audio function without a codec, an HID usage id
    /// (`HID_DEVICE_UP:FF00_U:0001`, `HID\VID_046D&UP:FF00_U:0001`), or a
    /// standard `PNP` id (`*PNP0103`, the HPET). Windows lists some of these
    /// among a device's *hardware* ids; policy treats a match on one like a
    /// compatible-id match.
    #[must_use]
    pub fn is_generic(&self) -> bool {
        let s = self.as_str();
        let (bus, rest) = s.split_once('\\').unwrap_or(("", s));
        let has = |part: &str| rest.split('&').any(|p| p.starts_with(part));
        if s.starts_with("HID_DEVICE") {
            return true;
        }
        match bus {
            "PCI" | "HDAUDIO" | "INTELAUDIO" => !has("DEV_"),
            "USB" => !has("VID_") || !has("PID_"),
            "HID" => !has("PID_") && !has("DEV_") && rest.contains("UP:"),
            "ACPI" => rest.starts_with("PNP") || rest.starts_with("VEN_PNP&"),
            "" => s.starts_with("*PNP"),
            _ => false,
        }
    }
}

/// FNV-1a, 64 bit: stable across builds and platforms.
fn fnv1a64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

impl CandidateId {
    /// The id of a Windows Update candidate.
    #[must_use]
    pub fn windows_update(update: &UpdateId, revision: u32) -> Self {
        Self(format!("wu:{update}:{revision}"))
    }

    /// The id of a driver-pack candidate.
    #[must_use]
    pub fn pack(manifest: &ManifestId) -> Self {
        Self(format!("pack:{manifest}"))
    }

    /// The id of a Microsoft Update Catalog candidate.
    #[must_use]
    pub fn catalog(update: &UpdateId) -> Self {
        Self(format!("catalog:{update}"))
    }

    /// Separator between a source id and the device qualifier added by
    /// [`CandidateId::for_device`].
    pub const DEVICE_SEPARATOR: &'static str = "::";

    /// This id qualified for one device: `<id>::<8 hex digits>`, a stable
    /// hash of the instance id. Used when the same source item (e.g. one
    /// Windows Update driver) is offered for several identical devices, so
    /// batch items, skips and cancels stay one per device. The install
    /// request is still derived from the source alone (ids only on the wire).
    #[must_use]
    pub fn for_device(&self, device: &DeviceInstanceId) -> Self {
        // FNV-1a, 32 bit: stable across builds and platforms.
        let mut h: u32 = 0x811c_9dc5;
        for b in device.as_str().bytes() {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        Self(format!("{}{}{h:08x}", self.base(), Self::DEVICE_SEPARATOR))
    }

    /// The source id without a device qualifier.
    #[must_use]
    pub fn base(&self) -> &str {
        self.0
            .split_once(Self::DEVICE_SEPARATOR)
            .map_or(self.0.as_str(), |(b, _)| b)
    }

    /// The id of a depot candidate: `depot:` and a stable 64-bit hash
    /// (FNV-1a) of the offer id, which may hold characters candidate ids
    /// can't. The install request carries the offer id itself.
    #[must_use]
    pub fn depot(offer: &DepotOfferId) -> Self {
        Self(format!("depot:{:016x}", fnv1a64(offer.as_str())))
    }

    /// The id of a candidate Detent found in an upstream itself (no
    /// depot): `upstream:` and the same hash of the offer id as
    /// [`CandidateId::depot`].
    #[must_use]
    pub fn upstream(offer: &DepotOfferId) -> Self {
        Self(format!("upstream:{:016x}", fnv1a64(offer.as_str())))
    }

    /// The id of an NVIDIA driver-lookup candidate.
    #[must_use]
    pub fn nvidia(download_id: u32, studio: bool) -> Self {
        let kind = if studio { "nvidia-studio" } else { "nvidia" };
        Self(format!("{kind}:{download_id}"))
    }
}

/// Journal entry / batch number. Monotonic within one journal.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(transparent)]
pub struct EntryId(pub u64);

impl fmt::Display for EntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_ids() {
        let g = |s: &str| HardwareId::new(s).unwrap().is_generic();
        for id in [
            "PCI\\CC_0C0330",
            "PCI\\VEN_8086&CC_0C03",
            "PCI\\VEN_8086",
            "USB\\CLASS_E0&SUBCLASS_01&PROT_01",
            "USB\\COMPOSITE",
            "HDAUDIO\\FUNC_01",
            "HID_DEVICE",
            "HID_DEVICE_UP:FF00_U:0001",
            "HID_DEVICE_UPR:FF00-FFFF",
            "HID\\VID_046D&UP:FF00_U:0001",
            "*PNP0103",
            "ACPI\\PNP0103",
            "ACPI\\VEN_PNP&DEV_0103",
        ] {
            assert!(g(id), "{id}");
        }
        for id in [
            "PCI\\VEN_8086&DEV_2723",
            "PCI\\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A",
            "USB\\VID_8087&PID_0029&REV_0001",
            "HDAUDIO\\FUNC_01&VEN_10EC&DEV_0897",
            "HID\\VID_046D&PID_C08B&MI_01&COL04",
            "HID\\VEN_SYNA&DEV_3281&COL02",
            "ACPI\\INT34C5",
            "*AMDI0030",
            "ROOT\\OCULUS_VIGEMBUS",
            "SWC\\VEN_NHHS&AID_0100",
        ] {
            assert!(!g(id), "{id}");
        }
    }

    #[test]
    fn instance_ids_are_normalized_and_bounded() {
        let id = DeviceInstanceId::new(r"pci\ven_8086&dev_51f0\3&11583659&0&a3").unwrap();
        assert_eq!(id.as_str(), r"PCI\VEN_8086&DEV_51F0\3&11583659&0&A3");
        assert!(DeviceInstanceId::new("").is_err());
        assert!(DeviceInstanceId::new("A".repeat(201)).is_err());
        assert!(DeviceInstanceId::new(r"C:\Windows\evil.inf").is_err());
        assert!(DeviceInstanceId::new(r"\\server\share").is_err());
        assert!(DeviceInstanceId::new(r"\\.\pipe\detent").is_err());
        assert!(DeviceInstanceId::new(r"..\..\x").is_err());
        assert!(DeviceInstanceId::new("A\u{7}B").is_err());
    }

    #[test]
    fn update_ids_must_be_guids() {
        let id = UpdateId::new("{0B4A5F2E-1C3D-4E5F-8A9B-0C1D2E3F4A5B}").unwrap();
        assert_eq!(id.as_str(), "0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b");
        assert!(UpdateId::new("0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5").is_err());
        assert!(UpdateId::new("{{0B4A5F2E-1C3D-4E5F-8A9B-0C1D2E3F4A5B}}").is_err());
        assert!(UpdateId::new("{0B4A5F2E-1C3D-4E5F-8A9B-0C1D2E3F4A5B").is_err());
        assert!(UpdateId::new("0B4A5F2E-1C3D-4E5F-8A9B-0C1D2E3F4A5B}").is_err());
        assert!(UpdateId::new("cmd.exe /c whoami").is_err());
    }

    #[test]
    fn manifest_ids_reject_paths() {
        assert!(ManifestId::new("DP_WLAN_25.07.1.7z-netwtw10.inf-3f2a").is_ok());
        assert!(ManifestId::new(r"..\evil").is_err());
        assert!(ManifestId::new("a..b").is_err());
        assert!(ManifestId::new("a/b").is_err());
        assert!(ManifestId::new(".hidden").is_err());
    }

    #[test]
    fn deserialization_validates() {
        let ok: Result<UpdateId, _> =
            serde_json::from_str("\"0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b\"");
        assert!(ok.is_ok());
        let bad: Result<ManifestId, _> = serde_json::from_str("\"C:\\\\x\"");
        assert!(bad.is_err());
    }

    #[test]
    fn new_source_candidate_ids_validate() {
        let u = UpdateId::new("764A9445-CB87-4B73-9D7D-C23B4654D2E9").unwrap();
        let c = CandidateId::catalog(&u);
        assert_eq!(c.as_str(), "catalog:764a9445-cb87-4b73-9d7d-c23b4654d2e9");
        assert!(CandidateId::new(c.as_str()).is_ok());
        assert_eq!(
            CandidateId::nvidia(280_034, false).as_str(),
            "nvidia:280034"
        );
        assert_eq!(
            CandidateId::nvidia(280_034, true).as_str(),
            "nvidia-studio:280034"
        );
        assert!(CandidateId::new(CandidateId::nvidia(1, true).as_str()).is_ok());
    }

    #[test]
    fn device_qualified_ids_are_stable_and_valid() {
        let u = UpdateId::new("0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b").unwrap();
        let base = CandidateId::windows_update(&u, 1);
        let a = DeviceInstanceId::new(r"USB\VID_1038&PID_1702\1").unwrap();
        let b = DeviceInstanceId::new(r"USB\VID_1038&PID_1702\2").unwrap();
        let qa = base.for_device(&a);
        assert_ne!(qa, base.for_device(&b));
        assert_eq!(qa, base.for_device(&a));
        assert_eq!(qa.base(), base.as_str());
        assert_eq!(qa.for_device(&a), qa, "qualifying twice is idempotent");
        assert!(CandidateId::new(qa.as_str()).is_ok());
        assert_eq!(base.base(), base.as_str());
    }

    #[test]
    fn depot_ids_validate_and_hash() {
        let o = DepotOfferId::new("sdio:DP_WLAN_25071/intel/x64/Net Wtw14.inf").unwrap();
        let c = CandidateId::depot(&o);
        assert!(c.as_str().starts_with("depot:"));
        assert_eq!(c.as_str().len(), "depot:".len() + 16);
        assert!(CandidateId::new(c.as_str()).is_ok());
        assert_eq!(c, CandidateId::depot(&o.clone()));
        let other = DepotOfferId::new("sdio:DP_WLAN_25071/intel/x64/net.inf").unwrap();
        assert_ne!(c, CandidateId::depot(&other));
        assert!(DepotOfferId::new("").is_err());
        assert!(DepotOfferId::new(r"sdio:pack\inf").is_ok());
        assert!(DepotOfferId::new("a\nb").is_err());
        assert!(DepotOfferId::new("a\u{7}b").is_err());
        assert!(DepotOfferId::new("x".repeat(257)).is_err());
        assert!(DepotOfferId::new("caf\u{e9}").is_err());
        let d = Sha256Digest::new("AB".repeat(32)).unwrap();
        assert_eq!(d.as_str(), "ab".repeat(32));
        assert!(Sha256Digest::new("ab").is_err());
        assert!(Sha256Digest::new("g".repeat(64)).is_err());
    }

    #[test]
    fn class_guids_are_braced_lowercase() {
        let g = ClassGuid::new("4D36E968-E325-11CE-BFC1-08002BE10318").unwrap();
        assert_eq!(g.as_str(), "{4d36e968-e325-11ce-bfc1-08002be10318}");
    }

    #[test]
    fn instance_ids_with_colons_are_real() {
        let id = "SWD\\DAFUPNPPROVIDER\\UUID:RINCON_B8E9375724CC01400_MR";
        assert!(validate_instance_id(id).is_ok());
        assert!(validate_instance_id("A\\..\\B").is_err());
        assert!(validate_instance_id("A/B").is_err());
    }
}
