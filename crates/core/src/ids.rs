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
    // so only '..', '/', drive prefixes and ':\\' are refused. Instance ids are keys, never file paths:
    // code that derives a path from one must sanitise it separately.
    if s.contains("..")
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
    let t = s.trim_start_matches('{').trim_end_matches('}');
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
    if s.starts_with('.') {
        return Err("starts with '.'");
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
    /// `nvidia:<download-id>` (`nvidia-studio:<download-id>` for Studio drivers).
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
    fn instance_ids_are_normalized_and_bounded() {
        let id = DeviceInstanceId::new(r"pci\ven_8086&dev_51f0\3&11583659&0&a3").unwrap();
        assert_eq!(id.as_str(), r"PCI\VEN_8086&DEV_51F0\3&11583659&0&A3");
        assert!(DeviceInstanceId::new("").is_err());
        assert!(DeviceInstanceId::new("A".repeat(201)).is_err());
        assert!(DeviceInstanceId::new(r"C:\Windows\evil.inf").is_err());
        assert!(DeviceInstanceId::new(r"..\..\x").is_err());
        assert!(DeviceInstanceId::new("A\u{7}B").is_err());
    }

    #[test]
    fn update_ids_must_be_guids() {
        let id = UpdateId::new("{0B4A5F2E-1C3D-4E5F-8A9B-0C1D2E3F4A5B}").unwrap();
        assert_eq!(id.as_str(), "0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b");
        assert!(UpdateId::new("0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5").is_err());
        assert!(UpdateId::new("cmd.exe /c whoami").is_err());
    }

    #[test]
    fn manifest_ids_reject_paths() {
        assert!(ManifestId::new("DP_WLAN_25.07.1.7z-netwtw10.inf-3f2a").is_ok());
        assert!(ManifestId::new(r"..\evil").is_err());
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
        assert_eq!(CandidateId::nvidia(280_034, false).as_str(), "nvidia:280034");
        assert_eq!(
            CandidateId::nvidia(280_034, true).as_str(),
            "nvidia-studio:280034"
        );
        assert!(CandidateId::new(CandidateId::nvidia(1, true).as_str()).is_ok());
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
