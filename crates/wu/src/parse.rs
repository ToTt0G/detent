//! Pure decoding and mapping: everything in this crate that doesn't need a
//! Windows API, so it is unit-tested on any OS.
//!
//! - [`decode_property`]: SetupAPI `DEVPROPTYPE` buffers → [`PropValue`].
//! - [`version_from_title`]: Windows Update titles (`"NVIDIA - Display -
//!   32.0.15.6094"`) → [`DriverVersion`], or `None` when unsure.
//! - [`date_from_ole`], [`date_from_filetime`]: WUA's `DriverVerDate` and
//!   `DEVPKEY_Device_DriverDate` → [`DriverDate`].
//! - [`signer_from_score`]: SetupAPI `SIGNERSCORE_*` → [`SignerClass`].
//! - [`u64_from_decimal`]: WUA's `DECIMAL` byte counts → `u64`.
//! - [`classify_hresult`]: an HRESULT → an honest [`Failure`].
//! - [`RawDevice`] → [`Device`] and [`WuDriverUpdate`] → [`Candidate`]s, the
//!   two record types `wu-probe --raw` prints and the fixtures replay.

use detent_core::{
    device::{
        Candidate, CandidateSource, Device, EXTENSION_CLASS_GUID, InstalledDriver, MatchRank,
        SignerClass, UntrustedText,
    },
    ids::{ClassGuid, DeviceInstanceId, HardwareId, UpdateId},
    journal::RestorePointStatus,
    source::{Failure, FailureKind},
    version::{DriverDate, DriverVersion},
};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// DEVPROPTYPE decoding
// ---------------------------------------------------------------------------

/// `DEVPROP_TYPE_UINT32`
pub const DEVPROP_TYPE_UINT32: u32 = 0x0000_0007;
/// `DEVPROP_TYPE_GUID`
pub const DEVPROP_TYPE_GUID: u32 = 0x0000_000D;
/// `DEVPROP_TYPE_FILETIME`
pub const DEVPROP_TYPE_FILETIME: u32 = 0x0000_0010;
/// `DEVPROP_TYPE_BOOLEAN`
pub const DEVPROP_TYPE_BOOLEAN: u32 = 0x0000_0011;
/// `DEVPROP_TYPE_STRING`
pub const DEVPROP_TYPE_STRING: u32 = 0x0000_0012;
/// `DEVPROP_TYPE_STRING_LIST` (`DEVPROP_TYPEMOD_LIST | DEVPROP_TYPE_STRING`)
pub const DEVPROP_TYPE_STRING_LIST: u32 = 0x0000_2012;

/// A decoded device property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropValue {
    /// `DEVPROP_TYPE_STRING`
    String(String),
    /// `DEVPROP_TYPE_STRING_LIST` (empty entries dropped)
    StringList(Vec<String>),
    /// `DEVPROP_TYPE_UINT32`
    U32(u32),
    /// `DEVPROP_TYPE_GUID`, formatted `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` (lower case)
    Guid(String),
    /// `DEVPROP_TYPE_FILETIME`: 100 ns intervals since 1601-01-01 UTC
    FileTime(u64),
    /// `DEVPROP_TYPE_BOOLEAN`
    Bool(bool),
}

/// Why a property buffer could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// A type this crate never asks for.
    UnsupportedType(u32),
    /// The buffer has the wrong size for its type.
    BadLength { prop_type: u32, len: usize },
}

/// Decodes a `SetupDiGetDevicePropertyW` buffer of type `prop_type`.
pub fn decode_property(prop_type: u32, buf: &[u8]) -> Result<PropValue, DecodeError> {
    let bad = || DecodeError::BadLength {
        prop_type,
        len: buf.len(),
    };
    match prop_type {
        DEVPROP_TYPE_STRING => Ok(PropValue::String(
            utf16_strings(buf)
                .ok_or_else(bad)?
                .into_iter()
                .next()
                .unwrap_or_default(),
        )),
        DEVPROP_TYPE_STRING_LIST => Ok(PropValue::StringList(
            utf16_strings(buf)
                .ok_or_else(bad)?
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect(),
        )),
        DEVPROP_TYPE_UINT32 => Ok(PropValue::U32(u32::from_le_bytes(
            buf.try_into().map_err(|_| bad())?,
        ))),
        DEVPROP_TYPE_FILETIME => Ok(PropValue::FileTime(u64::from_le_bytes(
            buf.try_into().map_err(|_| bad())?,
        ))),
        DEVPROP_TYPE_BOOLEAN => match buf {
            [b] => Ok(PropValue::Bool(*b != 0)),
            _ => Err(bad()),
        },
        DEVPROP_TYPE_GUID => {
            let b: &[u8; 16] = buf.try_into().map_err(|_| bad())?;
            Ok(PropValue::Guid(format_guid(b)))
        }
        other => Err(DecodeError::UnsupportedType(other)),
    }
}

/// Splits a UTF-16LE buffer at NULs (REG_MULTI_SZ style). Invalid UTF-16 is
/// replaced, not rejected: it is vendor text and gets sanitized later.
/// `None` if the byte length is odd.
fn utf16_strings(buf: &[u8]) -> Option<Vec<String>> {
    if !buf.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let mut out: Vec<String> = units
        .split(|&u| u == 0)
        .map(String::from_utf16_lossy)
        .collect();
    // Trailing terminators produce empty tails; keep inner structure only.
    while out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    Some(out)
}

/// Formats a GUID stored in Windows' in-memory layout (`Data1..3` little endian).
#[must_use]
pub fn format_guid(b: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    format!(
        "{{{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

// ---------------------------------------------------------------------------
// Dates, versions, sizes
// ---------------------------------------------------------------------------

/// Days from 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_unix_days(z: i64) -> Option<(u16, u8, u8)> {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    Some((
        u16::try_from(y).ok()?,
        u8::try_from(m).ok()?,
        u8::try_from(d).ok()?,
    ))
}

/// OLE Automation `DATE` (days since 1899-12-30, fraction = time of day) →
/// driver date. WUA's `IWindowsDriverUpdate::DriverVerDate` uses this.
/// `None` for zero, negative, non-finite or out-of-range values.
#[must_use]
pub fn date_from_ole(ole: f64) -> Option<DriverDate> {
    if !ole.is_finite() || ole < 1.0 || ole > 3_000_000.0 {
        return None;
    }
    // In range by the check above, so the cast can't truncate.
    #[allow(clippy::cast_possible_truncation)]
    let days = ole.floor() as i64;
    let (y, m, d) = civil_from_unix_days(days - 25_569)?;
    DriverDate::new(y, m, d).ok()
}

/// 100 ns ticks between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_DAY: u64 = 864_000_000_000;

/// `FILETIME` (UTC) → driver date. `DEVPKEY_Device_DriverDate` holds the
/// INF's `DriverVer` date at midnight UTC. `None` for 0 or out-of-range.
#[must_use]
pub fn date_from_filetime(ft: u64) -> Option<DriverDate> {
    if ft == 0 {
        return None;
    }
    let days = i64::try_from(ft / FILETIME_TICKS_PER_DAY).ok()?
        - i64::try_from(FILETIME_UNIX_EPOCH / FILETIME_TICKS_PER_DAY).ok()?;
    let (y, m, d) = civil_from_unix_days(days)?;
    DriverDate::new(y, m, d).ok()
}

/// Parses the driver version from a Windows Update driver title.
///
/// Microsoft's driver titles are `"<Provider> - <Class> - <version>"` (or end in
/// `"(<version>)"` for extension drivers), e.g.
/// `"NVIDIA - Display - 32.0.15.6094"`; printer titles add a date segment
/// before the version. We take the **last** `" - "` segment and accept it only
/// if it is a plain 2- to 4-part numeric version. Anything else is `None`, so
/// policy never treats the candidate as newer on version (PLAN R:C4).
#[must_use]
pub fn version_from_title(title: &str) -> Option<DriverVersion> {
    let title = title.trim();
    // Extension/software-component titles end in "(<version>)", e.g.
    // "SteelSeries ApS Extension Driver Update (1.0.19.0)".
    let last = if let Some(inner) = title
        .strip_suffix(')')
        .and_then(|t| t.rsplit_once('('))
        .map(|(_, v)| v)
    {
        inner
    } else {
        title.rsplit_once(" - ")?.1
    };
    let last = last.trim();
    let parts: Vec<&str> = last.split('.').collect();
    if !(2..=4).contains(&parts.len())
        || parts
            .iter()
            .any(|p| p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    last.parse().ok()
}

/// A Win32 `DECIMAL` (WUA's byte counts) → `u64`. `None` if negative,
/// fractional-scaled beyond 28, or too large.
#[must_use]
pub fn u64_from_decimal(scale: u8, negative: bool, hi32: u32, lo64: u64) -> Option<u64> {
    if negative || scale > 28 {
        return None;
    }
    let v = (u128::from(hi32) << 64) | u128::from(lo64);
    u64::try_from(v / 10u128.pow(u32::from(scale))).ok()
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/// `SIGNERSCORE_*` values from `setupapi.h`.
pub mod signer_score {
    pub const LOGO_PREMIUM: u32 = 0x0D00_0001;
    pub const LOGO_STANDARD: u32 = 0x0D00_0002;
    pub const INBOX: u32 = 0x0D00_0003;
    pub const UNCLASSIFIED: u32 = 0x0D00_0004;
    pub const WHQL: u32 = 0x0D00_0005;
    pub const AUTHENTICODE: u32 = 0x0F00_0000;
    pub const UNSIGNED: u32 = 0x8000_0000;
    pub const W9X_SUSPECT: u32 = 0xC000_0000;
    pub const UNKNOWN: u32 = 0xFF00_0000;
}

/// Maps a SetupAPI signer score (from `SetupVerifyInfFileW`) to a class.
///
/// Windows can't tell WHQL from attestation signing here: both are signed by
/// "Microsoft Windows Hardware Compatibility Publisher" and score as WHQL. We
/// report them as [`SignerClass::Whql`], the same class every Windows Update
/// candidate gets, so neither side wins on signature by accident.
/// `UNCLASSIFIED` (Microsoft-signed, not classified) is treated the same way.
#[must_use]
pub fn signer_from_score(score: u32) -> SignerClass {
    use signer_score as s;
    match score {
        s::INBOX => SignerClass::Inbox,
        s::WHQL | s::LOGO_PREMIUM | s::LOGO_STANDARD | s::UNCLASSIFIED => SignerClass::Whql,
        s::AUTHENTICODE => SignerClass::Authenticode,
        s::UNSIGNED | s::W9X_SUSPECT => SignerClass::Unsigned,
        _ => SignerClass::Unknown,
    }
}

/// Whether a published INF name is a third-party (`oemNN.inf`) package, as
/// opposed to an inbox INF shipped with Windows.
#[must_use]
pub fn is_oem_inf(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.strip_prefix("oem")
        .and_then(|r| r.strip_suffix(".inf"))
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

// ---------------------------------------------------------------------------
// HRESULTs
// ---------------------------------------------------------------------------

/// `SetupDi*` / `Di*` errors (`0xE000_0xxx`) as `HRESULT_FROM_SETUPAPI`
/// (`0x800F_0xxx`). Non-SetupAPI codes (such as C++/CLR exceptions `0xE06D…`)
/// are left untouched.
#[must_use]
pub const fn setupapi_hresult(hr: u32) -> u32 {
    if hr & 0xFFFF_0000 == 0xE000_0000 {
        (hr & 0xFFFF) | 0x800F_0000
    } else {
        hr
    }
}

/// Turns an HRESULT from WUA, SetupAPI or COM into a [`Failure`] with an honest
/// kind, retry hint and a message naming the operation and the code.
#[must_use]
pub fn classify_hresult(what: &str, hr: u32) -> Failure {
    use FailureKind::{Cancelled, Install, Network, Other, ServiceUnavailable, Verification};
    let hr = setupapi_hresult(hr);
    let (kind, retryable, text) = match hr {
        0x8000_4004 | 0x8024_000B | 0x8024_2008 => (Cancelled, true, "cancelled"),
        0x8007_0422 => (
            ServiceUnavailable,
            false,
            "the Windows Update service is disabled",
        ),
        0x8024_002F | 0x8024_500C | 0x8024_002E => (
            ServiceUnavailable,
            false,
            "Windows Update is blocked by policy on this PC",
        ),
        0x8024_001E | 0x8024_A000 | 0x8008_0005 | 0x8007_06BA => (
            ServiceUnavailable,
            true,
            "the Windows Update service is not available",
        ),
        0x8024_0009 | 0x8024_0016 | 0x8024_001B | 0x8024_004A | 0x8024_A007 | 0x8024_0041 => (
            ServiceUnavailable,
            true,
            "Windows Update is busy with another operation or a pending restart",
        ),
        0x8007_0005 | 0x8024_0044 | 0x8024_0066 => {
            (Other, false, "this needs administrator rights")
        }
        0x8007_0BC9 | 0x8024_2014 => (Install, false, "Windows needs a restart first"),
        0x8007_0070 | 0x8007_0027 => (Other, true, "not enough disk space"),
        // (0x8024200C is WU_E_UH_FALLBACKTOSELFCONTAINED, not a hash error.)
        0x8024_6002 | 0x8024_601C => (
            Verification,
            true,
            "the downloaded file did not match its expected hash",
        ),
        0x8024_0024 => (Other, false, "the update is no longer offered"),
        0x8024_001F => (Network, true, "no network connection"),
        h if (0x8024_4000..=0x8024_5FFF).contains(&h)
            || (0x8024_6000..=0x8024_6FFF).contains(&h)
            || (0x8007_2EE0..=0x8007_2F8F).contains(&h) =>
        {
            (Network, true, "could not reach Windows Update")
        }
        h if (0x8024_2000..=0x8024_2FFF).contains(&h)
            || (0x8024_C000..=0x8024_CFFF).contains(&h)
            || (0x800F_0000..=0x800F_FFFF).contains(&h)
            || h == 0x8024_0022 =>
        {
            (Install, false, "Windows could not install the driver")
        }
        _ => (Other, true, "unexpected error"),
    };
    Failure::new(kind, format!("{what}: {text} (0x{hr:08X})"), retryable)
}

// ---------------------------------------------------------------------------
// Records: what Windows reports, before any interpretation
// ---------------------------------------------------------------------------

/// One present device as SetupAPI/CfgMgr report it, before validation.
/// `wu-probe --raw` prints these; the fixtures replay them on Linux.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawDevice {
    pub instance_id: String,
    pub hardware_ids: Vec<String>,
    pub compatible_ids: Vec<String>,
    pub class_guid: Option<String>,
    pub class_name: Option<String>,
    pub friendly_name: Option<String>,
    pub device_desc: Option<String>,
    pub manufacturer: Option<String>,
    /// `DEVPKEY_Device_DriverInfPath`, e.g. `oem42.inf`. `None` = no driver.
    pub inf_name: Option<String>,
    pub driver_provider: Option<String>,
    pub driver_version: Option<String>,
    /// `DEVPKEY_Device_DriverDate` as a FILETIME.
    pub driver_date_filetime: Option<u64>,
    /// `DEVPKEY_Device_MatchingDeviceId`
    pub matching_device_id: Option<String>,
    /// `SetupVerifyInfFileW` signer score of the bound INF.
    pub signer_score: Option<u32>,
    /// `CM_PROB_*` if CfgMgr reports `DN_HAS_PROBLEM`.
    pub problem_code: Option<u32>,
    /// Extension INFs applied to the device
    /// (`DEVPKEY_Device_ExtendedConfigurationIds`), read from `%windir%\INF`.
    pub extensions: Vec<RawExtension>,
}

/// One extension INF applied to a device, as read from the INF itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawExtension {
    /// Published name, e.g. `oem77.inf`.
    pub inf_name: String,
    /// `[Version] Provider`.
    pub provider: Option<String>,
    /// `DriverVer` date as written (`MM/DD/YYYY`).
    pub date: Option<String>,
    /// `DriverVer` version.
    pub version: Option<String>,
    /// `SetupVerifyInfFileW` signer score.
    pub signer_score: Option<u32>,
}

/// Why a raw device was left out of the inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedDevice {
    pub instance_id: String,
    pub reason: &'static str,
}

/// Validates a raw record into a [`Device`]. Ids Windows reports that fail
/// Detent's id validation are dropped (hardware ids) or skip the device
/// (instance id): the helper must never be handed such a string.
pub fn device_from_raw(raw: &RawDevice) -> Result<Device, SkippedDevice> {
    let instance_id =
        DeviceInstanceId::new(raw.instance_id.as_str()).map_err(|_| SkippedDevice {
            instance_id: raw.instance_id.clone(),
            reason: "instance id fails validation",
        })?;
    let ids = |list: &[String]| -> Vec<HardwareId> {
        let mut out: Vec<HardwareId> = Vec::with_capacity(list.len());
        for id in list.iter().filter_map(|s| HardwareId::new(s.as_str()).ok()) {
            if !out.contains(&id) {
                out.push(id);
            }
        }
        out
    };
    let hardware_ids = ids(&raw.hardware_ids);
    let compatible_ids = ids(&raw.compatible_ids);
    let class_guid = raw
        .class_guid
        .as_deref()
        .and_then(|g| ClassGuid::new(g).ok());
    let name = raw
        .friendly_name
        .as_deref()
        .or(raw.device_desc.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&raw.instance_id);
    let mut device = Device {
        instance_id,
        hardware_ids,
        compatible_ids,
        class_guid,
        class_name: raw.class_name.clone().filter(|s| !s.is_empty()),
        name: UntrustedText::new(name),
        manufacturer: raw
            .manufacturer
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(UntrustedText::new),
        installed: None,
        problem_code: raw.problem_code.filter(|&p| p != 0),
        extensions: raw
            .extensions
            .iter()
            .filter(|e| !e.inf_name.is_empty())
            .map(|e| InstalledDriver {
                inf_name: e.inf_name.to_ascii_lowercase(),
                provider: e.provider.clone().unwrap_or_default(),
                version: e.version.as_deref().and_then(|v| v.trim().parse().ok()),
                date: e.date.as_deref().and_then(|d| DriverDate::parse(d).ok()),
                signer: if is_oem_inf(&e.inf_name) {
                    e.signer_score
                        .map_or(SignerClass::Unknown, signer_from_score)
                } else {
                    SignerClass::Inbox
                },
                match_rank: None,
            })
            .collect(),
    };
    device.installed = raw
        .inf_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|inf| {
            let signer = if is_oem_inf(inf) {
                raw.signer_score
                    .map_or(SignerClass::Unknown, signer_from_score)
            } else {
                // An inbox INF in %windir%\INF ships with Windows.
                SignerClass::Inbox
            };
            InstalledDriver {
                inf_name: inf.to_ascii_lowercase(),
                provider: raw.driver_provider.clone().unwrap_or_default(),
                version: raw.driver_version.as_deref().and_then(|v| v.parse().ok()),
                date: raw.driver_date_filetime.and_then(date_from_filetime),
                signer,
                match_rank: raw
                    .matching_device_id
                    .as_deref()
                    .and_then(|m| HardwareId::new(m).ok())
                    .and_then(|m| device.match_rank_of(&m)),
            }
        });
    Ok(device)
}

/// `szOID_WHQL_CRYPTO`: Windows Hardware Driver Verification (WHQL).
pub const OID_WHQL: &str = "1.3.6.1.4.1.311.10.3.5";
/// `szOID_ATTEST_WHQL_CRYPTO`: Windows Hardware Driver Attested Verification.
pub const OID_ATTESTED: &str = "1.3.6.1.4.1.311.10.3.5.1";
/// `szOID_NT5_CRYPTO`: Windows System Component Verification (inbox).
pub const OID_WINDOWS: &str = "1.3.6.1.4.1.311.10.3.6";

/// The signer class the EKU OIDs of the certificate that signed a driver
/// catalog name. `Unknown` when it names none of Microsoft's driver EKUs.
#[must_use]
pub fn signer_from_ekus(oids: &[String]) -> SignerClass {
    let has = |o: &str| oids.iter().any(|x| x == o);
    if has(OID_WINDOWS) {
        SignerClass::Inbox
    } else if has(OID_WHQL) {
        SignerClass::Whql
    } else if has(OID_ATTESTED) {
        SignerClass::Attestation
    } else {
        SignerClass::Unknown
    }
}

/// `InstallationRebootBehavior` values.
pub mod reboot_behavior {
    pub const NEVER: i32 = 0;
    pub const ALWAYS: i32 = 1;
    pub const CAN_REQUEST: i32 = 2;
}

/// One Windows Update driver update as WUA reports it (`IUpdate` +
/// `IWindowsDriverUpdate`), before matching it to devices.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WuDriverUpdate {
    pub update_id: String,
    pub revision: i32,
    pub title: String,
    /// `DriverHardwareID`: the one id this update targets.
    pub hardware_id: String,
    pub provider: Option<String>,
    pub manufacturer: Option<String>,
    /// `DriverClass`, e.g. `Display` (a class *name*).
    pub driver_class: Option<String>,
    /// `DriverVerDate` (OLE `DATE`).
    pub ver_date: f64,
    /// `MaxDownloadSize` in bytes.
    pub max_download_size: u64,
    /// `InstallationBehavior.RebootBehavior`.
    pub reboot_behavior: i32,
    pub is_downloaded: bool,
    pub is_hidden: bool,
    pub eula_accepted: bool,
}

/// Why a WUA record produced no candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnmatchedUpdate {
    /// The update id or hardware id fails validation.
    InvalidId(&'static str),
    /// No present device has the update's hardware id.
    NoDevice,
}

/// Matches a WUA driver update to the devices whose hardware or compatible
/// ids contain its `DriverHardwareID`; one [`Candidate`] per device.
///
/// Windows Update drivers are Microsoft-signed; WUA doesn't say whether WHQL
/// or attestation, so they are [`SignerClass::Whql`] (WORKPLAN §1). The version
/// comes from the title and is `None` when the title isn't recognised.
pub fn candidates_for(
    update: &WuDriverUpdate,
    devices: &[Device],
) -> Result<Vec<Candidate>, UnmatchedUpdate> {
    let update_id = UpdateId::new(update.update_id.as_str())
        .map_err(|_| UnmatchedUpdate::InvalidId("update id"))?;
    let revision =
        u32::try_from(update.revision).map_err(|_| UnmatchedUpdate::InvalidId("revision"))?;
    let hwid = HardwareId::new(update.hardware_id.as_str())
        .map_err(|_| UnmatchedUpdate::InvalidId("hardware id"))?;
    let source = CandidateSource::WindowsUpdate {
        update_id,
        revision,
    };
    let out: Vec<Candidate> = devices
        .iter()
        .filter_map(|d| d.match_rank_of(&hwid).map(|rank| (d, rank)))
        .map(|(d, rank)| candidate(update, &source, d, rank))
        .collect();
    if out.is_empty() {
        Err(UnmatchedUpdate::NoDevice)
    } else {
        Ok(out)
    }
}

fn candidate(
    update: &WuDriverUpdate,
    source: &CandidateSource,
    device: &Device,
    rank: MatchRank,
) -> Candidate {
    Candidate {
        id: source.candidate_id(),
        device: device.instance_id.clone(),
        source: source.clone(),
        version: version_from_title(&update.title),
        date: date_from_ole(update.ver_date),
        provider: update
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        size_bytes: if update.is_downloaded {
            0
        } else {
            update.max_download_size
        },
        signer: SignerClass::Whql,
        match_rank: Some(rank),
        // WUA reports a class *name*; the device's own GUID is authoritative
        // for categories, and the source can't vouch for a GUID it never saw.
        // The one exception is `Extension`: it tells policy the update adds
        // an extension INF instead of replacing the function driver.
        class_guid: update
            .driver_class
            .as_deref()
            .filter(|c| c.trim().eq_ignore_ascii_case("Extension"))
            .and_then(|_| ClassGuid::new(EXTENSION_CLASS_GUID).ok()),
        title: UntrustedText::new(&update.title),
        reboot_likely: update.reboot_behavior != reboot_behavior::NEVER,
        effect: detent_core::PackageEffect::Unknown,
    }
}

/// Checks a caller-held candidate against what WUA says *now* about the
/// same update (verify step): the confirmation window must not show a
/// version, date or provider that WUA doesn't vouch for.
pub fn check_candidate_against(
    candidate: &Candidate,
    update: &WuDriverUpdate,
) -> Result<(), String> {
    let CandidateSource::WindowsUpdate {
        update_id,
        revision,
    } = &candidate.source
    else {
        return Err("not a Windows Update candidate".into());
    };
    let same_id = UpdateId::new(update.update_id.as_str()).is_ok_and(|u| &u == update_id)
        && u32::try_from(update.revision).is_ok_and(|r| r == *revision);
    if !same_id {
        return Err("Windows Update returned a different update".into());
    }
    if candidate.date != date_from_ole(update.ver_date) {
        return Err("driver date differs from Windows Update's".into());
    }
    if candidate.version != version_from_title(&update.title) {
        return Err("driver version differs from Windows Update's title".into());
    }
    let wu_provider = update
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if candidate.provider.as_deref() != wu_provider {
        return Err("driver provider differs from Windows Update's".into());
    }
    Ok(())
}

/// Builds a WUA search criterion that finds exactly these updates.
/// `UpdateId` is a validated GUID, so nothing can be injected.
#[must_use]
pub fn criteria_for_ids(ids: &[(UpdateId, u32)]) -> String {
    ids.iter()
        .map(|(id, rev)| format!("(UpdateID='{id}' and RevisionNumber={rev})"))
        .collect::<Vec<_>>()
        .join(" or ")
}

/// The scan criterion: driver updates not yet installed, minus the ones the
/// user (or Detent, PLAN C4) hid.
pub const SCAN_CRITERIA: &str = "Type='Driver' and IsInstalled=0 and IsHidden=0";

/// Truncates a restore-point description to System Restore's 64-character
/// limit (chars, not bytes).
#[must_use]
pub fn restore_point_description(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(64).collect()
}

/// What a successful `SRSetRestorePointW` that returned `seq` means.
/// `newest_before`: the highest restore-point sequence number before BEGIN
/// (`None`: WMI failed; `Some(None)`: there was none). `found`: point
/// `seq`'s description afterwards (`None`: WMI failed; `Some(None)`: no
/// such point). "Created" only when the point is known to be new: Windows
/// hands back a point made in the last 24 hours (maybe by an earlier
/// Detent run, with the same description) and still reports success.
pub fn judge_restore_point(
    seq: u32,
    newest_before: Option<Option<u32>>,
    found: Option<Option<String>>,
    desc: &str,
) -> RestorePointStatus {
    let reused = || RestorePointStatus::Skipped {
        reason: format!("Windows reused restore point {seq}: it makes at most one every 24 hours"),
    };
    let new = newest_before.map(|before| before.is_none_or(|b| seq > b));
    if new == Some(false) {
        return reused();
    }
    match found {
        Some(None) => RestorePointStatus::Skipped {
            reason: format!("Windows reported restore point {seq}, but it does not exist"),
        },
        Some(Some(d)) if d != desc => reused(),
        // Ours, or WMI failed afterwards: new only if we know it is.
        _ if new == Some(true) => RestorePointStatus::Created { sequence: seq },
        _ => RestorePointStatus::Skipped {
            reason: format!(
                "Windows reported restore point {seq}, but Detent could not check that it is new"
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn utf16(parts: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for p in parts {
            for u in p.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out.extend_from_slice(&[0, 0]);
        }
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn decodes_strings_and_lists() {
        assert_eq!(
            decode_property(
                DEVPROP_TYPE_STRING,
                &utf16(&["NVIDIA GeForce GTX 1060"])[..48]
            ),
            Ok(PropValue::String("NVIDIA GeForce GTX 1060".into()))
        );
        let list = utf16(&[r"PCI\VEN_10DE&DEV_1C03", r"PCI\VEN_10DE&CC_0300"]);
        assert_eq!(
            decode_property(DEVPROP_TYPE_STRING_LIST, &list),
            Ok(PropValue::StringList(vec![
                r"PCI\VEN_10DE&DEV_1C03".into(),
                r"PCI\VEN_10DE&CC_0300".into()
            ]))
        );
        assert!(matches!(
            decode_property(DEVPROP_TYPE_STRING, &[0x41]),
            Err(DecodeError::BadLength { .. })
        ));
        assert_eq!(
            decode_property(DEVPROP_TYPE_STRING_LIST, &[0, 0]),
            Ok(PropValue::StringList(vec![]))
        );
    }

    #[test]
    fn decodes_scalars_and_guid() {
        assert_eq!(
            decode_property(DEVPROP_TYPE_UINT32, &28u32.to_le_bytes()),
            Ok(PropValue::U32(28))
        );
        assert!(decode_property(DEVPROP_TYPE_UINT32, &[1, 2]).is_err());
        assert_eq!(
            decode_property(DEVPROP_TYPE_BOOLEAN, &[0xff]),
            Ok(PropValue::Bool(true))
        );
        // {4d36e968-e325-11ce-bfc1-08002be10318} (Display) in memory layout.
        let g = [
            0x68, 0xe9, 0x36, 0x4d, 0x25, 0xe3, 0xce, 0x11, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1,
            0x03, 0x18,
        ];
        assert_eq!(
            decode_property(DEVPROP_TYPE_GUID, &g),
            Ok(PropValue::Guid(
                "{4d36e968-e325-11ce-bfc1-08002be10318}".into()
            ))
        );
        assert_eq!(
            decode_property(0x1003, &[]),
            Err(DecodeError::UnsupportedType(0x1003))
        );
    }

    #[test]
    fn titles_to_versions() {
        let v = |t| version_from_title(t).map(|v| v.to_string());
        assert_eq!(
            v("NVIDIA - Display - 32.0.15.6094").as_deref(),
            Some("32.0.15.6094")
        );
        assert_eq!(
            v("Intel Corporation - Bluetooth - 22.190.0.2").as_deref(),
            Some("22.190.0.2")
        );
        assert_eq!(
            v("Advanced Micro Devices, Inc. - Display - 31.0.21029.1003").as_deref(),
            Some("31.0.21029.1003")
        );
        assert_eq!(
            v("HP - Printer - 5/2/2023 12:00:00 AM - 61.264.1.22914").as_deref(),
            Some("61.264.1.22914")
        );
        assert_eq!(v("Realtek - Net - 10.68 ").as_deref(), Some("10.68.0.0"));
        assert_eq!(v("Microsoft - Other hardware - USB Dual Role"), None);
        assert_eq!(v("32.0.15.6094"), None, "no separator: not our format");
        assert_eq!(
            v("Vendor - Firmware - 7"),
            None,
            "single number is ambiguous"
        );
        assert_eq!(v("Vendor - Firmware - 1.2.3.4.5"), None);
        assert_eq!(v("Vendor - Firmware - 1.70000"), None);
        assert_eq!(v("Vendor - Firmware - v1.2"), None);
        assert_eq!(v("Vendor - Firmware - 1.2 (beta)"), None);
        assert_eq!(
            v("SteelSeries ApS Extension Driver Update (1.0.19.0)").as_deref(),
            Some("1.0.19.0"),
            "extension driver titles put the version in parentheses"
        );
        assert_eq!(v("Vendor Driver Update (beta)"), None);
    }

    #[test]
    fn ole_dates() {
        // 2024-11-28 = OLE 45624
        assert_eq!(date_from_ole(45_624.0).unwrap().to_string(), "2024-11-28");
        assert_eq!(date_from_ole(45_624.75).unwrap().to_string(), "2024-11-28");
        // 2006-06-21 = 38889 (Microsoft inbox sentinel)
        let inbox = date_from_ole(38_889.0).unwrap();
        assert_eq!(inbox.to_string(), "2006-06-21");
        assert!(inbox.sentinel().is_some());
        // 1968-07-18 = 25037 (Intel placeholder)
        assert_eq!(date_from_ole(25_037.0).unwrap().to_string(), "1968-07-18");
        assert_eq!(date_from_ole(0.0), None);
        assert_eq!(date_from_ole(-5.0), None);
        assert_eq!(date_from_ole(f64::NAN), None);
    }

    #[test]
    fn filetime_dates() {
        // 2024-11-28T00:00:00Z
        assert_eq!(
            date_from_filetime(133_772_256_000_000_000)
                .unwrap()
                .to_string(),
            "2024-11-28"
        );
        // 2006-06-21T00:00:00Z
        assert_eq!(
            date_from_filetime(127_953_216_000_000_000)
                .unwrap()
                .to_string(),
            "2006-06-21"
        );
        assert_eq!(date_from_filetime(0), None);
        assert_eq!(date_from_filetime(1), None, "1601 is out of range");
    }

    #[test]
    fn decimals() {
        assert_eq!(
            u64_from_decimal(0, false, 0, 912_345_678),
            Some(912_345_678)
        );
        assert_eq!(u64_from_decimal(2, false, 0, 12_345), Some(123));
        assert_eq!(u64_from_decimal(0, true, 0, 1), None);
        assert_eq!(u64_from_decimal(0, false, 1, 0), None);
        assert_eq!(u64_from_decimal(29, false, 0, 1), None);
    }

    #[test]
    fn signer_scores() {
        assert_eq!(signer_from_score(signer_score::INBOX), SignerClass::Inbox);
        assert_eq!(signer_from_score(signer_score::WHQL), SignerClass::Whql);
        assert_eq!(
            signer_from_score(signer_score::UNCLASSIFIED),
            SignerClass::Whql
        );
        assert_eq!(
            signer_from_score(signer_score::AUTHENTICODE),
            SignerClass::Authenticode
        );
        assert_eq!(
            signer_from_score(signer_score::UNSIGNED),
            SignerClass::Unsigned
        );
        assert_eq!(
            signer_from_score(signer_score::UNKNOWN),
            SignerClass::Unknown
        );
        assert_eq!(signer_from_score(0x0D00_0009), SignerClass::Unknown);
    }

    #[test]
    fn oem_infs() {
        assert!(is_oem_inf("oem42.inf"));
        assert!(is_oem_inf("OEM7.INF"));
        assert!(!is_oem_inf("nv_dispi.inf"));
        assert!(!is_oem_inf("oem.inf"));
        assert!(!is_oem_inf("oemx.inf"));
        assert!(!is_oem_inf("display.inf"));
    }

    #[test]
    fn hresults() {
        let k = |hr| classify_hresult("search", hr).kind;
        assert_eq!(k(0x8007_0422), FailureKind::ServiceUnavailable);
        assert!(!classify_hresult("search", 0x8007_0422).retryable);
        assert_eq!(k(0x8024_002F), FailureKind::ServiceUnavailable);
        assert_eq!(k(0x8024_0016), FailureKind::ServiceUnavailable);
        assert!(classify_hresult("x", 0x8024_0016).retryable);
        // WU_E_OPERATIONINPROGRESS: e.g. our own download job still open.
        assert_eq!(k(0x8024_0009), FailureKind::ServiceUnavailable);
        assert!(classify_hresult("x", 0x8024_0009).retryable);
        assert_eq!(k(0x8024_402C), FailureKind::Network);
        assert_eq!(k(0x8007_2EFD), FailureKind::Network);
        assert_eq!(k(0x8024_6007), FailureKind::Network);
        assert_eq!(k(0x8024_6002), FailureKind::Verification);
        assert_eq!(k(0x800F_0247), FailureKind::Install);
        // What a failed SetupAPI call really reports (raw last-error value).
        assert_eq!(k(0xE000_0247), FailureKind::Install);
        assert_eq!(setupapi_hresult(0xE000_020B), 0x800F_020B);
        assert_eq!(setupapi_hresult(0x8007_0005), 0x8007_0005);
        // Non-SetupAPI 0xE0xx codes (e.g. MSVC C++ exception) are not mangled.
        assert_eq!(setupapi_hresult(0xE06D_7363), 0xE06D_7363);
        assert_eq!(k(0xE06D_7363), FailureKind::Other);
        assert!(
            classify_hresult("x", 0xE000_0219)
                .message
                .ends_with("(0x800F0219)")
        );
        // WU_E_UH_FALLBACKTOSELFCONTAINED is an install-handler error, not a hash mismatch.
        assert_eq!(k(0x8024_200C), FailureKind::Install);
        assert_eq!(k(0x8024_200B), FailureKind::Install);
        assert_eq!(k(0x8024_000B), FailureKind::Cancelled);
        assert_eq!(k(0x8007_0005), FailureKind::Other);
        assert_eq!(k(0x1234_5678), FailureKind::Other);
        let f = classify_hresult("Windows Update search", 0x8024_402C);
        assert_eq!(
            f.message,
            "Windows Update search: could not reach Windows Update (0x8024402C)"
        );
    }

    #[test]
    fn criteria() {
        let a = UpdateId::new("0B4A5F2E-1C3D-4E5F-8A9B-0C1D2E3F4A5B").unwrap();
        let b = UpdateId::new("11111111-2222-3333-4444-555555555555").unwrap();
        assert_eq!(
            criteria_for_ids(&[(a, 1), (b, 200)]),
            "(UpdateID='0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b' and RevisionNumber=1) or \
             (UpdateID='11111111-2222-3333-4444-555555555555' and RevisionNumber=200)"
        );
    }

    #[test]
    fn restore_point_descriptions_are_capped() {
        assert_eq!(
            restore_point_description(&"é".repeat(100)).chars().count(),
            64
        );
        assert_eq!(
            restore_point_description("Detent\n: 3 drivers"),
            "Detent: 3 drivers"
        );
    }

    #[test]
    fn signer_classes_from_certificate_ekus() {
        let v = |o: &[&str]| o.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            signer_from_ekus(&v(&["1.3.6.1.5.5.7.3.3", OID_WHQL])),
            SignerClass::Whql
        );
        assert_eq!(
            signer_from_ekus(&v(&[OID_ATTESTED])),
            SignerClass::Attestation
        );
        assert_eq!(
            signer_from_ekus(&v(&[OID_WINDOWS, OID_WHQL])),
            SignerClass::Inbox
        );
        assert_eq!(
            signer_from_ekus(&v(&["1.3.6.1.5.5.7.3.3"])),
            SignerClass::Unknown,
            "plain code signing is not a driver signature"
        );
    }

    #[test]
    fn a_restore_point_is_created_only_when_known_to_be_new() {
        let ours = || Some(Some("Detent".to_owned()));
        let created =
            |s: RestorePointStatus| matches!(s, RestorePointStatus::Created { sequence: 9 });
        let skipped = |s: RestorePointStatus, why: &str| matches!(&s, RestorePointStatus::Skipped { reason } if reason.contains(why));
        assert!(created(judge_restore_point(
            9,
            Some(Some(8)),
            ours(),
            "Detent"
        )));
        assert!(created(judge_restore_point(
            9,
            Some(None),
            ours(),
            "Detent"
        )));
        // WMI failed afterwards, but the number is new.
        assert!(created(judge_restore_point(
            9,
            Some(Some(8)),
            None,
            "Detent"
        )));
        assert!(skipped(
            judge_restore_point(9, Some(Some(9)), ours(), "Detent"),
            "reused"
        ));
        assert!(skipped(
            judge_restore_point(9, Some(Some(8)), Some(Some("Other".into())), "Detent"),
            "reused"
        ));
        assert!(skipped(
            judge_restore_point(9, Some(Some(8)), Some(None), "Detent"),
            "does not exist"
        ));
        // WMI failed before BEGIN: even our own description may be a point
        // from an earlier run today.
        assert!(skipped(
            judge_restore_point(9, None, ours(), "Detent"),
            "could not check"
        ));
        assert!(skipped(
            judge_restore_point(9, None, None, "Detent"),
            "could not check"
        ));
    }
}
