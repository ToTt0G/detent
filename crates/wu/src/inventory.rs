//! Device inventory through SetupAPI and CfgMgr32 (Windows only).
//!
//! `SetupDiGetClassDevsW(DIGCF_PRESENT | DIGCF_ALLCLASSES)` lists present
//! devices; `SetupDiGetDevicePropertyW` reads ids, class, names and the bound
//! driver (`DEVPKEY_Device_Driver*`, `DEVPKEY_Device_MatchingDeviceId`);
//! `CM_Get_DevNode_Status` gives the problem code; `SetupVerifyInfFileW` on
//! the bound `oemNN.inf` gives its signer score. Everything is collected as a
//! [`RawDevice`] and interpreted by the pure [`crate::parse::device_from_raw`].
//!
//! Read-only, needs no admin rights, no network.

use std::collections::HashMap;

use detent_core::{ids::DeviceInstanceId, source::Failure};
use windows::{
    Win32::{
        Devices::{
            DeviceAndDriverInstallation::{
                CM_DEVNODE_STATUS_FLAGS, CM_Get_DevNode_Status, CM_PROB, CR_SUCCESS,
                DIGCF_ALLCLASSES, DIGCF_PRESENT, DN_HAS_PROBLEM, HDEVINFO, SP_DEVINFO_DATA,
                SP_INF_SIGNER_INFO_V2_W, SetupDiCreateDeviceInfoList, SetupDiDestroyDeviceInfoList,
                SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW,
                SetupDiGetDevicePropertyW, SetupDiOpenDeviceInfoW, SetupVerifyInfFileW,
            },
            Properties::{
                DEVPKEY_Device_Class, DEVPKEY_Device_ClassGuid, DEVPKEY_Device_CompatibleIds,
                DEVPKEY_Device_DeviceDesc, DEVPKEY_Device_DriverDate, DEVPKEY_Device_DriverInfPath,
                DEVPKEY_Device_DriverProvider, DEVPKEY_Device_DriverVersion,
                DEVPKEY_Device_ExtendedConfigurationIds, DEVPKEY_Device_FriendlyName,
                DEVPKEY_Device_HardwareIds, DEVPKEY_Device_Manufacturer,
                DEVPKEY_Device_MatchingDeviceId, DEVPROPTYPE,
            },
        },
        Foundation::{DEVPROPKEY, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS},
        System::SystemInformation::GetSystemWindowsDirectoryW,
    },
    core::{HSTRING, PCWSTR},
};

use crate::{
    com::failure,
    inf::{Inf, decode, extension_infs, version_info},
    parse::{PropValue, RawDevice, RawExtension, decode_property, is_oem_inf},
};

/// An owned device information set, destroyed on drop.
pub(crate) struct DevInfoSet(pub(crate) HDEVINFO);

impl Drop for DevInfoSet {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid set returned by SetupDiGetClassDevsW or
        // SetupDiCreateDeviceInfoList and is destroyed exactly once, here.
        let _ = unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

impl DevInfoSet {
    /// Every present device of every class.
    fn present() -> Result<Self, Failure> {
        // SAFETY: no class GUID, no enumerator, no window: documented as valid
        // with DIGCF_ALLCLASSES. The handle is owned by the returned guard.
        let h = unsafe {
            SetupDiGetClassDevsW(None, PCWSTR::null(), None, DIGCF_PRESENT | DIGCF_ALLCLASSES)
        }
        .map_err(failure("listing devices"))?;
        Ok(Self(h))
    }

    /// An empty set, to open single devices into.
    pub(crate) fn empty() -> Result<Self, Failure> {
        // SAFETY: no class, no window; the handle is owned by the guard.
        let h = unsafe { SetupDiCreateDeviceInfoList(None, None) }
            .map_err(failure("opening the device list"))?;
        Ok(Self(h))
    }

    /// Opens one device by instance id (present or not). `None` if Windows
    /// doesn't know it.
    pub(crate) fn open(&self, id: &DeviceInstanceId) -> Result<Option<SP_DEVINFO_DATA>, Failure> {
        let mut data = devinfo_data();
        let wide = HSTRING::from(id.as_str());
        // SAFETY: `self.0` is a valid set; `wide` outlives the call; `data`
        // has cbSize set as the API requires.
        let r = unsafe { SetupDiOpenDeviceInfoW(self.0, &wide, None, 0, Some(&raw mut data)) };
        match r {
            Ok(()) => Ok(Some(data)),
            // ERROR_NO_SUCH_DEVINST, ERROR_INVALID_DEVINST_NAME, ERROR_INVALID_DATA: "not here".
            Err(e)
                if matches!(
                    crate::parse::setupapi_hresult(e.code().0.cast_unsigned()),
                    0x800F_020B | 0x800F_0205 | 0x8007_000D
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(failure("opening the device")(e)),
        }
    }
}

fn devinfo_data() -> SP_DEVINFO_DATA {
    SP_DEVINFO_DATA {
        cbSize: u32::try_from(size_of::<SP_DEVINFO_DATA>()).unwrap_or(u32::MAX),
        ..Default::default()
    }
}

/// Lists every present device.
pub(crate) fn enumerate() -> Result<Vec<RawDevice>, Failure> {
    let set = DevInfoSet::present()?;
    let mut signers = SignerCache::new();
    let mut out = Vec::new();
    for index in 0.. {
        let mut data = devinfo_data();
        // SAFETY: valid set, `data.cbSize` initialized.
        match unsafe { SetupDiEnumDeviceInfo(set.0, index, &raw mut data) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_NO_MORE_ITEMS.to_hresult() => break,
            Err(e) => return Err(failure("listing devices")(e)),
        }
        // A device that vanishes mid-enumeration has no instance id: skip it.
        if let Some(raw) = read(&set, &data, &mut signers) {
            out.push(raw);
        }
    }
    Ok(out)
}

/// Raw `DEVPKEY_Device_ExtendedConfigurationIds` of every present device
/// that has the property (diagnostics).
pub(crate) fn extension_config_ids() -> Result<Vec<(String, Vec<String>)>, Failure> {
    let set = DevInfoSet::present()?;
    let mut out = Vec::new();
    for index in 0.. {
        let mut data = devinfo_data();
        // SAFETY: valid set, `data.cbSize` initialized.
        match unsafe { SetupDiEnumDeviceInfo(set.0, index, &raw mut data) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_NO_MORE_ITEMS.to_hresult() => break,
            Err(e) => return Err(failure("listing devices")(e)),
        }
        if let (Some(id), Some(PropValue::StringList(l))) = (
            instance_id(&set, &data),
            property(&set, &data, &DEVPKEY_Device_ExtendedConfigurationIds),
        ) && !l.is_empty()
        {
            out.push((id, l));
        }
    }
    Ok(out)
}

/// Reads one device by instance id, present or not. `None` if unknown.
pub(crate) fn read_one(id: &DeviceInstanceId) -> Result<Option<RawDevice>, Failure> {
    let set = DevInfoSet::empty()?;
    let Some(data) = set.open(id)? else {
        return Ok(None);
    };
    Ok(read(&set, &data, &mut SignerCache::new()))
}

fn read(set: &DevInfoSet, data: &SP_DEVINFO_DATA, signers: &mut SignerCache) -> Option<RawDevice> {
    let instance_id = instance_id(set, data)?;
    let string = |key| match property(set, data, key) {
        Some(PropValue::String(s)) => Some(s),
        _ => None,
    };
    let list = |key| match property(set, data, key) {
        Some(PropValue::StringList(l)) => l,
        _ => Vec::new(),
    };
    let inf_name = string(&DEVPKEY_Device_DriverInfPath);
    let signer_score = inf_name.as_deref().and_then(|inf| signers.score(inf));
    Some(RawDevice {
        instance_id,
        hardware_ids: list(&DEVPKEY_Device_HardwareIds),
        compatible_ids: list(&DEVPKEY_Device_CompatibleIds),
        class_guid: match property(set, data, &DEVPKEY_Device_ClassGuid) {
            Some(PropValue::Guid(g)) => Some(g),
            _ => None,
        },
        class_name: string(&DEVPKEY_Device_Class),
        friendly_name: string(&DEVPKEY_Device_FriendlyName),
        device_desc: string(&DEVPKEY_Device_DeviceDesc),
        manufacturer: string(&DEVPKEY_Device_Manufacturer),
        inf_name,
        driver_provider: string(&DEVPKEY_Device_DriverProvider),
        driver_version: string(&DEVPKEY_Device_DriverVersion),
        driver_date_filetime: match property(set, data, &DEVPKEY_Device_DriverDate) {
            Some(PropValue::FileTime(ft)) => Some(ft),
            _ => None,
        },
        matching_device_id: string(&DEVPKEY_Device_MatchingDeviceId),
        signer_score,
        problem_code: problem_code(data.DevInst),
        extensions: extension_infs(&list(&DEVPKEY_Device_ExtendedConfigurationIds))
            .into_iter()
            .map(|name| signers.extension(&name))
            .collect(),
    })
}

fn instance_id(set: &DevInfoSet, data: &SP_DEVINFO_DATA) -> Option<String> {
    // MAX_DEVICE_ID_LEN is 200 characters plus the terminator.
    let mut buf = [0u16; 256];
    let mut needed = 0u32;
    // SAFETY: valid set and element; the buffer and size pointer are live.
    unsafe { SetupDiGetDeviceInstanceIdW(set.0, data, Some(&mut buf), Some(&raw mut needed)) }
        .ok()?;
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// Reads and decodes one property. `None` if absent or undecodable (Windows
/// omits properties that don't apply, e.g. driver keys of driverless devices).
fn property(set: &DevInfoSet, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Option<PropValue> {
    let mut ptype = DEVPROPTYPE::default();
    let mut needed = 0u32;
    // SAFETY: size query: no buffer, valid out-pointers. Expected to fail with
    // ERROR_INSUFFICIENT_BUFFER when the property exists.
    let probe = unsafe {
        SetupDiGetDevicePropertyW(
            set.0,
            data,
            key,
            &raw mut ptype,
            None,
            Some(&raw mut needed),
            0,
        )
    };
    match probe {
        Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {}
        _ => return None,
    }
    // Device properties are small; refuse absurd sizes rather than allocate them.
    if needed == 0 || needed > 64 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; usize::try_from(needed).ok()?];
    // SAFETY: the buffer is exactly the size Windows asked for and outlives the call.
    unsafe {
        SetupDiGetDevicePropertyW(
            set.0,
            data,
            key,
            &raw mut ptype,
            Some(&mut buf),
            Some(&raw mut needed),
            0,
        )
    }
    .ok()?;
    buf.truncate(usize::try_from(needed).ok()?);
    decode_property(ptype.0, &buf).ok()
}

/// The device's `CM_PROB_*` code, if CfgMgr flags a problem.
fn problem_code(devinst: u32) -> Option<u32> {
    let mut status = CM_DEVNODE_STATUS_FLAGS::default();
    let mut problem = CM_PROB::default();
    // SAFETY: `devinst` comes from SP_DEVINFO_DATA; out-pointers are live.
    let cr = unsafe { CM_Get_DevNode_Status(&raw mut status, &raw mut problem, devinst, 0) };
    (cr == CR_SUCCESS && status.contains(DN_HAS_PROBLEM) && problem.0 != 0).then_some(problem.0)
}

/// Signer scores of published INFs, verified once per INF per enumeration.
struct SignerCache {
    inf_dir: Option<String>,
    scores: HashMap<String, Option<u32>>,
}

impl SignerCache {
    fn new() -> Self {
        Self {
            inf_dir: windows_inf_dir(),
            scores: HashMap::new(),
        }
    }

    /// The signer score of `%windir%\INF\<inf>`, for `oemNN.inf` only
    /// (inbox INFs are classified without it).
    fn score(&mut self, inf: &str) -> Option<u32> {
        if !is_oem_inf(inf) {
            return None;
        }
        let key = inf.to_ascii_lowercase();
        if let Some(s) = self.scores.get(&key) {
            return *s;
        }
        let s = self
            .inf_dir
            .as_deref()
            .and_then(|dir| verify_inf(&format!("{dir}\\{key}")));
        self.scores.insert(key, s);
        s
    }
}

impl SignerCache {
    /// Reads an extension INF from `%windir%\INF` (provider, `DriverVer`)
    /// and its signer score. Unreadable: just the name.
    fn extension(&mut self, name: &str) -> RawExtension {
        let mut out = RawExtension {
            inf_name: name.to_owned(),
            signer_score: self.score(name),
            ..RawExtension::default()
        };
        let Some(dir) = self.inf_dir.as_deref() else {
            return out;
        };
        let path = format!("{dir}\\{name}");
        let Ok(meta) = std::fs::metadata(&path) else {
            return out;
        };
        if !meta.is_file() || meta.len() > crate::inf::MAX_INF_BYTES as u64 {
            return out;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            let v = version_info(&Inf::parse(&decode(&bytes)));
            out.provider = v.provider;
            out.date = v.date.map(|d| {
                let (y, m, dd) = d.ymd();
                format!("{m:02}/{dd:02}/{y:04}")
            });
            out.version = v.version.map(|v| v.to_string());
        }
        out
    }
}

/// `%windir%\INF`, from the system (not the environment, which a caller controls).
pub(crate) fn windows_inf_dir() -> Option<String> {
    let mut buf = [0u16; 512];
    // SAFETY: the buffer is live and its length is passed by the wrapper.
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) };
    let n = usize::try_from(n)
        .ok()
        .filter(|&n| n > 0 && n < buf.len())?;
    Some(format!("{}\\INF", String::from_utf16_lossy(&buf[..n])))
}

fn verify_inf(path: &str) -> Option<u32> {
    // SAFETY: a plain C struct of integers and u16 arrays; all-zero is valid.
    let mut info: SP_INF_SIGNER_INFO_V2_W = unsafe { std::mem::zeroed() };
    info.cbSize = u32::try_from(size_of::<SP_INF_SIGNER_INFO_V2_W>()).ok()?;
    let wide = HSTRING::from(path);
    // SAFETY: `wide` and `info` (cbSize set) outlive the call; no alternate platform.
    let ok = unsafe { SetupVerifyInfFileW(&wide, None, &raw mut info) };
    // On failure Windows may still fill SignerScore (e.g. UNSIGNED); trust it
    // only for non-Microsoft scores when verification itself failed, so a
    // failed verification can never report WHQL or Inbox.
    if ok.as_bool() || info.SignerScore >= crate::parse::signer_score::AUTHENTICODE {
        Some(info.SignerScore)
    } else {
        None
    }
}
