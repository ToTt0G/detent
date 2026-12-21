//! Preflight facts from Windows. Every reading is best effort: a failure
//! becomes `None` ("unknown"), which [`crate::preflight::evaluate`] treats
//! conservatively. Nothing here changes any setting.

use windows::{
    Networking::Connectivity::{NetworkCostType, NetworkInformation},
    Win32::{
        Foundation::{ERROR_SUCCESS, RPC_E_CHANGED_MODE},
        Storage::FileSystem::GetDiskFreeSpaceExW,
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoIncrementMTAUsage,
                CoInitializeEx, CoSetProxyBlanket, CoUninitialize, EOAC_NONE,
                RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
            },
            Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS},
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_ANY, RegCloseKey, RegGetValueW,
                RegOpenKeyExW,
            },
            Services::{
                CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
                QueryServiceConfigW, SC_MANAGER_CONNECT, SERVICE_DISABLED, SERVICE_QUERY_CONFIG,
            },
            SystemInformation::GetWindowsDirectoryW,
            Variant::{VARIANT, VariantClear, VariantToUInt32},
            Wmi::{
                IWbemClassObject, IWbemLocator, WBEM_FLAG_FORWARD_ONLY,
                WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_INFINITE, WbemLocator,
            },
        },
        UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION},
    },
    core::{BSTR, HSTRING, w},
};

use crate::preflight::{FactSource, Facts, Power};

/// Reads [`Facts`] from this PC.
#[derive(Debug, Default)]
pub struct WindowsFacts;

/// Keeps the process's multithreaded COM apartment alive until the process
/// exits. Call once at start-up, before any [`WindowsFacts::gather`].
///
/// [`WindowsFacts::gather`] runs on short-lived connection threads. Without
/// this, the `CoUninitialize` of the last thread in the MTA tears it down,
/// but the `windows` crate keeps WinRT activation factories (here
/// `NetworkInformation`'s) in process-wide caches. The next request then
/// called into a factory of a dead apartment: an access violation, seen on
/// the Windows test PC on every second preflight.
pub fn keep_mta_alive() -> windows::core::Result<()> {
    // SAFETY: no preconditions. The cookie is deliberately never passed to
    // CoDecrementMTAUsage: the apartment must outlive every thread.
    unsafe { CoIncrementMTAUsage() }.map(|_cookie| ())
}

impl FactSource for WindowsFacts {
    fn gather(&self) -> Facts {
        // COM for WinRT and WMI on this (connection) thread. The MTA itself is
        // kept alive by `keep_mta_alive`, so leaving it here is harmless.
        // SAFETY: balanced with CoUninitialize below when it succeeded.
        let com = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let facts = Facts {
            pending_reboot: pending_reboot(),
            power: power(),
            bitlocker_on: system_drive().and_then(|d| bitlocker_on(&d)),
            free_bytes: system_drive().and_then(|d| free_bytes(&d)),
            metered: metered(),
            remote_session: Some(remote_session()),
            wu_service_disabled: wu_disabled(),
        };
        if com.is_ok() && com != RPC_E_CHANGED_MODE {
            // SAFETY: matches the successful CoInitializeEx above.
            unsafe { CoUninitialize() };
        }
        facts
    }
}

fn key_exists(path: &str) -> Option<bool> {
    let mut k = HKEY::default();
    // SAFETY: `k` receives a key we close; the path is NUL-terminated.
    let r = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(path),
            None,
            KEY_READ,
            &raw mut k,
        )
    };
    if r == ERROR_SUCCESS {
        // SAFETY: opened above.
        let _ = unsafe { RegCloseKey(k) };
        return Some(true);
    }
    (r.0 == 2).then_some(false) // ERROR_FILE_NOT_FOUND
}

fn pending_reboot() -> Option<bool> {
    let cbs = key_exists(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    );
    let wu = key_exists(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    );
    let mut size = 0u32;
    // SAFETY: size query only (no buffer).
    let renames = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Control\Session Manager"),
            w!("PendingFileRenameOperations"),
            RRF_RT_ANY,
            None,
            None,
            Some(&raw mut size),
        )
    };
    let renames = match renames.0 {
        0 => Some(size > 4),
        2 => Some(false),
        _ => None,
    };
    match (cbs, wu, renames) {
        (Some(true), _, _) | (_, Some(true), _) | (_, _, Some(true)) => Some(true),
        (Some(false), Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

fn power() -> Option<Power> {
    let mut s = SYSTEM_POWER_STATUS::default();
    // SAFETY: `s` is a valid, writable struct.
    unsafe { GetSystemPowerStatus(&raw mut s) }.ok()?;
    let on_ac = match s.ACLineStatus {
        0 => false,
        1 => true,
        _ => return None,
    };
    let has_battery = s.BatteryFlag & 128 == 0 && s.BatteryFlag != 255;
    Some(Power {
        on_ac,
        battery_percent: (has_battery && s.BatteryLifePercent <= 100)
            .then_some(s.BatteryLifePercent),
    })
}

/// `C:` for the drive Windows is on (from the system, not the environment).
fn system_drive() -> Option<String> {
    let mut buf = [0u16; 260];
    // SAFETY: the buffer is writable for its whole length.
    let n = unsafe { GetWindowsDirectoryW(Some(&mut buf)) } as usize;
    let dir = String::from_utf16(buf.get(..n)?).ok()?;
    let b = dir.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':').then(|| dir[..2].to_owned())
}

fn free_bytes(drive: &str) -> Option<u64> {
    let mut free = 0u64;
    // SAFETY: `free` is writable; the path is NUL-terminated.
    unsafe {
        GetDiskFreeSpaceExW(
            &HSTRING::from(format!("{drive}\\")),
            Some(&raw mut free),
            None,
            None,
        )
    }
    .ok()?;
    Some(free)
}

fn metered() -> Option<bool> {
    let profile = NetworkInformation::GetInternetConnectionProfile().ok()?;
    let cost = profile.GetConnectionCost().ok()?.NetworkCostType().ok()?;
    match cost {
        NetworkCostType::Unrestricted => Some(false),
        NetworkCostType::Fixed | NetworkCostType::Variable => Some(true),
        _ => None,
    }
}

fn remote_session() -> bool {
    // SAFETY: plain query.
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

fn wu_disabled() -> Option<bool> {
    // SAFETY: handles are closed below; the config buffer is as large as we say
    // and aligned for QUERY_SERVICE_CONFIGW (u64 storage).
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT).ok()?;
        let svc = OpenServiceW(scm, w!("wuauserv"), SERVICE_QUERY_CONFIG);
        let result = svc.as_ref().ok().and_then(|&svc| {
            let mut need = 0u32;
            let _ = QueryServiceConfigW(svc, None, 0, &raw mut need);
            let need_usize = need as usize;
            if need_usize < size_of::<QUERY_SERVICE_CONFIGW>() || need_usize > 65_536 {
                return None;
            }
            let mut buf = vec![0u64; need_usize.div_ceil(8)];
            let cfg = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            QueryServiceConfigW(svc, Some(cfg), need, &raw mut need).ok()?;
            Some((*cfg).dwStartType == SERVICE_DISABLED)
        });
        if let Ok(svc) = svc {
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
        result
    }
}

/// `Win32_EncryptableVolume.ProtectionStatus` for `drive` (needs admin;
/// `None` otherwise). 0 = off, 1 = on, 2 = unknown.
fn bitlocker_on(drive: &str) -> Option<bool> {
    // SAFETY: COM is initialized on this thread by `gather`; interfaces are
    // used only here; the VARIANT is cleared.
    unsafe {
        let locator: IWbemLocator =
            CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER).ok()?;
        let services = locator
            .ConnectServer(
                &BSTR::from(r"ROOT\CIMV2\Security\MicrosoftVolumeEncryption"),
                &BSTR::new(),
                &BSTR::new(),
                &BSTR::new(),
                0,
                &BSTR::new(),
                None,
            )
            .ok()?;
        CoSetProxyBlanket(
            &services,
            10,
            0,
            None,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
        .ok()?;
        let rows = services
            .ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(format!(
                    "SELECT ProtectionStatus FROM Win32_EncryptableVolume WHERE DriveLetter = '{drive}'"
                )),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
            .ok()?;
        let mut row: [Option<IWbemClassObject>; 1] = [None];
        let mut n = 0u32;
        rows.Next(WBEM_INFINITE, &mut row, &raw mut n).ok().ok()?;
        let obj = row[0].take().filter(|_| n == 1)?;
        let mut v = VARIANT::default();
        obj.Get(w!("ProtectionStatus"), 0, &raw mut v, None, None)
            .ok()?;
        let status = VariantToUInt32(&raw const v);
        let _ = VariantClear(&raw mut v);
        match status.ok()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}
