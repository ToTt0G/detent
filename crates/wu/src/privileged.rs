//! The Windows work only the elevated helper does (Windows only): install a
//! Windows Update driver by id, roll a device back, create a restore point,
//! hide an update. Public wrappers live in [`crate::helper`].
//!
//! Every function re-reads what it needs from Windows itself (WUA, SetupAPI);
//! the only inputs are validated ids.

use detent_core::{
    device::{Device, InstalledDriver},
    ids::{DeviceInstanceId, UpdateId},
    journal::{RestorePointStatus, RollbackMethod},
    source::{Failure, FailureKind, InstallOutcome, RollbackOutcome},
};
use windows::{
    Win32::{
        Devices::DeviceAndDriverInstallation::{DiRollbackDriver, ROLLBACK_FLAG_NO_UI},
        Foundation::{
            ERROR_DISK_FULL, ERROR_SERVICE_DISABLED, ERROR_SUCCESS, FreeLibrary, HMODULE,
            VARIANT_FALSE, VARIANT_TRUE,
        },
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, CoCreateInstance, CoSetProxyBlanket, CoTaskMemFree,
                EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
            },
            LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Restore::{
                APPLICATION_INSTALL, BEGIN_SYSTEM_CHANGE, DEVICE_DRIVER_INSTALL, END_SYSTEM_CHANGE,
                RESTOREPOINTINFOW, STATEMGRSTATUS,
            },
            UpdateAgent::IUpdateInstaller2,
            Variant::{VARIANT, VariantClear, VariantToStringAlloc},
            Wmi::{
                IWbemClassObject, IWbemLocator, WBEM_FLAG_FORWARD_ONLY,
                WBEM_FLAG_RETURN_IMMEDIATELY, WbemLocator,
            },
        },
    },
    core::{BOOL, BSTR, HRESULT, Interface, PCWSTR, s, w},
};

use crate::{
    com::failure,
    inventory::{self, DevInfoSet},
    parse::{candidates_for, device_from_raw, restore_point_description},
    wua::{self, collection, lookup_one, record, result_code, session},
};

fn policy(msg: &str) -> Failure {
    Failure::new(FailureKind::Policy, msg, false)
}

/// Reads one device as the inventory would. `None` if Windows doesn't know it.
pub(crate) fn read_device(id: &DeviceInstanceId) -> Result<Option<Device>, Failure> {
    Ok(inventory::read_one(id)?.and_then(|raw| device_from_raw(&raw).ok()))
}

fn bound_driver(id: &DeviceInstanceId) -> Result<Option<InstalledDriver>, Failure> {
    Ok(read_device(id)?.and_then(|d| d.installed))
}

/// Installs one Windows Update driver for `device`.
pub(crate) fn install_update(
    update: &UpdateId,
    revision: u32,
    device: &DeviceInstanceId,
) -> Result<InstallOutcome, Failure> {
    let what = "installing from Windows Update";
    let f = failure(what);
    let dev = read_device(device)?.ok_or_else(|| policy("the device is not present"))?;
    let session = session()?;
    let u = lookup_one(&session, &(update.clone(), revision))?;
    let rec = record(&u)?.ok_or_else(|| policy("this Windows Update entry is not a driver"))?;
    if candidates_for(&rec, std::slice::from_ref(&dev)).is_err() {
        return Err(policy("this update is not for this device"));
    }
    if !rec.eula_accepted {
        return Err(policy(
            "this update has a licence that must be accepted in Windows Update first",
        ));
    }
    if !rec.is_downloaded {
        return Err(Failure::new(
            FailureKind::Other,
            "the update is not downloaded yet",
            true,
        ));
    }
    let coll = collection(&[&u])?;
    // SAFETY: (whole block) valid interfaces created on this MTA thread.
    let (code, hresult, reboot) = unsafe {
        let installer = session.CreateUpdateInstaller().map_err(&f)?;
        installer.SetUpdates(&coll).map_err(&f)?;
        installer.SetAllowSourcePrompts(VARIANT_FALSE).map_err(&f)?;
        // No WUA UI: the helper's own window already asked the user.
        if let Ok(i2) = installer.cast::<IUpdateInstaller2>() {
            i2.SetForceQuiet(VARIANT_TRUE).map_err(&f)?;
        }
        let result = installer.Install().map_err(&f)?;
        let per_update = result.GetUpdateResult(0).map_err(&f)?;
        (
            per_update.ResultCode().map_err(&f)?,
            per_update.HResult().ok(),
            wua::is_true(result.RebootRequired().map_err(&f)?),
        )
    };
    result_code(what, code, hresult)?;
    Ok(InstallOutcome {
        reboot_required: reboot,
        bound_after: bound_driver(device)?,
    })
}

/// Rolls back `device` with `DiRollbackDriver` (Device Manager's "Roll Back
/// Driver"). Fails when Windows kept no previous driver; the helper's
/// snapshot fallback is separate.
pub(crate) fn rollback_driver(device: &DeviceInstanceId) -> Result<RollbackOutcome, Failure> {
    let set = DevInfoSet::empty()?;
    let data = set
        .open(device)?
        .ok_or_else(|| policy("the device is not known to Windows"))?;
    let mut reboot = BOOL(0);
    // SAFETY: valid set and element from `open`; no parent window; the
    // reboot flag outlives the call.
    unsafe {
        DiRollbackDriver(
            set.0,
            &data,
            None,
            ROLLBACK_FLAG_NO_UI,
            Some(&raw mut reboot),
        )
    }
    .map_err(|e| {
        let mut f = failure("rolling back the driver")(e);
        if f.kind == FailureKind::Install {
            f.message = format!(
                "Windows could not roll back the driver; it may have no previous driver ({})",
                f.message
                    .rsplit_once('(')
                    .map_or("", |(_, c)| c.trim_end_matches(')'))
            );
        }
        f
    })?;
    drop(set);
    Ok(RollbackOutcome {
        method: RollbackMethod::DiRollbackDriver,
        bound_after: bound_driver(device)?,
        reboot_required: reboot.as_bool(),
    })
}

/// Hides (or un-hides) one driver update in Windows Update (PLAN C4).
pub(crate) fn set_hidden(update: &UpdateId, revision: u32, hidden: bool) -> Result<(), Failure> {
    let session = session()?;
    let u = lookup_one(&session, &(update.clone(), revision))?;
    if record(&u)?.is_none() {
        return Err(policy("this Windows Update entry is not a driver"));
    }
    // SAFETY: valid interface on this thread.
    unsafe { u.SetIsHidden(if hidden { VARIANT_TRUE } else { VARIANT_FALSE }) }
        .map_err(failure("hiding the update"))
}

/// Dynamically loaded `SRSetRestorePointW` from `%SystemRoot%\System32\srclient.dll`.
/// Linking it at load time would prevent the helper from starting on Windows
/// Server SKUs where `srclient.dll` is absent.
struct SrClient {
    module: HMODULE,
    set_restore_point:
        unsafe extern "system" fn(*const RESTOREPOINTINFOW, *mut STATEMGRSTATUS) -> BOOL,
}

impl Drop for SrClient {
    fn drop(&mut self) {
        // SAFETY: `self.module` was loaded by LoadLibraryExW and is freed once.
        let _ = unsafe { FreeLibrary(self.module) };
    }
}

impl SrClient {
    fn load() -> Option<Self> {
        // SAFETY: loads only from System32 (never the application or current
        // directory); balanced by FreeLibrary on drop.
        let module =
            unsafe { LoadLibraryExW(w!("srclient.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
                .ok()?;
        // SAFETY: `module` is valid; the symbol name is a static C string.
        let Some(sym) = (unsafe { GetProcAddress(module, s!("SRSetRestorePointW")) }) else {
            // SAFETY: module loaded above, not wrapped in Self yet.
            let _ = unsafe { FreeLibrary(module) };
            return None;
        };
        // SAFETY: `SRSetRestorePointW` has the exact Win32 ABI signature
        // `BOOL WINAPI SRSetRestorePointW(PRESTOREPOINTINFOW, PSTATEMGRSTATUS)`.
        let set_restore_point = unsafe {
            std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                unsafe extern "system" fn(*const RESTOREPOINTINFOW, *mut STATEMGRSTATUS) -> BOOL,
            >(sym)
        };
        Some(Self {
            module,
            set_restore_point,
        })
    }

    fn call(&self, info: &RESTOREPOINTINFOW, status: &mut STATEMGRSTATUS) -> BOOL {
        // SAFETY: `self.module` is loaded for `&self`; both structs are live
        // and initialized.
        unsafe { (self.set_restore_point)(info, status) }
    }
}

/// Creates one System Restore point for a batch of driver installs, then
/// confirms through WMI that Windows really made it (Windows silently reuses
/// a point from the last 24 hours instead).
pub(crate) fn create_restore_point(description: &str) -> Result<RestorePointStatus, Failure> {
    let Some(sr) = SrClient::load() else {
        return Ok(RestorePointStatus::Skipped {
            reason: "System Restore is not available on this edition of Windows".into(),
        });
    };
    let desc = restore_point_description(description);
    let mut text = [0u16; 256];
    for (slot, unit) in text.iter_mut().zip(desc.encode_utf16()) {
        *slot = unit;
    }
    let mut info = RESTOREPOINTINFOW {
        dwEventType: BEGIN_SYSTEM_CHANGE,
        dwRestorePtType: DEVICE_DRIVER_INSTALL,
        llSequenceNumber: 0,
        szDescription: text,
    };
    // Windows reuses a point made in the last 24 hours (ours too, with the
    // same description): only a sequence number above every earlier one is
    // a new point. `None`: unknown (WMI unavailable).
    let newest_before = newest_restore_point_wmi().ok();
    let mut status = STATEMGRSTATUS::default();
    let ok = sr.call(&info, &mut status).as_bool();
    let code = status.nStatus;
    let sequence = status.llSequenceNumber;
    if !ok || code != ERROR_SUCCESS {
        return Ok(match code {
            ERROR_SERVICE_DISABLED => RestorePointStatus::Skipped {
                reason: "System Protection is turned off".into(),
            },
            ERROR_DISK_FULL => RestorePointStatus::Failed {
                reason: "not enough disk space for a restore point".into(),
            },
            c => RestorePointStatus::Failed {
                reason: format!("System Restore error {}", c.0),
            },
        });
    }
    // Close the change; the snapshot was taken at BEGIN.
    info.dwEventType = END_SYSTEM_CHANGE;
    info.dwRestorePtType = APPLICATION_INSTALL;
    info.llSequenceNumber = sequence;
    let mut end_status = STATEMGRSTATUS::default();
    let _ = sr.call(&info, &mut end_status);

    let Ok(seq) = u32::try_from(sequence) else {
        return Ok(RestorePointStatus::Failed {
            reason: format!("System Restore returned an invalid sequence number {sequence}"),
        });
    };
    Ok(crate::parse::judge_restore_point(
        seq,
        newest_before,
        restore_point_description_wmi(seq).ok(),
        &desc,
    ))
}

/// The description of restore point `seq` from WMI (`root\default:SystemRestore`).
fn restore_point_description_wmi(seq: u32) -> Result<Option<String>, Failure> {
    Ok(system_restore_column(
        &format!("SELECT Description FROM SystemRestore WHERE SequenceNumber = {seq}"),
        w!("Description"),
    )?
    .into_iter()
    .next())
}

/// The highest restore-point sequence number now (`None`: there is none).
fn newest_restore_point_wmi() -> Result<Option<u32>, Failure> {
    Ok(system_restore_column(
        "SELECT SequenceNumber FROM SystemRestore",
        w!("SequenceNumber"),
    )?
    .iter()
    .filter_map(|s| s.trim().parse::<u32>().ok())
    .max())
}

/// One column of every row a WQL query on `root\default` returns, as text.
fn system_restore_column(query: &str, column: PCWSTR) -> Result<Vec<String>, Failure> {
    let f = failure("checking the restore point");
    // SAFETY: (whole block) COM is initialized on this thread; every
    // interface is used on it; VARIANT and CoTaskMem strings are freed below.
    unsafe {
        let locator: IWbemLocator =
            CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER).map_err(&f)?;
        let services = locator
            .ConnectServer(
                &BSTR::from(r"ROOT\DEFAULT"),
                &BSTR::new(),
                &BSTR::new(),
                &BSTR::new(),
                0,
                &BSTR::new(),
                None,
            )
            .map_err(&f)?;
        CoSetProxyBlanket(
            &services,
            10, // RPC_C_AUTHN_WINNT
            0,  // RPC_C_AUTHZ_NONE
            None,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
        .map_err(&f)?;
        let rows = services
            .ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(query),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
            .map_err(&f)?;
        let mut out = Vec::new();
        // System Restore keeps a few dozen points at most; the cap only
        // bounds a misbehaving provider, and a finite timeout stops a wedged
        // WMI service from hanging the helper forever.
        const WMI_ROW_TIMEOUT_MS: i32 = 15_000;
        const WBEM_S_TIMEDOUT: HRESULT = HRESULT(0x0004_0004);
        for _ in 0..4096 {
            let mut row: [Option<IWbemClassObject>; 1] = [None];
            let mut n = 0u32;
            let hr = rows.Next(WMI_ROW_TIMEOUT_MS, &mut row, &raw mut n);
            hr.ok().map_err(&f)?;
            if hr == WBEM_S_TIMEDOUT {
                return Err(Failure::new(
                    FailureKind::ServiceUnavailable,
                    "checking the restore point: WMI timed out",
                    true,
                ));
            }
            let Some(obj) = row[0].take().filter(|_| n == 1) else {
                break;
            };
            let mut v = VARIANT::default();
            obj.Get(column, 0, &raw mut v, None, None).map_err(&f)?;
            let text = VariantToStringAlloc(&raw const v);
            let _ = VariantClear(&raw mut v);
            let p = text.map_err(&f)?;
            out.push(p.to_string().unwrap_or_default());
            CoTaskMemFree(Some(p.0.cast_const().cast()));
        }
        Ok(out)
    }
}
