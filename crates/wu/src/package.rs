//! Driver packages the helper downloaded and extracted itself (Microsoft
//! Update Catalog, NVIDIA, driver packs): signature checks and installs
//! (Windows only; public wrappers in [`crate::helper`]).
//!
//! # Signature ([`verify_signature`])
//!
//! `WinVerifyTrust` with the **driver** policy (`DRIVER_ACTION_VERIFY`) on
//! the package's own `.cat` *for every member*: the INF and every file its
//! `[SourceDisksFiles]` name. For each file we hash it the way the catalog
//! does (`CryptCATAdminCalcHashFromFileHandle2`, SHA-256 first, then SHA-1
//! for older catalogs) and ask WinVerifyTrust to check that the hash is a
//! member of that catalog *and* that the catalog carries a valid Microsoft
//! driver signature for this Windows version (`DRIVER_VER_INFO` with the
//! running OS version and build). The signer class is then computed from
//! the signer certificate Windows returns (its EKUs: WHQL, attestation, or
//! Windows component), never taken from the candidate.
//!
//! Revocation is checked for the whole chain except the root. Offline (or
//! with the CRL server down) Windows cannot tell, and the check repeats
//! without revocation, like PnP's own install-time check; a revoked
//! certificate fails.
//!
//! # Install ([`install_on_device`], [`install_extension`])
//!
//! - **Function driver for one device** (the device Detent listed):
//!   `SetupCopyOEMInfW` stages the package into the driver store (Windows
//!   validates the signature again and assigns `oemNN.inf`), then the
//!   published INF's driver node for *that* device is built
//!   (`DI_ENUMSINGLEINF`) and installed with `DiInstallDevice`. We do not use
//!   `UpdateDriverForPlugAndPlayDevicesW`: it updates *every* device with the
//!   hardware id (including identical devices the user skipped) and silently
//!   does nothing when Windows ranks the current driver higher.
//! - **Extension INF** (`Class=Extension`): `DiInstallDriverW` adds the
//!   package to the store and lets PnP apply it to the devices it matches.
//!   An extension is never selected as a device's driver node, so
//!   `DiInstallDevice` cannot apply it; extensions are additive and only
//!   apply where their hardware ids match (the helper has checked the
//!   device is one of them).
//!
//! Undo: a function driver goes back with `DiRollbackDriver`
//! (`privileged::rollback_driver`); an extension is removed with
//! [`uninstall_package`] (`DiUninstallDriverW` on its published INF), after
//! which PnP re-evaluates the device without it.

use std::{
    collections::HashSet,
    io::{Seek, SeekFrom},
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
};

use detent_core::{
    device::SignerClass,
    ids::DeviceInstanceId,
    source::{Failure, FailureKind},
};
use windows::{
    Win32::{
        Devices::DeviceAndDriverInstallation::{
            DI_ENUMSINGLEINF, DI_QUIETINSTALL, DIIDFLAG_NOFINISHINSTALLUI, DIINSTALLDRIVER_FLAGS,
            DIUNINSTALLDRIVER_FLAGS, DiInstallDevice, DiInstallDriverW, DiUninstallDriverW,
            SP_COPY_STYLE, SP_DEVINSTALL_PARAMS_W, SP_DRVINFO_DATA_V2_W, SPDIT_COMPATDRIVER,
            SPOST_PATH, SetupCopyOEMInfW, SetupDiBuildDriverInfoList,
            SetupDiGetDeviceInstallParamsW, SetupDiGetSelectedDriverW, SetupDiSelectBestCompatDrv,
            SetupDiSetDeviceInstallParamsW, SetupGetInfDriverStoreLocationW, SetupUninstallOEMInfW,
        },
        Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE},
        Security::{
            Cryptography::{
                CERT_CONTEXT, CERT_NAME_ATTR_TYPE, CTL_USAGE,
                Catalog::{
                    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
                    CryptCATAdminReleaseContext,
                },
                CertFreeCertificateContext, CertGetEnhancedKeyUsage, CertGetNameStringW,
                szOID_COMMON_NAME, szOID_ORGANIZATION_NAME,
            },
            WinTrust::{
                DRIVER_ACTION_VERIFY, DRIVER_VER_INFO, DRIVER_VER_MAJORMINOR,
                WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
                WINTRUST_DATA_0, WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_FILE_INFO,
                WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
                WTD_REVOKE_NONE, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE,
                WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvSignerFromChain,
                WTHelperProvDataFromStateData, WinVerifyTrust,
            },
        },
    },
    core::{BOOL, HSTRING, PCSTR, PCWSTR},
};

use crate::{com::failure, inventory::DevInfoSet};

fn verification(msg: impl Into<String>) -> Failure {
    Failure::new(FailureKind::Verification, msg, false)
}

/// Running OS major/minor/build, read from
/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`. Unlike
/// `GetVersionExW` this does not depend on the executable's manifest: a
/// program without one is told 6.2 (Windows 8), and `WinVerifyTrust` then
/// rejects every Windows 10 driver catalog as "wrong OS" (0x47F).
fn os_version() -> (u32, u32, u32) {
    use windows::{
        Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW},
        core::w,
    };
    let key = w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let dword = |name: PCWSTR| {
        let mut v = 0u32;
        let mut len = 4u32;
        // SAFETY: `v` is a 4-byte buffer and `len` its size.
        let r = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key,
                name,
                RRF_RT_REG_DWORD,
                None,
                Some((&raw mut v).cast()),
                Some(&raw mut len),
            )
        };
        r.is_ok().then_some(v)
    };
    let major = dword(w!("CurrentMajorVersionNumber")).unwrap_or(10);
    let minor = dword(w!("CurrentMinorVersionNumber")).unwrap_or(0);
    let build = crate::system::windows_build().unwrap_or(0);
    (major, minor, build)
}

/// An open `CryptCATAdmin` context for one hash algorithm.
struct CatAdmin(isize);

impl Drop for CatAdmin {
    fn drop(&mut self) {
        // SAFETY: acquired by CryptCATAdminAcquireContext2, released once.
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

impl CatAdmin {
    fn new(alg: &str) -> Result<Self, Failure> {
        let mut h = 0isize;
        let alg = HSTRING::from(alg);
        let subsystem = DRIVER_ACTION_VERIFY;
        // SAFETY: valid out-pointer and GUID; the algorithm name outlives the call.
        unsafe {
            CryptCATAdminAcquireContext2(&raw mut h, Some(&raw const subsystem), &alg, None, None)
        }
        .map_err(failure("preparing the signature check"))?;
        Ok(Self(h))
    }

    fn hash(&self, file: &mut std::fs::File) -> Result<Vec<u8>, Failure> {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| verification(format!("could not rewind package file for hashing: {e}")))?;
        let handle = HANDLE(file.as_raw_handle());
        let mut len = 0u32;
        // SAFETY: size query on an open file handle.
        let _ = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(self.0, handle, &raw mut len, None, None)
        };
        if len == 0 || len > 64 {
            return Err(verification("could not hash a package file"));
        }
        let mut buf = vec![0u8; len as usize];
        // SAFETY: the buffer has the size Windows asked for.
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                self.0,
                handle,
                &raw mut len,
                Some(buf.as_mut_ptr()),
                None,
            )
        }
        .map_err(failure("hashing a package file"))?;
        buf.truncate(len as usize);
        Ok(buf)
    }
}

fn hex_upper(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02X}");
            s
        })
}

/// The EKU OIDs of a certificate.
fn ekus(cert: *const CERT_CONTEXT) -> Vec<String> {
    let mut len = 0u32;
    // SAFETY: size query; `cert` comes from WinVerifyTrust and is live.
    if unsafe { CertGetEnhancedKeyUsage(cert, 0, None, &raw mut len) }.is_err()
        || len == 0
        || len > 64 * 1024
    {
        return Vec::new();
    }
    // Aligned buffer for a CTL_USAGE followed by its OID pointers/strings.
    let words = (len as usize).div_ceil(size_of::<usize>());
    let mut buf = vec![0usize; words];
    let usage = buf.as_mut_ptr().cast::<CTL_USAGE>();
    // SAFETY: the buffer holds `len` bytes, suitably aligned.
    if unsafe { CertGetEnhancedKeyUsage(cert, 0, Some(usage), &raw mut len) }.is_err() {
        return Vec::new();
    }
    let len = len as usize;
    if len < size_of::<CTL_USAGE>() || len > words * size_of::<usize>() {
        return Vec::new();
    }
    // SAFETY: Windows filled a CTL_USAGE (the buffer is at least that big)
    // whose pointers point into `buf`.
    let usage = unsafe { &*usage };
    // No more entries than the pointer array after the header could hold.
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + len;
    let arr_start = usage.rgpszUsageIdentifier as usize;
    if usage.rgpszUsageIdentifier.is_null() || arr_start < buf_start || arr_start > buf_end {
        return Vec::new();
    }
    let room = (buf_end - arr_start) / size_of::<usize>();
    let count = (usage.cUsageIdentifier as usize).min(room);
    if count == 0 {
        return Vec::new();
    }
    (0..count)
        .filter_map(|i| {
            // SAFETY: `i` < count, within `buf_start..buf_end`.
            let p = unsafe { *usage.rgpszUsageIdentifier.add(i) };
            if p.is_null() {
                return None;
            }
            // SAFETY: a NUL-terminated ANSI OID inside `buf`.
            unsafe { p.to_string() }.ok()
        })
        .collect()
}

/// `WinVerifyTrust` results that only mean "revocation unknown": no network,
/// or the CRL server did not answer (`CERT_E_REVOCATION_FAILURE`,
/// `CRYPT_E_REVOCATION_OFFLINE`, `CRYPT_E_NO_REVOCATION_CHECK`).
const REVOCATION_UNKNOWN: [u32; 3] = [0x800B_010E, 0x8009_2013, 0x8009_2012];
/// A certificate on the chain is revoked (`CRYPT_E_REVOKED`, `CERT_E_REVOKED`).
const REVOKED: [u32; 2] = [0x8009_2010, 0x800B_010C];

fn hresult(status: i32) -> u32 {
    u32::from_ne_bytes(status.to_ne_bytes())
}

/// `WinVerifyTrust` results that mean the hash was not found in the catalog
/// (`TRUST_E_NOSIGNATURE`, `CRYPT_E_NOT_FOUND`, `TRUST_E_SUBJECT_FORM_UNKNOWN`):
/// only these warrant trying the fallback hash algorithm (`SHA1`).
const NOT_A_MEMBER: [u32; 3] = [0x800B_0100, 0x8009_2004, 0x800B_0003];

/// `TRUST_E_NO_SIGNER_CERT`: what the SHA256 lookup answers for an older
/// SHA1-only catalog (STLink, Arduino packages). The SHA1 check then gives
/// the real verdict (e.g. 0x800B0109, not signed by Microsoft for drivers).
const NO_SIGNER_CERT: u32 = 0x8009_6002;

/// Whether a failed check with one hash algorithm is worth repeating with
/// the next: the hash was not in the catalog, or the catalog may be signed
/// for the other algorithm only.
fn try_next_hash(code: u32) -> bool {
    NOT_A_MEMBER.contains(&code) || code == NO_SIGNER_CERT
}

/// The error to report after trying `next` following `last` (0: none yet):
/// a later "not a member" never hides an earlier, more telling failure.
fn telling_error(last: u32, next: u32) -> u32 {
    if last != 0 && NOT_A_MEMBER.contains(&next) {
        last
    } else {
        next
    }
}

/// Checks that `member` hashes into `catalog` and that the catalog has a
/// valid Microsoft driver signature for this OS. Returns the signer class
/// from the signer certificate.
///
/// Revocation: checked for the whole chain except the root while `*online`
/// (Windows' own CRL cache and URL timeouts apply). When Windows cannot
/// tell (offline, CRL server down) the check is repeated without it, which
/// is what PnP's own install-time check does, and `*online` is cleared so
/// the package's other files do not wait on the network again. A revoked
/// certificate always fails.
fn verify_member(
    catalog: &Path,
    member: &Path,
    admins: &[CatAdmin],
    os: (u32, u32, u32),
    online: &mut bool,
) -> Result<SignerClass, Failure> {
    let mut file = std::fs::File::open(member)
        .map_err(|e| verification(format!("{} could not be read: {e}", member.display())))?;
    let name = member
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let cat = HSTRING::from(catalog.as_os_str());
    let path = HSTRING::from(member.as_os_str());
    let mut last = 0u32;
    for admin in admins {
        let mut hash = admin.hash(&mut file)?;
        let target = Member {
            catalog: &cat,
            path: &path,
            file: &file,
            admin,
        };
        let (mut status, mut signer) = target.trust(&mut hash, os, *online);
        if *online && REVOCATION_UNKNOWN.contains(&hresult(status)) {
            *online = false;
            (status, signer) = target.trust(&mut hash, os, false);
        }
        if status == 0 {
            return Ok(signer.unwrap_or(SignerClass::Unknown));
        }
        let code = hresult(status);
        if REVOKED.contains(&code) {
            return Err(verification(format!(
                "a certificate the package's signature relies on has been revoked (0x{code:08X})"
            )));
        }
        last = telling_error(last, code);
        // If the hash matched the catalog and the catalog signature itself
        // failed (e.g. untrusted root 0x800B0109 or wrong OS 0x47F), stop
        // now: the fallback hash algorithm can't change that verdict.
        if !try_next_hash(code) {
            break;
        }
    }
    let code = last;
    Err(verification(match code {
        0x800B_0100 | 0x8009_2004 | 0x800B_0003 => {
            format!("{name} is not covered by the package's signed catalog (0x{code:08X})")
        }
        0x800B_0109 => {
            format!("the package's catalog is not signed by Microsoft for drivers (0x{code:08X})")
        }
        // 0x47F (ERROR_APP_WRONG_OS): the catalog's OS attributes do not
        // cover this Windows build (e.g. a Windows 7/8-only package).
        0xE000_0244 | 0x800B_0101 | 0x0000_047F => {
            format!("the package's signature is not valid for this Windows version (0x{code:08X})")
        }
        _ => format!("{name}: the driver signature check failed (0x{code:08X})"),
    }))
}

/// One file to check against a catalog ([`verify_member`]).
struct Member<'a> {
    catalog: &'a HSTRING,
    path: &'a HSTRING,
    file: &'a std::fs::File,
    admin: &'a CatAdmin,
}

impl Member<'_> {
    /// One `WinVerifyTrust` call with the driver policy: the status, and
    /// the signer class when it succeeded.
    fn trust(
        &self,
        hash: &mut [u8],
        (major, minor, build): (u32, u32, u32),
        revocation: bool,
    ) -> (i32, Option<SignerClass>) {
        let tag = HSTRING::from(hex_upper(hash));
        let mut cat_info = WINTRUST_CATALOG_INFO {
            cbStruct: u32::try_from(size_of::<WINTRUST_CATALOG_INFO>()).unwrap_or(0),
            pcwszCatalogFilePath: PCWSTR(self.catalog.as_ptr()),
            pcwszMemberTag: PCWSTR(tag.as_ptr()),
            pcwszMemberFilePath: PCWSTR(self.path.as_ptr()),
            hMemberFile: HANDLE(self.file.as_raw_handle()),
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: u32::try_from(hash.len()).unwrap_or(0),
            hCatAdmin: self.admin.0,
            ..Default::default()
        };
        let mut ver = DRIVER_VER_INFO {
            cbStruct: u32::try_from(size_of::<DRIVER_VER_INFO>()).unwrap_or(0),
            dwPlatform: 2, // VER_PLATFORM_WIN32_NT
            // 2: the build range below is set too (0 if the build is unknown).
            dwVersion: if build == 0 { 0 } else { 2 },
            sOSVersionLow: DRIVER_VER_MAJORMINOR {
                dwMajor: major,
                dwMinor: minor,
            },
            sOSVersionHigh: DRIVER_VER_MAJORMINOR {
                dwMajor: major,
                dwMinor: minor,
            },
            dwBuildNumberLow: build,
            dwBuildNumberHigh: build,
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: u32::try_from(size_of::<WINTRUST_DATA>()).unwrap_or(0),
            pPolicyCallbackData: (&raw mut ver).cast(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: if revocation {
                WTD_REVOKE_WHOLECHAIN
            } else {
                WTD_REVOKE_NONE
            },
            dwProvFlags: if revocation {
                WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
            } else {
                WINTRUST_DATA_PROVIDER_FLAGS(0)
            },
            dwUnionChoice: WTD_CHOICE_CATALOG,
            Anonymous: WINTRUST_DATA_0 {
                pCatalog: &raw mut cat_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..Default::default()
        };
        let mut action = DRIVER_ACTION_VERIFY;
        // No window: there is no interactive user to ask.
        let no_ui = HWND(INVALID_HANDLE_VALUE.0);
        // SAFETY: every pointer in `data` (catalog info, strings, hash,
        // version info) lives until after the CLOSE call below.
        let status = unsafe { WinVerifyTrust(no_ui, &raw mut action, (&raw mut data).cast()) };
        let signer = if status == 0 && !ver.pcSignerCertContext.is_null() {
            Some(crate::parse::signer_from_ekus(&ekus(
                ver.pcSignerCertContext,
            )))
        } else {
            None
        };
        if !ver.pcSignerCertContext.is_null() {
            // SAFETY: WinVerifyTrust handed us this reference.
            let _ = unsafe { CertFreeCertificateContext(Some(ver.pcSignerCertContext)) };
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: closes the state opened by the VERIFY call above.
        let _ = unsafe { WinVerifyTrust(no_ui, &raw mut action, (&raw mut data).cast()) };
        (status, signer)
    }
}

/// Verifies every member against `catalog` (see the module docs). All
/// members must pass, and they must all name the same signer class.
pub(crate) fn verify_signature(
    catalog: &Path,
    members: &[std::path::PathBuf],
) -> Result<SignerClass, Failure> {
    if members.is_empty() {
        return Err(verification("the package names no files to check"));
    }
    let admins = [CatAdmin::new("SHA256")?, CatAdmin::new("SHA1")?];
    let os = os_version();
    let mut online = true;
    let mut class: Option<SignerClass> = None;
    for m in members {
        let c = verify_member(catalog, m, &admins, os, &mut online)?;
        match class {
            None => class = Some(c),
            Some(prev) if prev == c => {}
            Some(_) => {
                return Err(verification(
                    "the package's files carry different signatures",
                ));
            }
        }
    }
    Ok(class.unwrap_or(SignerClass::Unknown))
}

fn cert_attr(cert: *const CERT_CONTEXT, oid: PCSTR) -> String {
    let mut buf = [0u16; 512];
    // SAFETY: `cert` is a live CERT_CONTEXT owned by the open WinVerifyTrust
    // state; `oid` is a static NUL-terminated OID; `buf` length is passed via
    // the slice.
    let n = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_ATTR_TYPE,
            0,
            Some(oid.as_ptr().cast()),
            Some(&mut buf),
        )
    } as usize;
    String::from_utf16_lossy(&buf[..n.saturating_sub(1).min(buf.len())])
}

/// Verifies the embedded Authenticode signature of `path` with Windows'
/// `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`, whole-chain
/// revocation check, no UI) and returns the leaf certificate's identity.
pub(crate) fn verify_exe_signer(path: &Path) -> Result<crate::helper::ExeSigner, String> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: u32::try_from(size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: u32::try_from(size_of::<WINTRUST_DATA>()).unwrap_or(0),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &raw mut file,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let no_ui = HWND(INVALID_HANDLE_VALUE.0);
    // SAFETY: `data`, `file` and `wide` are initialized and live across both
    // VERIFY and CLOSE calls. INVALID_HANDLE_VALUE means no UI.
    let status = unsafe { WinVerifyTrust(no_ui, &raw mut action, (&raw mut data).cast()) };
    let result = if status == 0 {
        read_exe_signer(data.hWVTStateData)
    } else {
        let code = hresult(status);
        if REVOKED.contains(&code) {
            Err(format!(
                "signing certificate has been revoked (0x{code:08X})"
            ))
        } else {
            Err(format!(
                "not trusted by Windows (WinVerifyTrust 0x{code:08X})"
            ))
        }
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: closes the WinVerifyTrust state opened above.
    let _ = unsafe { WinVerifyTrust(no_ui, &raw mut action, (&raw mut data).cast()) };
    result
}

fn read_exe_signer(state: HANDLE) -> Result<crate::helper::ExeSigner, String> {
    // SAFETY: `state` is the hWVTStateData of an open, successful VERIFY call;
    // every pointer returned by WTHelper* is checked for null before reading
    // and only accessed before WTD_STATEACTION_CLOSE runs.
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return Err("no provider data".into());
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
            return Err("no signer certificate chain".into());
        }
        let chain = std::slice::from_raw_parts((*sgnr).pasCertChain, (*sgnr).csCertChain as usize);
        let leaf = chain[0].pCert;
        if leaf.is_null() {
            return Err("no signer certificate".into());
        }
        let issuer_cn = chain
            .get(1)
            .filter(|c| !c.pCert.is_null())
            .map(|c| cert_attr(c.pCert, szOID_COMMON_NAME))
            .unwrap_or_default();
        Ok(crate::helper::ExeSigner {
            subject_cn: cert_attr(leaf, szOID_COMMON_NAME),
            subject_o: cert_attr(leaf, szOID_ORGANIZATION_NAME),
            issuer_cn,
        })
    }
}

/// Every `oemNN.inf` currently in `%windir%\INF` (lower case), or `None` if
/// the folder could not be read. Used so [`install_on_device`] only removes a
/// package on failure when `SetupCopyOEMInfW` actually created it.
fn existing_oem_infs() -> Option<HashSet<String>> {
    let dir = crate::inventory::windows_inf_dir()?;
    let mut set = HashSet::new();
    for entry in std::fs::read_dir(&dir).ok()? {
        let name = entry
            .ok()?
            .file_name()
            .to_string_lossy()
            .to_ascii_lowercase();
        if crate::inf::is_published_inf(&name) {
            set.insert(name);
        }
    }
    Some(set)
}

/// Stages `inf` into the driver store. Returns the published INF's full
/// path (`C:\Windows\INF\oemNN.inf`).
fn stage(inf: &Path) -> Result<String, Failure> {
    let src = HSTRING::from(inf.as_os_str());
    let mut dest = [0u16; 520];
    let mut needed = 0u32;
    // SAFETY: `src` and `dest` outlive the call; no media location.
    unsafe {
        SetupCopyOEMInfW(
            &src,
            PCWSTR::null(),
            SPOST_PATH,
            SP_COPY_STYLE(0),
            Some(&mut dest),
            Some(&raw mut needed),
            None,
        )
    }
    .map_err(failure("adding the driver to Windows' driver store"))?;
    let n = dest.iter().position(|&c| c == 0).unwrap_or(dest.len());
    Ok(String::from_utf16_lossy(&dest[..n]))
}

/// Installs the function driver in `inf` on exactly `device` (see the
/// module docs). Returns whether Windows asked for a restart and the
/// published INF name.
pub(crate) fn install_on_device(
    inf: &Path,
    device: &DeviceInstanceId,
) -> Result<(bool, String), Failure> {
    // The device first: a device that is gone must not leave a package in
    // the driver store.
    let set = DevInfoSet::empty()?;
    let mut data = set
        .open(device)?
        .ok_or_else(|| Failure::new(FailureKind::Policy, "the device is not present", false))?;
    let before = existing_oem_infs();
    let published = stage(inf)?;
    let name = Path::new(&published)
        .file_name()
        .map_or(published.clone(), |n| n.to_string_lossy().into_owned())
        .to_ascii_lowercase();
    match install_staged_on_device(&set, &mut data, &published) {
        Ok(reboot) => Ok((reboot, name)),
        Err(e) => {
            // Only remove the package if this call created it, and without
            // SUOI_FORCEDELETE so Windows refuses if anything uses it.
            if before.as_ref().is_some_and(|s| !s.contains(&name))
                && crate::inf::is_published_inf(&name)
            {
                let wide = HSTRING::from(&name);
                // SAFETY: `wide` is a plain `oemNN.inf` filename; flags = 0
                // never forces removal of an in-use package.
                let _ = unsafe { SetupUninstallOEMInfW(&wide, 0, None) };
            }
            Err(e)
        }
    }
}

fn install_staged_on_device(
    set: &DevInfoSet,
    data: &mut windows::Win32::Devices::DeviceAndDriverInstallation::SP_DEVINFO_DATA,
    published: &str,
) -> Result<bool, Failure> {
    let f = failure("choosing the new driver for the device");
    let mut params = SP_DEVINSTALL_PARAMS_W {
        cbSize: u32::try_from(size_of::<SP_DEVINSTALL_PARAMS_W>()).unwrap_or(0),
        ..Default::default()
    };
    // SAFETY: valid set and element; `params` has cbSize.
    unsafe { SetupDiGetDeviceInstallParamsW(set.0, Some(&raw const *data), &raw mut params) }
        .map_err(&f)?;
    let wide: Vec<u16> = published.encode_utf16().collect();
    if wide.len() >= params.DriverPath.len() {
        return Err(Failure::new(
            FailureKind::Install,
            "driver path too long",
            false,
        ));
    }
    params.DriverPath = [0; 260];
    params.DriverPath[..wide.len()].copy_from_slice(&wide);
    params.Flags |= DI_ENUMSINGLEINF | DI_QUIETINSTALL;
    // SAFETY: as above.
    unsafe { SetupDiSetDeviceInstallParamsW(set.0, Some(&raw const *data), &raw const params) }
        .map_err(&f)?;
    // SAFETY: builds the driver list from that one INF for this device.
    unsafe { SetupDiBuildDriverInfoList(set.0, Some(&raw mut *data), SPDIT_COMPATDRIVER) }
        .map_err(&f)?;
    // SAFETY: picks the best node from the list just built.
    unsafe { SetupDiSelectBestCompatDrv(set.0, Some(&raw mut *data)) }.map_err(|_| {
        Failure::new(
            FailureKind::Install,
            "the new driver does not match this device",
            false,
        )
    })?;
    let mut drv = SP_DRVINFO_DATA_V2_W {
        cbSize: u32::try_from(size_of::<SP_DRVINFO_DATA_V2_W>()).unwrap_or(0),
        ..Default::default()
    };
    // SAFETY: a driver was selected above; `drv` has cbSize.
    unsafe { SetupDiGetSelectedDriverW(set.0, Some(&raw const *data), &raw mut drv) }
        .map_err(&f)?;
    let mut reboot = BOOL(0);
    // SAFETY: valid set, element and driver node; no window; quiet.
    unsafe {
        DiInstallDevice(
            None,
            set.0,
            &raw const *data,
            Some(&raw const drv),
            DIIDFLAG_NOFINISHINSTALLUI,
            Some(&raw mut reboot),
        )
    }
    .map_err(failure("installing the driver"))?;
    Ok(reboot.as_bool())
}

/// Adds the extension INF to the store and lets PnP apply it. Returns
/// whether Windows asked for a restart.
pub(crate) fn install_extension(inf: &Path) -> Result<bool, Failure> {
    let path = HSTRING::from(inf.as_os_str());
    let mut reboot = BOOL(0);
    // SAFETY: the path outlives the call; no window.
    unsafe { DiInstallDriverW(None, &path, DIINSTALLDRIVER_FLAGS(0), Some(&raw mut reboot)) }
        .map_err(failure("installing the extension driver"))?;
    Ok(reboot.as_bool())
}

/// Removes a published package (`oemNN.inf`) from the devices using it and
/// from the driver store.
pub(crate) fn uninstall_package(published: &str) -> Result<bool, Failure> {
    if !crate::inf::is_published_inf(published) {
        return Err(Failure::new(
            FailureKind::Policy,
            "only third-party (oemNN.inf) packages can be removed",
            false,
        ));
    }
    let mut buf = [0u16; 512];
    // SAFETY: the buffer is live; its length is passed by the wrapper.
    let n = unsafe {
        windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW(Some(&mut buf))
    } as usize;
    if n == 0 || n >= buf.len() {
        return Err(Failure::new(FailureKind::Other, "no Windows folder", false));
    }
    let full = format!("{}\\INF\\{published}", String::from_utf16_lossy(&buf[..n]));
    let path = HSTRING::from(full);
    let mut reboot = BOOL(0);
    // SAFETY: as above.
    unsafe {
        DiUninstallDriverW(
            None,
            &path,
            DIUNINSTALLDRIVER_FLAGS(0),
            Some(&raw mut reboot),
        )
    }
    .map_err(failure("removing the driver package"))?;
    Ok(reboot.as_bool())
}

/// The driver store folder of a published package (`oemNN.inf`): the
/// folder under `System32\DriverStore\FileRepository` that holds the
/// package as it was installed, original INF name included.
pub(crate) fn driver_store_inf(published: &str) -> Result<std::path::PathBuf, Failure> {
    if !crate::inf::is_published_inf(published) {
        return Err(Failure::new(
            FailureKind::Policy,
            "only third-party (oemNN.inf) packages are in the driver store this way",
            false,
        ));
    }
    let name = HSTRING::from(published);
    let mut buf = vec![0u16; 1024];
    let mut needed = 0u32;
    // SAFETY: the name and buffer outlive the call; the wrapper passes the
    // buffer's length.
    unsafe {
        SetupGetInfDriverStoreLocationW(
            &name,
            None,
            PCWSTR::null(),
            &mut buf,
            Some(&raw mut needed),
        )
    }
    .map_err(failure("finding the package in the driver store"))?;
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(std::path::PathBuf::from(String::from_utf16_lossy(
        &buf[..n],
    )))
}

#[cfg(test)]
mod tests {
    use super::{NO_SIGNER_CERT, telling_error, try_next_hash};

    #[test]
    fn an_older_sha1_catalog_gets_its_sha1_verdict() {
        // SHA256 lookup: no signer cert; SHA1 check: untrusted root.
        assert!(try_next_hash(NO_SIGNER_CERT));
        let last = telling_error(0, NO_SIGNER_CERT);
        assert_eq!(telling_error(last, 0x800B_0109), 0x800B_0109);
        // SHA1 says only "not a member": the first failure stands.
        assert_eq!(telling_error(last, 0x800B_0100), NO_SIGNER_CERT);
        // A real catalog verdict ends the search.
        assert!(!try_next_hash(0x800B_0109));
        assert!(!try_next_hash(0x0000_047F));
        assert!(try_next_hash(0x800B_0100));
        assert_eq!(telling_error(0, 0x800B_0100), 0x800B_0100);
    }
}
