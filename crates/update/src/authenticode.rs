//! Authenticode: is this file signed, is the signature trusted by Windows,
//! and is the signer **our** publisher? (REVIEW C5, THREAT_MODEL T4/T5.)
//!
//! The pin is an identity (subject CN, optional O, issuing CA name prefix),
//! not a certificate, because Artifact Signing certificates rotate every few
//! days. A list of leaf thumbprints can pin long-lived certificates too.
//!
//! ## The trust rule for an update (the only place it is decided)
//!
//! An update is installed only when **all** of these hold, in the app's
//! pre-check and again in the elevated helper:
//!
//! 1. the release feed carries a valid minisign signature from a key compiled
//!    into this binary ([`crate::feed::verify_feed`]; no key compiled in means
//!    [`crate::UpdateError::NoFeedKey`]: nothing installs, the app only
//!    offers the release page);
//! 2. the package matches the size and SHA-256 in that signed feed;
//! 3. **if this build pins a publisher** (`trust.rs`), every executable in
//!    the package carries a valid Authenticode signature from it.
//!
//! While no publisher is pinned (no code-signing certificate exists yet),
//! step 3 is not required: [`PublisherPolicy::requires_authenticode`] is
//! false and [`PublisherPolicy::check`] accepts the file. The feed key alone
//! then decides what the helper runs as administrator (THREAT_MODEL T5).
//! Pinning a publisher makes Authenticode mandatory again, with no other
//! change.

use crate::{
    UpdateError,
    trust::{PublisherIdentity, RELEASE_PUBLISHERS, RELEASE_THUMBPRINTS_SHA256},
};

/// Who signed a file, as read from the verified signature.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signer {
    pub subject_cn: String,
    pub subject_o: String,
    pub issuer_cn: String,
    /// SHA-256 of the leaf certificate (lowercase hex).
    pub thumbprint_sha256: String,
}

/// Which publishers to accept.
#[derive(Debug, Clone)]
pub struct PublisherPolicy {
    pub identities: Vec<PublisherIdentity>,
    pub thumbprints_sha256: Vec<String>,
    /// Dev builds only: accept unsigned files (minisign over the feed is
    /// still required). Always `false` in release builds.
    pub(crate) skip: bool,
}

impl PublisherPolicy {
    /// The compiled-in release pins (`trust.rs`).
    pub fn release() -> Self {
        PublisherPolicy {
            identities: RELEASE_PUBLISHERS.to_vec(),
            thumbprints_sha256: RELEASE_THUMBPRINTS_SHA256
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            skip: false,
        }
    }

    /// A policy that accepts exactly these identities and thumbprints
    /// (tests and tools; the app uses [`PublisherPolicy::for_this_build`]).
    pub fn pinned(identities: Vec<PublisherIdentity>, thumbprints_sha256: Vec<String>) -> Self {
        PublisherPolicy {
            identities,
            thumbprints_sha256,
            skip: false,
        }
    }

    /// What this build uses. Release builds: [`PublisherPolicy::release`],
    /// nothing else. Debug builds additionally honour, for testing:
    /// - `DETENT_DEV_SKIP_AUTHENTICODE=1`: accept unsigned packages;
    /// - `DETENT_DEV_PUBLISHER=<subject CN>|<issuer CN prefix>`: pin another
    ///   publisher (e.g. `Microsoft Corporation|Microsoft Code Signing PCA`).
    pub fn for_this_build() -> Self {
        #[allow(unused_mut, reason = "debug builds may change it")]
        let mut p = Self::release();
        #[cfg(debug_assertions)]
        {
            if std::env::var("DETENT_DEV_SKIP_AUTHENTICODE").as_deref() == Ok("1") {
                p.skip = true;
            }
            if let Ok(v) = std::env::var("DETENT_DEV_PUBLISHER")
                && let Some((cn, issuer)) = v.split_once('|')
            {
                p.identities.push(PublisherIdentity {
                    subject_cn: Box::leak(cn.to_owned().into_boxed_str()),
                    subject_o: None,
                    issuer_cn_prefix: Box::leak(issuer.to_owned().into_boxed_str()),
                });
            }
        }
        p
    }

    /// Whether this policy skips the check (only possible in debug builds).
    pub fn skips(&self) -> bool {
        self.skip
    }

    /// Must every executable of an update carry our Authenticode signature?
    /// Yes as soon as a publisher identity or thumbprint is pinned; no while
    /// none is (the feed signature and the signed hash then decide alone, see
    /// the module docs), and never with the debug-only skip.
    pub fn requires_authenticode(&self) -> bool {
        !self.skip && !(self.identities.is_empty() && self.thumbprints_sha256.is_empty())
    }

    /// Does `signer` match a pinned identity or thumbprint?
    pub fn matches(&self, s: &Signer) -> bool {
        let by_identity = self.identities.iter().any(|id| {
            !id.subject_cn.is_empty()
                && s.subject_cn == id.subject_cn
                && id.subject_o.is_none_or(|o| s.subject_o == o)
                && !id.issuer_cn_prefix.is_empty()
                && s.issuer_cn.starts_with(id.issuer_cn_prefix)
        });
        let by_thumb = !s.thumbprint_sha256.is_empty()
            && self
                .thumbprints_sha256
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&s.thumbprint_sha256));
        by_identity || by_thumb
    }

    /// Checks `path` (shown as `name` in errors): when
    /// [`Self::requires_authenticode`], Windows must trust its Authenticode
    /// signature and the signer must match this policy; otherwise it passes.
    pub fn check(&self, path: &std::path::Path, name: &str) -> Result<(), UpdateError> {
        if !self.requires_authenticode() {
            return Ok(());
        }
        let signer = verified_signer(path).map_err(|reason| UpdateError::Publisher {
            file: name.to_owned(),
            reason,
        })?;
        if self.matches(&signer) {
            Ok(())
        } else {
            Err(UpdateError::Publisher {
                file: name.to_owned(),
                reason: format!(
                    "signed by {:?} (O={:?}) via {:?}, not by the pinned publisher",
                    signer.subject_cn, signer.subject_o, signer.issuer_cn
                ),
            })
        }
    }
}

/// Verifies the embedded Authenticode signature of `path` with
/// `WinVerifyTrust` (whole-chain revocation check, no UI) and returns the
/// signer. Catalog-signed files have no embedded signature and fail.
#[cfg(windows)]
pub fn verified_signer(path: &std::path::Path) -> Result<Signer, String> {
    imp::verified_signer(path)
}

/// Not available off Windows.
#[cfg(not(windows))]
pub fn verified_signer(_path: &std::path::Path) -> Result<Signer, String> {
    Err("Authenticode verification needs Windows".into())
}

#[cfg(windows)]
pub(crate) use imp::cb;

#[cfg(windows)]
mod imp {
    use std::{os::windows::ffi::OsStrExt, path::Path};

    use sha2::{Digest, Sha256};
    use windows::{
        Win32::{
            Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE},
            Security::{
                Cryptography::{
                    CERT_CONTEXT, CERT_NAME_ATTR_TYPE, CertGetNameStringW, szOID_COMMON_NAME,
                    szOID_ORGANIZATION_NAME,
                },
                WinTrust::{
                    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
                    WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
                    WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
                    WTD_UI_NONE, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
                    WinVerifyTrust,
                },
            },
        },
        core::PCWSTR,
    };

    use super::Signer;
    use crate::package::hex;

    fn attr(cert: *const CERT_CONTEXT, oid: windows::core::PCSTR) -> String {
        let mut buf = [0u16; 512];
        // SAFETY: `cert` is a valid CERT_CONTEXT owned by the WinVerifyTrust
        // state, which is still open; `oid` is a static NUL-terminated OID
        // string; the buffer length is passed via the slice.
        let n = unsafe {
            CertGetNameStringW(
                cert,
                CERT_NAME_ATTR_TYPE,
                0,
                Some(oid.as_ptr().cast()),
                Some(&mut buf),
            )
        } as usize;
        // n counts the terminating NUL; 1 means "not present".
        String::from_utf16_lossy(&buf[..n.saturating_sub(1).min(buf.len())])
    }

    fn thumbprint(cert: *const CERT_CONTEXT) -> String {
        // SAFETY: `cert` is valid (see `attr`); pbCertEncoded points to
        // cbCertEncoded bytes of DER owned by the context. Guard against null
        // or empty buffers before creating a slice (from_raw_parts forbids null
        // even for length 0).
        let der = unsafe {
            let c = &*cert;
            if c.pbCertEncoded.is_null() || c.cbCertEncoded == 0 {
                return String::new();
            }
            std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize)
        };
        hex(&Sha256::digest(der))
    }

    /// `cbStruct` of a Win32 struct (all are far below 4 GiB).
    #[allow(clippy::cast_possible_truncation, reason = "struct sizes fit in u32")]
    pub(crate) const fn cb<T>() -> u32 {
        size_of::<T>() as u32
    }

    pub(super) fn verified_signer(path: &Path) -> Result<Signer, String> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: cb::<WINTRUST_FILE_INFO>(),
            pcwszFilePath: PCWSTR(wide.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: cb::<WINTRUST_DATA>(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `data` and `file` are fully initialised, live across both
        // calls, and `wide` (the path) outlives them. INVALID_HANDLE_VALUE as
        // the window means "no UI" per the WinVerifyTrust docs.
        let status = unsafe {
            WinVerifyTrust(
                HWND(INVALID_HANDLE_VALUE.0),
                &mut action,
                (&raw mut data).cast(),
            )
        };
        let result = if status == 0 {
            read_signer(data.hWVTStateData)
        } else {
            Err(format!(
                "not trusted by Windows (WinVerifyTrust 0x{:08X})",
                status.cast_unsigned()
            ))
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: closes the state opened by the VERIFY call above with the
        // same structures; required to free hWVTStateData.
        unsafe {
            WinVerifyTrust(
                HWND(INVALID_HANDLE_VALUE.0),
                &mut action,
                (&raw mut data).cast(),
            );
        }
        result
    }

    fn read_signer(state: HANDLE) -> Result<Signer, String> {
        // SAFETY: `state` is the hWVTStateData of a successful VERIFY call
        // that has not been closed yet; the returned pointers are owned by
        // that state and only read before it is closed. Null checks guard
        // every dereference.
        unsafe {
            let prov = WTHelperProvDataFromStateData(state);
            if prov.is_null() {
                return Err("no provider data".into());
            }
            let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
            if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
                return Err("no signer certificate chain".into());
            }
            let chain =
                std::slice::from_raw_parts((*sgnr).pasCertChain, (*sgnr).csCertChain as usize);
            let leaf = chain[0].pCert;
            if leaf.is_null() {
                return Err("no signer certificate".into());
            }
            let issuer_cn = chain
                .get(1)
                .filter(|c| !c.pCert.is_null())
                .map(|c| attr(c.pCert, szOID_COMMON_NAME))
                .unwrap_or_default();
            Ok(Signer {
                subject_cn: attr(leaf, szOID_COMMON_NAME),
                subject_o: attr(leaf, szOID_ORGANIZATION_NAME),
                issuer_cn,
                thumbprint_sha256: thumbprint(leaf),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(cn: &str, o: &str, issuer: &str, thumb: &str) -> Signer {
        Signer {
            subject_cn: cn.into(),
            subject_o: o.into(),
            issuer_cn: issuer.into(),
            thumbprint_sha256: thumb.into(),
        }
    }

    fn policy() -> PublisherPolicy {
        PublisherPolicy {
            identities: vec![PublisherIdentity {
                subject_cn: "Jane Doe",
                subject_o: Some("Jane Doe"),
                issuer_cn_prefix: "Microsoft ID Verified CS",
            }],
            thumbprints_sha256: vec!["aa".repeat(32)],
            skip: false,
        }
    }

    #[test]
    fn identity_pin() {
        let p = policy();
        assert!(p.matches(&signer(
            "Jane Doe",
            "Jane Doe",
            "Microsoft ID Verified CS EOC CA 02",
            ""
        )));
        assert!(!p.matches(&signer("Jane Doe", "Jane Doe", "Evil CA", "")));
        assert!(!p.matches(&signer(
            "Jane Doe",
            "Other",
            "Microsoft ID Verified CS EOC CA 02",
            ""
        )));
        assert!(!p.matches(&signer(
            "John Doe",
            "Jane Doe",
            "Microsoft ID Verified CS EOC CA 02",
            ""
        )));
        assert!(!p.matches(&signer("", "", "", "")));
    }

    #[test]
    fn thumbprint_pin() {
        let p = policy();
        assert!(p.matches(&signer("x", "", "y", &"AA".repeat(32))));
        assert!(!p.matches(&signer("x", "", "y", &"ab".repeat(32))));
    }

    #[test]
    fn authenticode_required_exactly_when_a_publisher_is_pinned() {
        let p = PublisherPolicy::release();
        assert!(!p.skips());
        let pinned = !(RELEASE_PUBLISHERS.is_empty() && RELEASE_THUMBPRINTS_SHA256.is_empty());
        assert_eq!(p.requires_authenticode(), pinned);

        // Nothing pinned: the file is not looked at (feed signature + hash decide).
        let none = PublisherPolicy::pinned(vec![], vec![]);
        assert!(!none.requires_authenticode());
        assert!(
            none.check(std::path::Path::new("missing.exe"), "x.exe")
                .is_ok()
        );

        // Pinned: Authenticode is required; off Windows nothing can pass it.
        for p in [
            policy(),
            PublisherPolicy::pinned(vec![], vec!["aa".repeat(32)]),
        ] {
            assert!(p.requires_authenticode());
            let r = p.check(std::path::Path::new("missing.exe"), "x.exe");
            assert!(matches!(r, Err(UpdateError::Publisher { .. })), "{r:?}");
        }
    }

    #[test]
    fn empty_identity_fields_never_match() {
        let p = PublisherPolicy {
            identities: vec![PublisherIdentity {
                subject_cn: "",
                subject_o: None,
                issuer_cn_prefix: "",
            }],
            thumbprints_sha256: vec![],
            skip: false,
        };
        assert!(!p.matches(&signer("", "", "", "")));
    }
}
