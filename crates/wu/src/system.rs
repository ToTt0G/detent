//! Facts about this PC that driver matching needs: the Windows build,
//! whether it is a notebook (SMBIOS chassis type) and the system
//! manufacturer (SMBIOS system information). `detent-sdio` turns them into
//! its matcher `Target` (`Target::for_system`), so notebook-only pack
//! folders (`*_nb\`) are used on notebooks of the matching vendor. The
//! model, SKU and baseboard go to a paired depot, which picks OEM
//! catalogs (Dell, HP, Lenovo) by them.
//!
//! SMBIOS comes from `GetSystemFirmwareTable('RSMB')` (no admin rights);
//! the build from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
//! (`CurrentBuildNumber`), which, unlike `GetVersionEx`, does not depend on
//! the executable's manifest. The parsers are pure and tested on any OS.

use detent_core::source::Failure;
use futures::future::BoxFuture;

/// What [`system_facts`] found. Every field may be unknown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemFacts {
    /// Windows build number, e.g. 26100.
    pub build: Option<u32>,
    /// SMBIOS chassis types (a PC reports one, sometimes more).
    pub chassis_types: Vec<u8>,
    /// SMBIOS system manufacturer (vendor text, untrusted; for matching only).
    pub manufacturer: Option<String>,
    /// SMBIOS system product name (the model).
    pub model: Option<String>,
    /// SMBIOS system SKU number.
    pub sku: Option<String>,
    /// SMBIOS baseboard manufacturer.
    pub baseboard_manufacturer: Option<String>,
    /// SMBIOS baseboard product.
    pub baseboard_product: Option<String>,
}

/// What [`parse_smbios`] reads. Every string is vendor text (untrusted).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Smbios {
    /// Chassis types (type 3).
    pub chassis_types: Vec<u8>,
    /// System manufacturer (type 1, offset 4).
    pub manufacturer: Option<String>,
    /// System product name (type 1, offset 5).
    pub model: Option<String>,
    /// System SKU number (type 1, offset 0x19; SMBIOS 2.4 and later).
    pub sku: Option<String>,
    /// Baseboard manufacturer (type 2, offset 4).
    pub baseboard_manufacturer: Option<String>,
    /// Baseboard product (type 2, offset 5).
    pub baseboard_product: Option<String>,
}

impl SystemFacts {
    /// A notebook-style chassis: portable, laptop, notebook, hand held,
    /// sub-notebook, tablet, convertible or detachable. `None` if no chassis
    /// type is known.
    #[must_use]
    pub fn laptop(&self) -> Option<bool> {
        if self.chassis_types.is_empty() {
            return None;
        }
        Some(
            self.chassis_types
                .iter()
                .any(|t| matches!(t, 8 | 9 | 10 | 11 | 14 | 30 | 31 | 32)),
        )
    }
}

/// Parses a raw SMBIOS table (the structures, after the `RawSMBIOSData`
/// header): chassis types from type 3, system identity from type 1 and the
/// baseboard from type 2 (the first of each).
#[must_use]
pub fn parse_smbios(table: &[u8]) -> Smbios {
    let mut out = Smbios::default();
    let (mut seen1, mut seen2) = (false, false);
    let mut at = 0usize;
    // At most 4096 structures: real tables have well under 200.
    for _ in 0..4096 {
        let Some(&[kind, len]) = table.get(at..at + 2).and_then(|s| s.first_chunk::<2>()) else {
            break;
        };
        let len = usize::from(len);
        if len < 4 || at + len > table.len() {
            break;
        }
        let formatted = &table[at..at + len];
        // The string set follows, ending with a double NUL.
        let strings_start = at + len;
        let mut end = strings_start;
        while end + 1 < table.len() && !(table[end] == 0 && table[end + 1] == 0) {
            end += 1;
        }
        let strings: Vec<&[u8]> = table[strings_start..end.min(table.len())]
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .collect();
        let string = |idx: Option<&u8>| -> Option<String> {
            let i = usize::from(*idx?);
            let s = strings.get(i.checked_sub(1)?)?;
            let t: String = s.iter().map(|&b| char::from(b)).collect();
            let t = t.trim().to_owned();
            (!t.is_empty()).then_some(t)
        };
        match kind {
            1 if !seen1 => {
                seen1 = true;
                out.manufacturer = string(formatted.get(4));
                out.model = string(formatted.get(5));
                out.sku = string(formatted.get(0x19));
            }
            2 if !seen2 => {
                seen2 = true;
                out.baseboard_manufacturer = string(formatted.get(4));
                out.baseboard_product = string(formatted.get(5));
            }
            // Bit 7 of the type byte is the chassis lock flag.
            3 => {
                if let Some(&t) = formatted.get(5) {
                    out.chassis_types.push(t & 0x7F);
                }
            }
            127 => break,
            _ => {}
        }
        at = end + 2;
    }
    out
}

/// Reads [`SystemFacts`] (Windows; elsewhere "needs Windows").
pub fn system_facts() -> BoxFuture<'static, Result<SystemFacts, Failure>> {
    #[cfg(windows)]
    return crate::on_mta_thread("system", || Ok(windows_facts()));
    #[cfg(not(windows))]
    crate::needs_windows()
}

/// The same, blocking (for start-up code that has no executor yet).
#[must_use]
pub fn system_facts_blocking() -> SystemFacts {
    #[cfg(windows)]
    return windows_facts();
    #[cfg(not(windows))]
    SystemFacts::default()
}

/// The Windows build (`CurrentBuildNumber`), independent of the manifest.
#[cfg(windows)]
pub(crate) fn windows_build() -> Option<u32> {
    use windows::{
        Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW},
        core::w,
    };
    let mut buf = [0u16; 32];
    let mut len = u32::try_from(size_of_val(&buf)).unwrap_or(0);
    // SAFETY: the buffer and its byte length are valid for the call.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
            w!("CurrentBuildNumber"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&raw mut len),
        )
    };
    if r.is_err() {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
        .trim()
        .parse()
        .ok()
        .filter(|b| (10_000..1_000_000).contains(b))
}

#[cfg(windows)]
fn windows_facts() -> SystemFacts {
    use windows::Win32::System::SystemInformation::{
        FIRMWARE_TABLE_PROVIDER, GetSystemFirmwareTable,
    };

    let mut facts = SystemFacts {
        build: windows_build(),
        ..SystemFacts::default()
    };

    let rsmb = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
    // SAFETY: size query with no buffer.
    let size = unsafe { GetSystemFirmwareTable(rsmb, 0, None) };
    if size > 8 && size < 1 << 20 {
        let mut data = vec![0u8; size as usize];
        // SAFETY: the buffer has the size Windows asked for.
        let got = unsafe { GetSystemFirmwareTable(rsmb, 0, Some(&mut data)) };
        if got == size {
            // RawSMBIOSData: 4 bytes of version info, a u32 length, the table.
            let declared = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
            let table = &data[8..8usize.saturating_add(declared).min(data.len())];
            let s = parse_smbios(table);
            facts.chassis_types = s.chassis_types;
            facts.manufacturer = s.manufacturer;
            facts.model = s.model;
            facts.sku = s.sku;
            facts.baseboard_manufacturer = s.baseboard_manufacturer;
            facts.baseboard_product = s.baseboard_product;
        }
    }
    facts
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn structure(kind: u8, formatted: &[u8], strings: &[&str]) -> Vec<u8> {
        let mut v = vec![kind, u8::try_from(formatted.len() + 4).unwrap(), 0, 0];
        v.extend_from_slice(formatted);
        if strings.is_empty() {
            v.extend_from_slice(&[0, 0]);
        } else {
            for s in strings {
                v.extend_from_slice(s.as_bytes());
                v.push(0);
            }
            v.push(0);
        }
        v
    }

    #[test]
    fn reads_chassis_and_manufacturer() {
        let mut t = structure(0, &[1, 2, 0, 0], &["BIOS vendor", "1.0"]);
        // Type 1: Manufacturer is string 1 (offset 4 from the start),
        // product string 2 (offset 5), SKU string 3 (offset 0x19).
        let mut sys = vec![0u8; 0x1b - 4];
        sys[0] = 1;
        sys[1] = 2;
        sys[0x19 - 4] = 3;
        t.extend(structure(1, &sys, &["Dell Inc.", "XPS 13 9340", "0C83"]));
        t.extend(structure(2, &[1, 2], &["Dell Inc.", "0XRJ3Y"]));
        // Type 3: offset 5 is the chassis type; 0x89 = lock bit + 9 (Laptop).
        t.extend(structure(3, &[1, 0x89], &["Dell Inc."]));
        t.extend(structure(127, &[], &[]));
        let s = parse_smbios(&t);
        assert_eq!(s.chassis_types, vec![9]);
        assert_eq!(s.manufacturer.as_deref(), Some("Dell Inc."));
        assert_eq!(s.model.as_deref(), Some("XPS 13 9340"));
        assert_eq!(s.sku.as_deref(), Some("0C83"));
        assert_eq!(s.baseboard_manufacturer.as_deref(), Some("Dell Inc."));
        assert_eq!(s.baseboard_product.as_deref(), Some("0XRJ3Y"));
        let f = SystemFacts {
            build: Some(26100),
            chassis_types: s.chassis_types,
            manufacturer: s.manufacturer,
            ..SystemFacts::default()
        };
        assert_eq!(f.laptop(), Some(true));
    }

    #[test]
    fn desktop_and_unknown() {
        let t = structure(3, &[1, 3], &[]);
        let c = parse_smbios(&t).chassis_types;
        assert_eq!(c, vec![3]);
        let f = SystemFacts {
            chassis_types: c,
            ..SystemFacts::default()
        };
        assert_eq!(f.laptop(), Some(false));
        assert_eq!(SystemFacts::default().laptop(), None);
    }

    #[test]
    fn truncated_tables_do_not_panic() {
        let t = structure(1, &[1, 2, 3, 4], &["Acer"]);
        for n in 0..t.len() {
            let _ = parse_smbios(&t[..n]);
        }
        assert_eq!(parse_smbios(&[1, 200, 0, 0]).manufacturer, None);
        // An SMBIOS 2.0 system structure has no SKU field.
        let old = structure(1, &[1, 2, 3, 4], &["Acer", "Aspire"]);
        let s = parse_smbios(&old);
        assert_eq!(s.model.as_deref(), Some("Aspire"));
        assert_eq!(s.sku, None);
    }
}
