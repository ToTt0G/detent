// SPDX-License-Identifier: GPL-3.0-or-later

//! NVIDIA's display versions (`582.78`) and Windows driver versions
//! (`32.0.15.8278`).
//!
//! The display version is the last five digits of the Windows version: the
//! last digit of the third part and the four digits of the fourth
//! (`32.0.1[5].[8278]` → `58278` → `582.78`). That direction is exact.
//!
//! The other way, the first parts (`32.0.1x`) follow the WDDM version and
//! are not in the display version. [`NvVersion::to_windows`] borrows them
//! from a reference, normally the installed NVIDIA driver, so a candidate
//! and the installed driver compare in the same order as their display
//! versions. Without an NVIDIA reference we use `32.0` for the 560–599
//! releases (verified against real packages) and leave the version unknown
//! otherwise; `verify` then checks the real INF against the display version.

use std::{fmt, str::FromStr};

use detent_core::version::DriverVersion;

/// An NVIDIA display version: `major.minor`, minor always two digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NvVersion {
    /// e.g. 582.
    pub major: u16,
    /// e.g. 78 (0..=99).
    pub minor: u8,
}

impl FromStr for NvVersion {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let (a, b) = s.trim().split_once('.').ok_or(())?;
        if a.is_empty() || a.len() > 3 || b.len() != 2 {
            return Err(());
        }
        if !a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit()) {
            return Err(());
        }
        Ok(Self {
            major: a.parse().map_err(|_| ())?,
            minor: b.parse().map_err(|_| ())?,
        })
    }
}

impl fmt::Display for NvVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02}", self.major, self.minor)
    }
}

impl NvVersion {
    fn digits(self) -> u32 {
        u32::from(self.major) * 100 + u32::from(self.minor)
    }

    /// The display version of a Windows NVIDIA driver version, if it has
    /// the NVIDIA shape (first part 20–99, third 10–29, fourth < 10000;
    /// e.g. 27.21.14.5671, 32.0.15.8266). Windows' own versions
    /// (10.0.26100.1) do not.
    #[must_use]
    pub fn from_windows(v: DriverVersion) -> Option<Self> {
        let [a, _, c, d] = v.0;
        if !(20..100).contains(&a) || !(10..30).contains(&c) || d >= 10_000 {
            return None;
        }
        let digits = u32::from(c % 10) * 10_000 + u32::from(d);
        Some(Self {
            major: u16::try_from(digits / 100).ok()?,
            minor: u8::try_from(digits % 100).ok()?,
        })
    }

    /// The Windows version, with the first parts taken from `reference`
    /// (an NVIDIA Windows driver version), or from the known 560–599 range.
    #[must_use]
    pub fn to_windows(self, reference: Option<DriverVersion>) -> Option<DriverVersion> {
        let digits = self.digits();
        if digits >= 100_000 {
            return None;
        }
        let (a, b, tens) = match reference.filter(|r| Self::from_windows(*r).is_some()) {
            Some(r) => (r.0[0], r.0[1], r.0[2] - r.0[2] % 10),
            None if (560..600).contains(&self.major) => (32, 0, 10),
            None => return None,
        };
        let c = tens + u16::try_from(digits / 10_000).ok()?;
        let d = u16::try_from(digits % 10_000).ok()?;
        Some(DriverVersion([a, b, c, d]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> DriverVersion {
        s.parse().unwrap()
    }

    #[test]
    fn windows_to_display() {
        for (w, n) in [
            ("32.0.15.8266", "582.66"),
            ("32.0.15.8163", "581.63"),
            ("32.0.15.6094", "560.94"),
            ("31.0.15.3623", "536.23"),
            ("27.21.14.5671", "456.71"),
            ("30.0.15.1165", "511.65"),
            ("32.0.15.8108", "581.08"),
        ] {
            assert_eq!(NvVersion::from_windows(v(w)).unwrap().to_string(), n, "{w}");
        }
        assert_eq!(NvVersion::from_windows(v("10.0.26100.1")), None);
        assert_eq!(NvVersion::from_windows(v("1.2.3.4")), None);
    }

    #[test]
    fn display_to_windows() {
        let n: NvVersion = "582.78".parse().unwrap();
        assert_eq!(
            n.to_windows(Some(v("32.0.15.8266"))),
            Some(v("32.0.15.8278"))
        );
        assert_eq!(n.to_windows(None), Some(v("32.0.15.8278")));
        let n: NvVersion = "621.47".parse().unwrap();
        // Crosses into the next ten: 32.0.15.x installed → 32.0.16.2147.
        assert_eq!(
            n.to_windows(Some(v("32.0.15.8266"))),
            Some(v("32.0.16.2147"))
        );
        assert_eq!(n.to_windows(None), None);
        // A non-NVIDIA reference (Microsoft Basic Display) is no reference.
        assert_eq!(
            "566.36"
                .parse::<NvVersion>()
                .unwrap()
                .to_windows(Some(v("10.0.26100.1"))),
            Some(v("32.0.15.6636"))
        );
        // Ordering is preserved against the reference.
        let installed = v("32.0.15.8266");
        for (a, b) in [("582.78", "582.66"), ("590.12", "582.66")] {
            let a = a
                .parse::<NvVersion>()
                .unwrap()
                .to_windows(Some(installed))
                .unwrap();
            let b = b
                .parse::<NvVersion>()
                .unwrap()
                .to_windows(Some(installed))
                .unwrap();
            assert!(a > b);
        }
    }

    #[test]
    fn parse_display() {
        assert!("582.7".parse::<NvVersion>().is_err());
        assert!("x.78".parse::<NvVersion>().is_err());
        assert!("1582.78".parse::<NvVersion>().is_err());
        assert_eq!("581.08".parse::<NvVersion>().unwrap().to_string(), "581.08");
    }
}
