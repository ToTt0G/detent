// SPDX-License-Identifier: GPL-3.0-or-later

//! Parser for NVIDIA's driver lookup answer (`getDispDrvrByDevid`, the
//! service NVIDIA's own app asks). Pure; tested against recorded answers.
//!
//! The answer is JSON. What we use from `DriverAttributes`: `ID` (download
//! id), `Name`, `Version` (display version), `ReleaseDateTime`, `IsWHQL`,
//! `IsDC` (DCH), `IsCRD` (Studio), `IsBeta`, and `DownloadURLAdmin` (the
//! plain installer on `us.download.nvidia.com`). Numbers sometimes come as
//! strings, so fields are read leniently. An unknown device answers with
//! `criteria.overallState = "false"` and no driver: `Ok(None)`.

use detent_core::version::DriverDate;
use serde_json::Value;

use super::version::NvVersion;

/// The driver NVIDIA offers for a GPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvDriver {
    /// Download id (stable per driver package).
    pub id: u32,
    /// e.g. `GeForce Game Ready Driver`. Untrusted.
    pub name: String,
    /// Display version.
    pub version: NvVersion,
    /// Release date.
    pub release_date: Option<DriverDate>,
    /// WHQL-signed.
    pub whql: bool,
    /// DCH package.
    pub dch: bool,
    /// Studio ("Creator Ready") driver.
    pub studio: bool,
    /// Beta.
    pub beta: bool,
    /// Installer URL (checked against the allow-list by the caller).
    pub url: String,
}

/// Why the answer could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ParseError(pub String);

fn as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn flag(v: Option<&Value>) -> bool {
    v.and_then(as_u64) == Some(1)
}

/// `2026-09-30T00:00:00+0000` or `Wed Sep 30, 2026`.
fn release_date(s: &str) -> Option<DriverDate> {
    let s = s.trim();
    if let Some(d) = s.get(..10).and_then(|d| DriverDate::parse(d).ok()) {
        return Some(d);
    }
    // `Wed Sep 30, 2026`: weekday, month name, day, year.
    let mut parts = s.split([' ', ',']).filter(|p| !p.is_empty()).skip(1);
    let month = parts.next()?.to_ascii_lowercase();
    let day: u8 = parts.next()?.parse().ok()?;
    let year: u16 = parts.next()?.parse().ok()?;
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let m = MONTHS.iter().position(|n| month.starts_with(n))?;
    DriverDate::new(year, u8::try_from(m + 1).ok()?, day).ok()
}

/// Parses the lookup answer.
pub fn parse_lookup(json: &str) -> Result<Option<NvDriver>, ParseError> {
    let root: Value =
        serde_json::from_str(json).map_err(|e| ParseError(format!("not JSON: {e}")))?;
    let attrs = match root.get("DriverAttributes") {
        Some(Value::Object(a)) if !a.is_empty() => a,
        None | Some(Value::Null | Value::Object(_) | Value::Array(_)) => {
            // No driver for this device (or not a device NVIDIA knows).
            if root.get("criteria").is_some() || root.get("MethodCalled").is_some() {
                return Ok(None);
            }
            return Err(ParseError("no DriverAttributes and no criteria".into()));
        }
        Some(_) => return Err(ParseError("DriverAttributes is not an object".into())),
    };
    let s = |k: &str| {
        attrs
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
    };
    let id = attrs
        .get("ID")
        .and_then(as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| ParseError("no download ID".into()))?;
    let version: NvVersion = s("Version")
        .parse()
        .map_err(|()| ParseError(format!("unreadable version {:?}", s("Version"))))?;
    let url = [s("DownloadURLAdmin"), s("DownloadURL")]
        .into_iter()
        .find(|u| !u.is_empty())
        .ok_or_else(|| ParseError("no download URL".into()))?
        .to_owned();
    Ok(Some(NvDriver {
        id,
        name: s("Name").to_owned(),
        version,
        release_date: release_date(s("ReleaseDateTime")),
        whql: flag(attrs.get("IsWHQL")),
        dch: flag(attrs.get("IsDC")),
        studio: flag(attrs.get("IsCRD")),
        beta: flag(attrs.get("IsBeta")),
        url,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenient_fields() {
        let j = r#"{"criteria":{},"DriverAttributes":{"ID":"42","Version":"590.01",
            "ReleaseDateTime":"2026-01-02T00:00:00+0000","IsWHQL":"1","IsDC":1,"IsCRD":0,
            "DownloadURLAdmin":"https://us.download.nvidia.com/Windows/590.01/x.exe"}}"#;
        let d = parse_lookup(j).unwrap().unwrap();
        assert_eq!(d.id, 42);
        assert!(d.whql && d.dch && !d.studio && !d.beta);
        assert_eq!(d.release_date.unwrap().to_string(), "2026-01-02");
    }

    #[test]
    fn release_dates_in_both_spellings() {
        assert_eq!(
            release_date("2026-09-30T00:00:00+0000")
                .unwrap()
                .to_string(),
            "2026-09-30"
        );
        assert_eq!(
            release_date("Wed Sep 30, 2026").unwrap().to_string(),
            "2026-09-30"
        );
        assert_eq!(
            release_date("Tue Feb 3, 2026").unwrap().to_string(),
            "2026-02-03"
        );
        assert_eq!(release_date("Wed Foo 30, 2026"), None);
        assert_eq!(release_date("Wed Feb 30, 2026"), None);
        assert_eq!(release_date("ü"), None);
    }

    #[test]
    fn errors_and_absence() {
        assert!(parse_lookup("<html>").is_err());
        assert_eq!(
            parse_lookup(r#"{"criteria":{"overallState":"false"},"DriverAttributes":null}"#),
            Ok(None)
        );
        assert!(
            parse_lookup(r#"{"DriverAttributes":{"ID":1,"Version":"bad","DownloadURL":"x"}}"#)
                .is_err()
        );
        assert!(parse_lookup("{}").is_err());
    }
}
