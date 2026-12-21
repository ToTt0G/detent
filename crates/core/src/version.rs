//! Driver versions and driver dates, as written in an INF's `DriverVer=` line.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// A four-part driver version `a.b.c.d`, each part 0..=65535 (Windows packs it
/// into a u64). Missing trailing parts are zero, so `566.36` is `566.36.0.0`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DriverVersion(pub [u16; 4]);

/// A string that is not a valid version or date.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unparseable {0}")]
pub struct ParseError(&'static str);

impl FromStr for DriverVersion {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        let mut parts = [0u16; 4];
        for (n, p) in s.trim().split('.').enumerate() {
            if n == 4 || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError("driver version"));
            }
            parts[n] = p.parse().map_err(|_| ParseError("driver version"))?;
        }
        Ok(Self(parts))
    }
}

impl TryFrom<String> for DriverVersion {
    type Error = ParseError;
    fn try_from(s: String) -> Result<Self, ParseError> {
        s.parse()
    }
}

impl From<DriverVersion> for String {
    fn from(v: DriverVersion) -> String {
        v.to_string()
    }
}

impl fmt::Display for DriverVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}")
    }
}

impl fmt::Debug for DriverVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{self}")
    }
}

/// A driver date (`DriverVer=mm/dd/yyyy`). Serialized as `YYYY-MM-DD`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DriverDate {
    year: u16,
    month: u8,
    day: u8,
}

/// Dates that vendors set on purpose and that mean "not a real date".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SentinelDate {
    /// 2006-06-21: Microsoft's inbox (in-box Windows) drivers.
    MicrosoftInbox,
    /// Intel chipset/INF-only packages dated 1968 or 1970 (any year before
    /// 1990) so that they lose every date comparison by design.
    Placeholder,
}

impl DriverDate {
    /// A validated date.
    pub fn new(year: u16, month: u8, day: u8) -> Result<Self, ParseError> {
        let leap =
            (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return Err(ParseError("driver date")),
        };
        if !(1900..=9999).contains(&year) || day == 0 || day > days {
            return Err(ParseError("driver date"));
        }
        Ok(Self { year, month, day })
    }

    /// Parses `YYYY-MM-DD` or the INF form `MM/DD/YYYY`.
    pub fn parse(s: &str) -> Result<Self, ParseError> {
        let s = s.trim();
        let err = || ParseError("driver date");
        let num = |p: &str| -> Result<u16, ParseError> {
            if p.is_empty() || p.len() > 4 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err());
            }
            p.parse().map_err(|_| err())
        };
        let to_u8 = |v: u16| u8::try_from(v).map_err(|_| err());
        if let [y, m, d] = s.split('-').collect::<Vec<_>>()[..] {
            Self::new(num(y)?, to_u8(num(m)?)?, to_u8(num(d)?)?)
        } else if let [m, d, y] = s.split('/').collect::<Vec<_>>()[..] {
            Self::new(num(y)?, to_u8(num(m)?)?, to_u8(num(d)?)?)
        } else {
            Err(err())
        }
    }

    /// Year, month (1-12), day (1-31).
    #[must_use]
    pub fn ymd(self) -> (u16, u8, u8) {
        (self.year, self.month, self.day)
    }

    /// Whether this is a deliberately meaningless date.
    #[must_use]
    pub fn sentinel(self) -> Option<SentinelDate> {
        if (self.year, self.month, self.day) == (2006, 6, 21) {
            Some(SentinelDate::MicrosoftInbox)
        } else if self.year < 1990 {
            Some(SentinelDate::Placeholder)
        } else {
            None
        }
    }
}

impl TryFrom<String> for DriverDate {
    type Error = ParseError;
    fn try_from(s: String) -> Result<Self, ParseError> {
        Self::parse(&s)
    }
}

impl From<DriverDate> for String {
    fn from(d: DriverDate) -> String {
        d.to_string()
    }
}

impl fmt::Display for DriverDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl fmt::Debug for DriverDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse_and_order_numerically() {
        let a: DriverVersion = "23.30.0.6".parse().unwrap();
        let b: DriverVersion = "23.110.0.4".parse().unwrap();
        assert!(b > a, "110 > 30 numerically, not lexically");
        assert_eq!(
            "566.36".parse::<DriverVersion>().unwrap().to_string(),
            "566.36.0.0"
        );
        assert!("1.2.3.4.5".parse::<DriverVersion>().is_err());
        assert!("1.70000".parse::<DriverVersion>().is_err());
        assert!("v1.2".parse::<DriverVersion>().is_err());
        assert!("".parse::<DriverVersion>().is_err());
    }

    #[test]
    fn dates_parse_both_forms_and_validate() {
        assert_eq!(
            DriverDate::parse("06/21/2006").unwrap(),
            DriverDate::new(2006, 6, 21).unwrap()
        );
        assert_eq!(
            DriverDate::parse("2024-02-29").unwrap().to_string(),
            "2024-02-29"
        );
        assert!(DriverDate::parse("2023-02-29").is_err());
        assert!(DriverDate::parse("13/01/2020").is_err());
        assert!(DriverDate::parse("yesterday").is_err());
    }

    #[test]
    fn sentinels() {
        assert_eq!(
            DriverDate::new(2006, 6, 21).unwrap().sentinel(),
            Some(SentinelDate::MicrosoftInbox)
        );
        assert_eq!(
            DriverDate::new(1968, 7, 18).unwrap().sentinel(),
            Some(SentinelDate::Placeholder)
        );
        assert_eq!(
            DriverDate::new(1970, 1, 1).unwrap().sentinel(),
            Some(SentinelDate::Placeholder)
        );
        assert_eq!(DriverDate::new(2006, 6, 22).unwrap().sentinel(), None);
    }

    #[test]
    fn serde_round_trip() {
        let d = DriverDate::new(2022, 3, 4).unwrap();
        let j = serde_json::to_string(&d).unwrap();
        assert_eq!(j, "\"2022-03-04\"");
        assert_eq!(serde_json::from_str::<DriverDate>(&j).unwrap(), d);
        let v: DriverVersion = serde_json::from_str("\"1.2.3.4\"").unwrap();
        assert_eq!(v.0, [1, 2, 3, 4]);
    }
}
