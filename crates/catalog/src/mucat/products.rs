// SPDX-License-Identifier: GPL-3.0-or-later

//! Which Windows builds a catalog product name covers.
//!
//! Driver updates are published per "product", e.g. `Windows 11 Client,
//! version 24H2 and later, Servicing Drivers` or `Windows 10, Vibranium and
//! later, Upgrade & Servicing Drivers`. Every client product is "… and
//! later", so all we need is its first build. Products we can't place
//! (servers, Windows 7/8.x, names Microsoft invents after this table) are
//! `None`: never assumed to apply. The INF's own OS decorations and the
//! catalog file's `OSAttr` are checked again after download.

/// Windows 10/11 release → first build.
const RELEASES: [(&str, u32); 16] = [
    ("1507", 10240),
    ("1511", 10586),
    ("1607", 14393),
    ("1703", 15063),
    ("1709", 16299),
    ("1803", 17134),
    ("1809", 17763),
    ("1903", 18362),
    ("1909", 18363),
    ("2004", 19041),
    ("20h2", 19042),
    ("21h1", 19043),
    ("22h2", 19045),
    ("23h2", 22631),
    ("24h2", 26100),
    ("25h2", 26200),
];

/// Codenames Microsoft uses in product names.
const CODENAMES: [(&str, u32); 4] = [
    ("vibranium", 19041),
    ("cobalt", 22000),
    ("nickel", 22621),
    ("germanium", 26100),
];

fn release_build(token: &str, windows11: bool) -> Option<u32> {
    let t = token.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    match (t, windows11) {
        // The same names mean different builds on 10 and 11.
        ("21h2", false) => Some(19044),
        ("21h2", true) => Some(22000),
        ("22h2", true) => Some(22621),
        _ => RELEASES.iter().find(|(r, _)| *r == t).map(|&(_, b)| b),
    }
}

/// The first Windows build a product covers, or `None` if it is not a
/// Windows 10/11 client product we know.
#[must_use]
pub fn first_build(product: &str) -> Option<u32> {
    let p = product.to_ascii_lowercase();
    if p.contains("server") || !p.starts_with("windows") {
        return None;
    }
    // "Windows - Client" is how Windows 11 was first listed.
    let win11 = p.starts_with("windows 11") || p.starts_with("windows - client");
    if !win11 && !p.starts_with("windows 10") {
        return None;
    }
    let words: Vec<&str> = p.split([' ', ',']).filter(|w| !w.is_empty()).collect();
    if let Some(i) = words.iter().position(|w| *w == "version") {
        return words.get(i + 1).and_then(|t| release_build(t, win11));
    }
    if let Some(&(_, b)) = CODENAMES.iter().find(|(c, _)| p.contains(c)) {
        return Some(b);
    }
    if p.contains("fall creators update") {
        return Some(16299);
    }
    for (name, b) in [
        ("creators update", 15063),
        ("anniversary update", 14393),
        ("april 2018 update", 17134),
        ("october 2018 update", 17763),
        ("may 2019 update", 18362),
    ] {
        if p.contains(name) {
            return Some(b);
        }
    }
    if win11 {
        return Some(22000);
    }
    // "Windows 10 and later drivers", "Windows 10 S and Later Servicing Drivers".
    p.contains("and later").then_some(10240)
}

/// The most specific product (highest first build) that covers `build`.
#[must_use]
pub fn best_for_build<'a>(
    products: impl IntoIterator<Item = &'a String>,
    build: u32,
) -> Option<u32> {
    products
        .into_iter()
        .filter_map(|p| first_build(p))
        .filter(|&b| b <= build)
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_product_names() {
        for (p, b) in [
            (
                "Windows 11 Client, version 24H2 and later, Servicing Drivers",
                Some(26100),
            ),
            (
                "Windows 11 Client, version 22H2 and later, Upgrade & Servicing Drivers",
                Some(22621),
            ),
            (
                "Windows 11 Client, version 25H2 and later, Servicing Drivers",
                Some(26200),
            ),
            (
                "Windows - Client, version 21H2 and later, Servicing Drivers",
                Some(22000),
            ),
            (
                "Windows 10, Vibranium and later, Servicing Drivers",
                Some(19041),
            ),
            (
                "Windows 10, version 1903 and later, Servicing Drivers",
                Some(18362),
            ),
            (
                "Windows 10, version 1809 and later, Upgrade & Servicing Drivers",
                Some(17763),
            ),
            (
                "Windows 10 version 1803 and Later Servicing Drivers",
                Some(17134),
            ),
            (
                "Windows 10 Version 1803 and Later Upgrade & Servicing Drivers",
                Some(17134),
            ),
            (
                "Windows 10 Fall Creators Update and Later Servicing Drivers",
                Some(16299),
            ),
            (
                "Windows 10 Creators Update and Later Servicing Drivers",
                Some(15063),
            ),
            (
                "Windows 10 Anniversary Update and Later Servicing Drivers",
                Some(14393),
            ),
            ("Windows 10 and later drivers", Some(10240)),
            ("Windows Server 2016 and Later Servicing Drivers", None),
            ("Windows 7", None),
            ("Windows 8.1 and later drivers", None),
            (
                "Windows 11 Client, version 30H1 and later, Servicing Drivers",
                None,
            ),
        ] {
            assert_eq!(first_build(p), b, "{p}");
        }
    }

    #[test]
    fn best_product() {
        let ps: Vec<String> = [
            "Windows 10, Vibranium and later, Servicing Drivers",
            "Windows 11 Client, version 24H2 and later, Servicing Drivers",
            "Windows Server 2019 and later, Servicing Drivers",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(best_for_build(&ps, 26100), Some(26100));
        assert_eq!(best_for_build(&ps, 22631), Some(19041));
        assert_eq!(best_for_build(&ps, 18363), None);
    }
}
