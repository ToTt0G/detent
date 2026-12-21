//! This PC as the driver matchers see it.

use detent_sdio::matcher::Target;

/// Windows 11 24H2: used when the build can't be read (and off Windows).
pub const FALLBACK_BUILD: i32 = 26100;

/// This PC: its Windows build, x64, not treated as a notebook (notebook-only
/// pack drivers are then never offered, the conservative choice).
#[must_use]
pub fn this_pc() -> Target {
    Target::windows_x64(windows_build().unwrap_or(FALLBACK_BUILD))
}

/// The Windows build number (`CurrentBuildNumber` in the registry; unlike
/// `GetVersionEx` it does not depend on the exe's manifest).
#[cfg(windows)]
#[must_use]
pub fn windows_build() -> Option<i32> {
    let key = windows_registry::LOCAL_MACHINE
        .open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .ok()?;
    parse_build(&key.get_string("CurrentBuildNumber").ok()?)
}

/// Off Windows there is no build to read.
#[cfg(not(windows))]
#[must_use]
pub fn windows_build() -> Option<i32> {
    None
}

/// `"26100"` → 26100; nonsense → `None`.
#[must_use]
pub fn parse_build(s: &str) -> Option<i32> {
    s.trim()
        .parse()
        .ok()
        .filter(|&b| (10_000..1_000_000).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_parse() {
        assert_eq!(parse_build(" 22631 "), Some(22631));
        assert_eq!(parse_build("7601"), None);
        assert_eq!(parse_build("x"), None);
        assert_eq!(this_pc().major, 10);
    }
}
