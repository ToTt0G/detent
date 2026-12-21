//! This PC as the driver matchers see it.

use detent_sdio::matcher::Target;

/// Windows 11 24H2: the build assumed when it can't be read (and off Windows).
pub const FALLBACK_BUILD: u32 = 26100;

/// This PC: its Windows build (from the registry), x64, and whether it is a
/// notebook and whose (SMBIOS), so notebook-only pack drivers match only on
/// notebooks of their vendor. Unknown chassis: not a notebook. Blocking
/// (a registry read and one firmware-table call), fast.
#[must_use]
pub fn this_pc() -> Target {
    let f = detent_wu::system::system_facts_blocking();
    Target::for_system(
        Some(f.build.unwrap_or(FALLBACK_BUILD)),
        f.laptop(),
        f.manufacturer.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_pc_is_windows_10_or_later() {
        let t = this_pc();
        assert_eq!(t.major, 10);
        assert!(t.build >= 10_000);
    }
}
