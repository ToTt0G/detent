// SPDX-License-Identifier: GPL-3.0-or-later
//
// Port of Snappy Driver Installer Origin's matcher: `MatcherImp::findHWIDs`,
// `MatcherImp::sort`, the `Hwidmatch` constructor and its `calc_*`, `cmp`,
// `isdup`, `isdrivervalid`, `isvalidcat`, `pickcat` (`matcher.cpp`),
// `calc_identifierscore`, `calc_signature`, `calc_score` (`enum.cpp`),
// `State::genmarker`, and the default view of `Manager::filter`
// (`manager.cpp`). SDIO is Copyright (C) Glenn Delahoy and contributors,
// GPL-3.0-or-later.

//! Finds and ranks the drivers in a set of pack indexes for one device, the
//! way SDIO does.
//!
//! For each of the device's hardware ids, then compatible ids, every index
//! entry with that id becomes a match with these scores:
//!
//! - **identifier score** (`calc_identifierscore`): which device id matched
//!   which INF id; lower is better, like Windows' rank.
//! - **score** (`calc_score`): `(signature << 16) + (FeatureScore << 16) +
//!   identifier score`, where the signature part is 0 if the INF names a
//!   catalog for this architecture, else `0x8000` (`.nt` install section) or
//!   `0xC000`. Lower is better.
//! - **decoration score** (`calc_decorscore`): how specifically the models
//!   section targets this OS (0 = not for this OS/architecture at all).
//! - **marker score** (`calc_markerscore`): OS/architecture hints in the
//!   pack's folder names.
//! - **alt-section score** (`calc_altsectscore`): 0 if a more specific
//!   section of the same manufacturer applies, or one of SDIO's special
//!   folder rules rejects the driver; else 2 if the catalog's OS attributes
//!   include this OS, 1 if not.
//!
//! Matches are sorted best-first with `Hwidmatch::cmp` (alt-section score,
//! then score, then date, then decoration, then marker), using SDIO's own
//! selection sort so ties resolve identically, and duplicates (same INF
//! checksum, hardware id and section) are marked. [`pick`] then applies
//! SDIO's default view: the first valid, non-duplicate match.
//!
//! Differences from SDIO, all deliberate:
//!
//! - SDIO looks hardware ids up by a 32-bit hash only, so colliding ids
//!   match each other; we compare the strings.
//! - The last `cmp` tie-breaker (the match's status against the installed
//!   driver) is left out. It can only differ between two matches that tie on
//!   every other key, one in a `feature_` folder, both dated like the
//!   installed driver. Whether a match is newer than the installed driver is
//!   Detent's policy's job (`detent_core::policy`), not this module's.
//! - SDIO's "hide drivers that are not better than the installed one" view
//!   filter is likewise left to the policy.

#[cfg(test)]
mod parity;
mod tables;

pub(crate) use tables::NTS;
use tables::{MARKERS, NTS_ARCH, NTS_BUILD, NTS_SCORE, NTS_VERSION};

use crate::index::{Entry, Index, SdioVersion, field};

/// CPU architecture of the target system (SDIO's `State::architecture`:
/// only these two exist there).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    /// 32-bit x86.
    X86,
    /// x64.
    Amd64,
}

impl Arch {
    /// `State::getArchitecture()`: 0 = x86, 1 = amd64.
    fn sdio(self) -> i32 {
        match self {
            Self::X86 => 0,
            Self::Amd64 => 1,
        }
    }
}

/// The system SDIO's scores are computed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `OSVERSIONINFO::dwMajorVersion` (10 on Windows 10 and 11).
    pub major: i32,
    /// `dwMinorVersion` (0 on Windows 10 and 11).
    pub minor: i32,
    /// `dwBuildNumber` (19045 = Windows 10 22H2, 22000+ = Windows 11).
    pub build: i32,
    /// Architecture.
    pub arch: Arch,
    /// Whether the PC is a notebook (`State::isLaptop`). Drivers in SDIO's
    /// vendor-specific notebook folders (`*_nb\`) are only used on notebooks
    /// of the matching vendor.
    pub laptop: bool,
    /// [`notebook_marker`] of the system manufacturer.
    pub marker: String,
}

impl Target {
    /// Windows 10/11 x64, build `build`, not a notebook. Notebook-only
    /// drivers are then never offered, which is the conservative choice
    /// when the chassis type is unknown.
    #[must_use]
    pub fn windows_x64(build: i32) -> Self {
        Self {
            major: 10,
            minor: 0,
            build,
            arch: Arch::Amd64,
            laptop: false,
            marker: notebook_marker(None),
        }
    }
}

impl Target {
    /// This PC from what the inventory knows (`detent_wu::system`): x64,
    /// Windows build `build` (26100 if unknown), a notebook if the chassis
    /// says so (unknown: not a notebook, so notebook-only drivers are never
    /// offered), and the notebook marker of `manufacturer`.
    #[must_use]
    pub fn for_system(
        build: Option<u32>,
        laptop: Option<bool>,
        manufacturer: Option<&str>,
    ) -> Self {
        let build = build.and_then(|b| i32::try_from(b).ok()).unwrap_or(26100);
        Self {
            laptop: laptop.unwrap_or(false),
            marker: notebook_marker(manufacturer),
            ..Self::windows_x64(build)
        }
    }
}

/// `State::genmarker`: the notebook vendor folder marker (`Dell_nb`,
/// `HP_nb`, ..., `OEM_nb` if the vendor is unknown) for a system
/// manufacturer string.
#[must_use]
pub fn notebook_marker(manufacturer: Option<&str>) -> String {
    const FILTERS: [&[&str]; 22] = [
        &[
            "Acer",
            "acer",
            "emachines",
            "packard",
            "bell",
            "gateway",
            "aspire",
        ],
        &["Apple", "apple"],
        &["Asus", "asus"],
        &[
            "OEM",
            "clevo",
            "eurocom",
            "sager",
            "iru",
            "viewsonic",
            "viewbook",
        ],
        &["Dell", "dell", "alienware", "arima", "jetway", "gericom"],
        &["Fujitsu", "fujitsu", "sieme"],
        &["OEM", "ecs", "elitegroup", "roverbook", "rover", "shuttle"],
        &["HP", "hp", "hewle", "compaq"],
        &["OEM", "intel", "wistron"],
        &["Lenovo", "lenovo", "compal", "ibm"],
        &["LG", "lg"],
        &["OEM", "mitac", "mtc", "depo", "getac"],
        &["MSI", "msi", "micro-star"],
        &["Panasonic", "panasonic", "matsushita"],
        &[
            "OEM",
            "quanta",
            "prolink",
            "nec",
            "k-systems",
            "benq",
            "vizio",
        ],
        &["OEM", "pegatron", "medion"],
        &["Samsung", "samsung"],
        &["Gigabyte", "gigabyte"],
        &["Sony", "sony", "vaio"],
        &["Toshiba", "toshiba"],
        &["OEM", "twinhead", "durabook"],
        &["NEC", "Nec_brand", "nec"],
    ];
    let mut marker = "OEM_nb".to_owned();
    let Some(m) = manufacturer else {
        return marker;
    };
    let m = m.as_bytes();
    // Later filters win, as in SDIO's loop.
    for f in FILTERS {
        if f[1..]
            .iter()
            .any(|needle| contains_ci(m, needle.as_bytes()))
        {
            marker = format!("{}_nb", f[0]);
        }
    }
    marker
}

/// `StrStrIA(hay, needle) != NULL` (ASCII case-insensitive).
pub(crate) fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    find_ci(hay, needle).is_some()
}

fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// `calc_identifierscore`: device hardware/compatible id position against
/// INF hardware/compatible id position.
#[must_use]
pub fn identifier_score(dev_pos: i32, dev_ishw: bool, inf_pos: i32) -> i32 {
    match (dev_ishw, inf_pos == 0) {
        (true, true) => dev_pos,
        (true, false) => 0x1000 + dev_pos + 0x100 * inf_pos,
        (false, true) => 0x2000 + dev_pos,
        (false, false) => 0x3000 + dev_pos + 0x100 * inf_pos,
    }
}

/// `calc_secttype`: which `NTS` decoration a section name carries, if any.
#[must_use]
pub fn section_type(section: &[u8]) -> Option<usize> {
    let at = find_ci(section, b".nt")?;
    // Split `.ntARCH.MAJOR.MINOR.PRODUCTTYPE.SUITEMASK.BUILD` at most 7 ways
    // and rebuild it without product type and suite mask.
    let mut parts: [&[u8]; 7] = [b""; 7];
    let mut rest = &section[at..];
    let mut n = 0;
    while let Some(dot) = rest.iter().position(|&b| b == b'.') {
        if n == 7 {
            break;
        }
        parts[n] = &rest[..dot];
        rest = &rest[dot + 1..];
        n += 1;
    }
    if n < 7 {
        parts[n] = rest;
    }
    let mut norm = Vec::new();
    for (i, sep) in [(1, &b"."[..]), (2, b"."), (3, b"."), (6, b"...")] {
        if !parts[i].is_empty() {
            norm.extend_from_slice(sep);
            norm.extend_from_slice(parts[i]);
        }
    }
    // `!_strcmpi(buf + 3, nts[i] + 2)`: compare after ".nt" / "nt".
    let tail = norm.get(3..).unwrap_or_default();
    NTS.iter()
        .position(|nt| nt.as_bytes()[2..].eq_ignore_ascii_case(tail))
}

/// `calc_decorscore`: 0 if the decoration rules this system out, 1 for an
/// undecorated section, otherwise the table score.
#[must_use]
pub fn decor_score(section_type: Option<usize>, t: &Target) -> i32 {
    let Some(id) = section_type else {
        return 1;
    };
    let arch = t.arch.sdio() + 1;
    let major = if t.major == 11 { 10 } else { t.major };
    let ver = major * 10 + t.minor;
    if NTS_VERSION[id] != 0 && ver < NTS_VERSION[id] {
        return 0;
    }
    if NTS_ARCH[id] != 0 && arch != NTS_ARCH[id] {
        return 0;
    }
    if NTS_VERSION[id] >= 100
        && NTS_BUILD[id] >= 14310
        && ver == NTS_VERSION[id]
        && NTS_BUILD[id] > t.build
    {
        return 0;
    }
    NTS_SCORE[id]
}

/// `calc_markerscore`: bit 1 = a marker folder is present, 2 = its OS
/// version allows this system, 4 = its architecture allows it, 8 = exact OS
/// version, 16 = exact architecture.
#[must_use]
pub fn marker_score(t: &Target, inf_path: &[u8]) -> i32 {
    let (mut cur_maj, mut cur_min, mut cur_arch) = (-1, -1, -1);
    let mut score = 0;
    for m in &MARKERS {
        if contains_ci(inf_path, m.name.as_bytes()) {
            score = 1;
            cur_maj = cur_maj.max(m.major);
            cur_min = cur_min.max(m.minor);
            cur_arch = cur_arch.max(m.arch);
        }
    }
    let arch = t.arch.sdio();
    if cur_maj >= 0 && cur_min >= 0 && t.major == cur_maj && t.minor == cur_min {
        score |= 8;
    }
    if cur_maj >= 0 && cur_min >= 0 && t.major >= cur_maj && t.minor >= cur_min {
        score |= 2;
    }
    if cur_maj < 0 && score != 0 {
        score |= 2;
    }
    if cur_arch >= 0 && cur_arch == arch {
        score |= 4 + 16;
    }
    if cur_arch < 0 && score != 0 {
        score |= 4;
    }
    score
}

/// `calc_score`: lower is better. `catalog_bits` has bit `n` set for each
/// `CatalogFile*` [`field`] `n` the INF names.
#[must_use]
pub fn score(
    catalog_bits: u32,
    feature: i32,
    identifier_score: i32,
    t: &Target,
    is_nt: bool,
) -> u32 {
    let signature: i32 = {
        let ours = match t.arch {
            Arch::Amd64 => [
                field::CATALOG_FILE,
                field::CATALOG_FILE_NT,
                field::CATALOG_FILE_NTAMD64,
                field::CATALOG_FILE_NTIA64,
            ],
            Arch::X86 => [
                field::CATALOG_FILE,
                field::CATALOG_FILE_NT,
                field::CATALOG_FILE_NTX86,
                field::CATALOG_FILE_NTX86,
            ],
        };
        if ours.iter().any(|&f| catalog_bits & (1 << f) != 0) {
            0
        } else if is_nt {
            0x8000
        } else {
            0xC000
        }
    };
    let s = if t.major >= 6 {
        signature
            .wrapping_shl(16)
            .wrapping_add(feature.wrapping_shl(16))
            .wrapping_add(identifier_score)
    } else {
        signature.wrapping_add(identifier_score)
    };
    s.cast_unsigned()
}

/// `getdrp_drvfeature`: a `feature_N` folder overrides the INF's `FeatureScore`.
fn feature(e: &Entry<'_>) -> i32 {
    if let Some(at) = find_ci(e.inf_path(), b"feature_") {
        return atoi(&e.inf_path()[at + 8..]);
    }
    (e.raw_feature() & 0xFF).cast_signed()
}

/// C `atoi`, saturating.
fn atoi(s: &[u8]) -> i32 {
    let s = s.trim_ascii_start();
    let (neg, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let mut n: i64 = 0;
    for &d in digits.iter().take_while(|d| d.is_ascii_digit()) {
        n = (n * 10 + i64::from(d - b'0')).min(1 << 40);
    }
    let n = if neg { -n } else { n };
    i32::try_from(n).unwrap_or(if neg { i32::MIN } else { i32::MAX })
}

/// `calc_catalogfile`
fn catalog_bits(e: &Entry<'_>) -> u32 {
    (field::CATALOG_FILE..=field::CATALOG_FILE_NTAMD64)
        .filter(|&f| !e.field(f).is_empty())
        .fold(0, |r, f| r | 1 << f)
}

/// `pickcat`: which `CatalogFile*` field's catalog applies (x86's is used
/// on amd64 when there is no amd64 one, as in SDIO).
#[must_use]
pub fn pick_catalog(cats: &dyn Fn(usize) -> bool, arch: Arch) -> Option<usize> {
    if arch == Arch::Amd64 && cats(field::CATALOG_FILE_NTAMD64) {
        Some(field::CATALOG_FILE_NTAMD64)
    } else if cats(field::CATALOG_FILE_NTX86) {
        Some(field::CATALOG_FILE_NTX86)
    } else if cats(field::CATALOG_FILE_NT) {
        Some(field::CATALOG_FILE_NT)
    } else if cats(field::CATALOG_FILE) {
        Some(field::CATALOG_FILE)
    } else {
        None
    }
}

/// `isvalidcat`'s test: do these catalog OS attributes (`2:10.0,2:6.3`)
/// include the target OS?
#[must_use]
pub fn os_attr_allows(os_attr: &[u8], t: &Target) -> bool {
    if os_attr.is_empty() {
        return false;
    }
    let major = if t.major == 11 { 10 } else { t.major };
    let want = format!("2:{major}.{}", t.minor);
    os_attr.windows(want.len()).any(|w| w == want.as_bytes())
}

/// `Hwidmatch::isvalidcat`
fn valid_catalog(e: &Entry<'_>, t: &Target) -> bool {
    let n = pick_catalog(&|f| !e.cat(f).is_empty(), t.arch);
    n.is_some_and(|n| os_attr_allows(e.cat(n), t))
}

/// The device ids a match is computed against.
#[derive(Debug, Clone, Copy)]
pub struct DeviceIds<'a> {
    /// Hardware ids, most specific first, upper case.
    pub hardware: &'a [&'a [u8]],
    /// Compatible ids, most specific first, upper case.
    pub compatible: &'a [&'a [u8]],
}

impl DeviceIds<'_> {
    /// `isvalid_usb30hub` / `isblacklisted`'s `StrStrIW` on the device's
    /// `REG_MULTI_SZ` hardware id list, which only ever sees the first id.
    fn first_hwid_contains(&self, needle: &[u8]) -> bool {
        self.hardware
            .first()
            .is_some_and(|h| contains_ci(h, needle))
    }
}

/// One candidate driver for a device, with SDIO's scores.
#[derive(Debug, Clone)]
pub struct Match<'a> {
    /// Position of the pack in the list given to [`find_matches`].
    pub pack: usize,
    /// The pack's file name (`DP_..._NNNNN.7z`).
    pub pack_name: &'a str,
    /// The index entry.
    pub entry: Entry<'a>,
    /// Matched a device hardware id (`true`) or compatible id.
    pub ishw: bool,
    /// Position of the matched id in the device's list.
    pub dev_pos: i32,
    /// `identifierscore`
    pub identifier_score: i32,
    /// `decorscore`
    pub decor_score: i32,
    /// `markerscore`
    pub marker_score: i32,
    /// `altsectscore`
    pub altsect_score: i32,
    /// `score`
    pub score: u32,
    /// Marked as a duplicate of a better-ranked match.
    pub dup: bool,
}

impl Match<'_> {
    /// `isdrivervalid`
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.altsect_score > 0 && self.decor_score > 0
    }

    /// Whether the catalog's OS attributes include the target OS
    /// (`altsectscore == 2`).
    #[must_use]
    pub fn catalog_valid(&self) -> bool {
        self.altsect_score == 2
    }

    /// `Hwidmatch::cmp`: positive if `self` ranks above `other`.
    fn cmp(&self, other: &Self) -> i64 {
        let d = i64::from(self.altsect_score) - i64::from(other.altsect_score);
        if d != 0 {
            return d;
        }
        // Lower score is better.
        match self.score.cmp(&other.score) {
            std::cmp::Ordering::Less => return 1,
            std::cmp::Ordering::Greater => return -1,
            std::cmp::Ordering::Equal => {}
        }
        match self.entry.version().cmp_date(other.entry.version()) {
            std::cmp::Ordering::Less => return -1,
            std::cmp::Ordering::Greater => return 1,
            std::cmp::Ordering::Equal => {}
        }
        let d = i64::from(self.decor_score) - i64::from(other.decor_score);
        if d != 0 {
            return d;
        }
        i64::from(self.marker_score) - i64::from(other.marker_score)
    }

    /// `isdup`: same INF checksum, hardware id and section.
    fn is_dup_of(&self, other: &Self, other_section: &[u8]) -> bool {
        self.entry.inf_crc() == other.entry.inf_crc()
            && self.entry.hwid() == other.entry.hwid()
            && self.entry.section() == other_section
    }
}

/// Builds one match (the `Hwidmatch` constructor).
fn new_match<'a>(
    pack: usize,
    pack_name: &'a str,
    entry: Entry<'a>,
    dev: &DeviceIds<'_>,
    dev_pos: i32,
    ishw: bool,
    t: &Target,
) -> Match<'a> {
    let identifier_score = identifier_score(dev_pos, ishw, entry.inf_pos());
    let decor_score = decor_score(section_type(&entry.section()), t);
    let marker_score = marker_score(t, entry.inf_path());
    let altsect_score = altsect_score(&entry, pack_name, dev, t, decor_score, marker_score);
    let is_nt = contains_ci(entry.install_picked(), b".nt");
    let score = score(
        catalog_bits(&entry),
        feature(&entry),
        identifier_score,
        t,
        is_nt,
    );
    Match {
        pack,
        pack_name,
        entry,
        ishw,
        dev_pos,
        identifier_score,
        decor_score,
        marker_score,
        altsect_score,
        score,
        dup: false,
    }
}

/// Intel USB 3.0 root hubs SDIO requires for its `intel_4th` folder.
const INTEL_4TH_HUBS: [&str; 17] = [
    "8C31", "8D31", "8C7F", "9C7F", "9C31", "9CB1", "A12F", "A22F", "9D2F", "A2AF", "22B5", "15B5",
    "15B6", "15C1", "15DB", "15D4", "0F35",
];

/// `calc_altsectscore`
fn altsect_score(
    e: &Entry<'_>,
    pack_name: &str,
    dev: &DeviceIds<'_>,
    t: &Target,
    cur_decor: i32,
    marker: i32,
) -> i32 {
    // A more specific section of the same manufacturer applies: not this one.
    for pos in 0..e.section_count() {
        if decor_score(section_type(&e.section_at(pos)), t) > cur_decor {
            return 0;
        }
    }
    let path = e.inf_path();
    // calc_notebook
    if (contains_ci(path, b"_nb\\") || contains_ci(path, b"Touchpad_Mouse\\"))
        && (!t.laptop || t.marker.is_empty() || !contains_ci(path, t.marker.as_bytes()))
    {
        return 0;
    }
    // Packs after 16073 renamed SDIO's Intel USB 3.0 folders.
    let name = pack_name.as_bytes();
    let pack_ver = name
        .windows(2)
        .position(|w| w[0] == b'_' && w[1].is_ascii_digit())
        .map_or(0, |at| atoi(&name[at + 1..]));
    let (intel2, intel4): (&[u8], &[u8]) = if pack_ver > 16073 {
        (b"intel_sdi_2nd\\", b"intel_sdi_4th\\")
    } else {
        (b"intel_2nd\\", b"intel_4th\\")
    };
    let hub = |pid: &str| format!("IUSB3\\ROOT_HUB30&VID_8086&PID_{pid}");
    if contains_ci(path, intel2) && !dev.first_hwid_contains(hub("1E31").as_bytes()) {
        return 0;
    }
    if contains_ci(path, intel4)
        && !INTEL_4TH_HUBS
            .iter()
            .any(|pid| dev.first_hwid_contains(hub(pid).as_bytes()))
    {
        return 0;
    }
    if (contains_ci(path, b"matchver\\")
        || contains_ci(path, b"L\\Realtek\\")
        || contains_ci(path, b"L\\R\\"))
        && !valid_version_for(e.version(), t)
    {
        return 0;
    }
    if dev.first_hwid_contains(b"VEN_168C&DEV_002B&SUBSYS_30A117AA")
        && contains_ci(&e.section(), b"Realtek")
    {
        return 0;
    }
    if contains_ci(path, b"matchmarker\\") && marker & 7 != 7 {
        return 0;
    }
    if contains_ci(path, b"tweak") || contains_ci(e.inf_name(), b"tweak") {
        return 1;
    }
    if valid_catalog(e, t) { 2 } else { 1 }
}

/// `isvalid_ver`: SDIO's convention for drivers whose first version part
/// names the OS.
fn valid_version_for(v: &SdioVersion, t: &Target) -> bool {
    match v.v[0] {
        5 => t.major == 5,
        6 => t.major != 5,
        106 => t.major == 6 && t.minor == 0,
        _ => true,
    }
}

/// All matches for a device across `packs` (name, index), best first, with
/// duplicates marked: `Devicematch` construction + `MatcherImp::sort`.
#[must_use]
pub fn find_matches<'a>(
    packs: &[(&'a str, &'a Index)],
    dev: &DeviceIds<'_>,
    t: &Target,
) -> Vec<Match<'a>> {
    let mut out = Vec::new();
    for (ishw, ids) in [(true, dev.hardware), (false, dev.compatible)] {
        for (pos, id) in ids.iter().enumerate() {
            let dev_pos = i32::try_from(pos).unwrap_or(i32::MAX);
            for (p, (name, index)) in packs.iter().enumerate() {
                for &h in index.find(id) {
                    if let Some(e) = index.entry(h) {
                        out.push(new_match(p, name, e, dev, dev_pos, ishw, t));
                    }
                }
            }
        }
    }
    sort(&mut out);
    out
}

/// `MatcherImp::sort`: selection sort (not stable; kept for identical tie
/// order), then mark duplicates.
fn sort(m: &mut [Match<'_>]) {
    let n = m.len();
    for i in 0..n.saturating_sub(1) {
        let mut best = i;
        for j in i + 1..n {
            if m[best].cmp(&m[j]) < 0 {
                best = j;
            }
        }
        m.swap(i, best);
    }
    for i in 0..n.saturating_sub(1) {
        if m[i].dup {
            continue;
        }
        let sect = m[i].entry.section();
        for j in i + 1..n {
            if !m[j].dup && m[j].is_dup_of(&m[i], &sect) {
                m[j].dup = true;
            }
        }
    }
}

/// SDIO's default view (`Manager::filter` with "show one"): the first
/// valid, non-duplicate match; for a device that has a working driver, only
/// one whose catalog is valid for this OS.
#[must_use]
pub fn pick<'m, 'a>(matches: &'m [Match<'a>], device_working: bool) -> Option<&'m Match<'a>> {
    matches
        .iter()
        .find(|m| m.is_valid() && !m.dup && (!device_working || m.catalog_valid()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Target {
        Target::windows_x64(22631)
    }

    #[test]
    fn identifier_scores() {
        assert_eq!(identifier_score(0, true, 0), 0);
        assert_eq!(identifier_score(2, true, 1), 0x1102);
        assert_eq!(identifier_score(1, false, 0), 0x2001);
        assert_eq!(identifier_score(3, false, 2), 0x3203);
    }

    #[test]
    fn section_types() {
        let id = |s: &str| section_type(s.as_bytes()).map(|i| NTS[i]);
        assert_eq!(id("models"), None);
        assert_eq!(id("models.ntamd64"), Some("ntamd64"));
        assert_eq!(id("models.NTamd64.10.0"), Some("ntamd64.10.0"));
        // Product type and suite mask are dropped, build kept.
        assert_eq!(
            id("models.ntamd64.10.0.1.0x0.22000"),
            Some("ntamd64.10.0...22000")
        );
        assert_eq!(
            id("models.ntamd64.10.0...19041"),
            Some("ntamd64.10.0...19041")
        );
        assert_eq!(id("models.nt"), Some("nt"));
        assert_eq!(id("models.ntfoo"), None);
        assert_eq!(id("models.ntamd64.10.0...99999"), None);
    }

    #[test]
    fn decoration_scores() {
        let d = |s: &str| decor_score(section_type(s.as_bytes()), &t());
        assert_eq!(d("m"), 1);
        assert_eq!(d("m.nt"), 10);
        assert_eq!(d("m.ntx86"), 0);
        assert_eq!(d("m.ntamd64"), 100);
        assert_eq!(d("m.ntamd64.6.1"), 161);
        assert_eq!(d("m.ntamd64.10.0"), 164);
        assert_eq!(d("m.ntamd64.10.0...22000"), 165);
        assert_eq!(d("m.ntarm64.10.0"), 0);
        // Needs a newer build than the target.
        assert_eq!(
            decor_score(section_type(b"m.ntamd64.10.0...26100"), &t()),
            0
        );
        assert_eq!(
            decor_score(
                section_type(b"m.ntamd64.10.0...26100"),
                &Target::windows_x64(26100)
            ),
            165
        );
    }

    #[test]
    fn marker_scores() {
        assert_eq!(marker_score(&t(), b"realtek\\"), 0);
        // "all10" is listed as 6.4 and as 10.0; SDIO takes the max of each
        // part (10.4), which is neither equal to nor below 10.0.
        assert_eq!(marker_score(&t(), b"asix\\all10\\x\\"), 1 | 4);
        assert_eq!(marker_score(&t(), b"asix\\10x64\\x\\"), 1 | 4 | 16);
        assert_eq!(marker_score(&t(), b"asix\\allx64\\x\\"), 1 | 2 | 4 | 16);
        assert_eq!(marker_score(&t(), b"abc\\allarm64\\x\\"), 1 | 2);
    }

    #[test]
    fn scores() {
        use field::{CATALOG_FILE, CATALOG_FILE_NTAMD64, CATALOG_FILE_NTX86};
        assert_eq!(
            score(1 << CATALOG_FILE_NTAMD64, 0xFF, 0, &t(), true),
            0x00FF_0000
        );
        assert_eq!(score(1 << CATALOG_FILE, 0, 3, &t(), false), 3);
        assert_eq!(
            score(1 << CATALOG_FILE_NTX86, 0, 0, &t(), true),
            0x8000_0000
        );
        assert_eq!(score(0, 0, 0, &t(), false), 0xC000_0000);
    }

    #[test]
    fn markers() {
        assert_eq!(notebook_marker(None), "OEM_nb");
        assert_eq!(notebook_marker(Some("Dell Inc.")), "Dell_nb");
        assert_eq!(notebook_marker(Some("Hewlett-Packard")), "HP_nb");
        // "nec" is in two filters; the later one (NEC) wins.
        assert_eq!(notebook_marker(Some("NEC Corporation")), "NEC_nb");
        assert_eq!(notebook_marker(Some("Acme")), "OEM_nb");
    }

    #[test]
    fn os_attr() {
        assert!(os_attr_allows(b"2:6.1,2:10.0", &t()));
        assert!(!os_attr_allows(b"2:5.1,2:6.2", &t()));
        assert!(!os_attr_allows(b"", &t()));
    }

    #[test]
    fn target_for_system_uses_chassis_and_vendor() {
        let t = Target::for_system(Some(22631), Some(true), Some("Dell Inc."));
        assert_eq!(t.build, 22631);
        assert!(t.laptop);
        assert_eq!(t.marker, notebook_marker(Some("Dell Inc.")));
        assert_ne!(t.marker, notebook_marker(None));
        let unknown = Target::for_system(None, None, None);
        assert_eq!(unknown, Target::windows_x64(26100));
    }
}
