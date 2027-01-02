//! Policy: which candidates may be offered, and why.
//!
//! The helper enforces this too (PLAN §3: "where policy is enforced, not the
//! UI"); the UI only uses it to show the same answer early.
//!
//! # Ranking
//! Windows picks a driver by its rank, lowest first: **match quality**
//! (hardware ids before compatible ids, earlier positions first; every
//! Microsoft signature scores alike), then **date**, then **version**. We
//! offer a candidate only if it would outrank the installed driver under
//! that order, with these deliberate deviations, each stricter than Windows:
//!
//! - **Never older.** A candidate with an older date than the installed
//!   driver is never offered, even with a better match or signature
//!   (UniGetUI #6016: Windows Update offering a 2017 driver over a 2022
//!   one). The only exception is a device without a working driver.
//! - **Generic ids don't replace working drivers.** A candidate that
//!   matches only an id naming a kind of device rather than a product
//!   ([`HardwareId::is_generic`]: class and usage ids, standard `PNP` ids;
//!   Windows lists `HID_DEVICE_UP:FF00_U:0001` and `*PNP0103` among the
//!   *hardware* ids) is offered only for a device with no working driver.
//!   Whether an id is a hardware or a compatible id doesn't decide this:
//!   `PCI\VEN_10DE&DEV_1C03` is a compatible id that names the product.
//! - **Inbox drivers count.** Windows' own drivers carry the placeholder
//!   date 2006-06-21, so their version is what they are compared by: a
//!   vendor driver with a lower version is older (an Intel 2008 INF,
//!   7.0.1.1011, does not replace Windows' 10.0.26100 HPET driver). A vendor
//!   driver replaces one only on a better kind of match: the inbox driver
//!   matched a generic id (a class driver such as HD Audio on
//!   `HDAUDIO\FUNC_01`) and the vendor's names the product
//!   ([`OfferReason::ReplacesGeneric`]). Not for boot-critical storage:
//!   Windows' AHCI driver on `PCI\CC_010601` is compared by version, so
//!   AMD's 2015 AHCI driver 1.3.1.276 never replaces 10.0.26100's.
//! - Between two **candidates**, WHQL ranks above attestation-signed
//!   (Windows treats them alike), after match quality. Against the
//!   **installed** driver they tie: SetupAPI scores an installed
//!   attestation-signed driver as WHQL, so the installed side can't be told
//!   apart and a vendor's newer attestation-signed driver must not lose to
//!   its own older one.
//! - **"Same driver, better signature"** is offered only when the installed
//!   driver is unsigned or attestation-signed and the candidate is WHQL by
//!   its source's own word ([`CandidateSource::signer_known`]); signatures
//!   Detent only assumes before download (Windows Update, the catalog,
//!   packs, depots) never make the same version "better".
//! - Sentinel dates (2006-06-21 inbox, 1968/1970 Intel placeholders) carry no
//!   information: a sentinel-dated candidate never wins on date; an installed
//!   driver with a sentinel date is compared by version, unless the
//!   candidate is a better kind of match (above).
//! - A candidate whose date is unknown (e.g. an unparseable Windows Update
//!   title) is never considered newer, unless it comes from the installed
//!   driver's vendor: then its version decides (Intel's feed has versions
//!   but no `DriverVer` dates). The vendor is the provider's first word,
//!   so "Intel" and "Intel Corporation" are one vendor.
//! - **NVIDIA's dates are release dates**, up to months after the INF's own
//!   `DriverVer` date: the driver that is installed would look older than
//!   the very same one on offer. A later date from NVIDIA's own list
//!   (directly or through a depot) therefore proves nothing; over an
//!   installed NVIDIA driver the version decides.
//! - Unknown or missing signatures are never offered. An installed driver
//!   whose signature Detent could not read (`Unknown`) does not make every
//!   candidate "better signed": the signature step is then a tie.
//! - **Extension drivers** (`Class=Extension`) add to the function driver
//!   instead of replacing it. A candidate extension is compared only with an
//!   installed extension from the same provider; with none, it is offered as
//!   a new extension ([`OfferReason::AddsExtension`]), never ranked against
//!   (or shown as a downgrade of) the function driver. A device can have one
//!   function-driver offer and one extension offer at the same time.
//! - A **depot** (the person's own driver server) repackages upstream
//!   drivers like a driver pack, so its candidates are held to the pack
//!   rules for boot-critical storage (Windows Update only) and firmware
//!   (never). Unlike packs, it may update devices that already work.
//! - The same source item offered for several identical devices gets a
//!   device-qualified id ([`CandidateId::for_device`]) in
//!   [`evaluate_all`], so each device is its own batch item.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    category::Category,
    device::{
        Candidate, CandidateSource, Device, InstalledDriver, MatchRank, SignerClass, SourceKind,
    },
    effect::{LeftOut, PackageEffect, is_placeholder_device_name},
    ids::{CandidateId, DeviceInstanceId, HardwareId},
    version::{DriverDate, DriverVersion},
};

/// Policy tiers (PLAN §3), in install order.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Everything else.
    #[default]
    Normal,
    /// Network adapters: installed after all downloads finish; warns over Remote Desktop.
    Network,
    /// Storage controllers and disks: Windows Update only, installed last, restore point required.
    BootCriticalStorage,
    /// UEFI / device firmware: never in "Update all"; AC power; cannot be undone.
    Firmware,
}

/// Why a candidate is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfferReason {
    /// The device has no working driver.
    MissingDriver,
    /// Newer date (or same date, higher version).
    Newer,
    /// Same date/version, stronger signature (e.g. WHQL over attestation).
    BetterSignature,
    /// Same date/version, more specific hardware-id match.
    BetterMatch,
    /// Replaces a generic driver (inbox or placeholder-dated, matched on a
    /// generic id) with a vendor driver for the product's own id.
    ReplacesGeneric,
    /// An extension driver the device does not have yet (it adds to the
    /// function driver, which stays).
    AddsExtension,
}

/// Why a candidate is not offered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "reason", content = "detail")]
pub enum RejectReason {
    /// The candidate names a different device.
    WrongDevice,
    /// On Microsoft's vulnerable-driver blocklist or Detent's own blocklist.
    Blocklisted(String),
    /// Signature unknown or unsigned.
    UntrustedSignature,
    /// Weaker signature than the installed driver.
    WeakerSignature,
    /// Matches a less specific id than the installed driver.
    WorseMatch,
    /// Matches only a generic id ([`HardwareId::is_generic`]), and the
    /// device has a working driver.
    GenericMatch,
    /// Date unknown (e.g. unparseable title): never newer.
    UnknownDate,
    /// Placeholder date: never wins on date.
    SentinelDate,
    /// Older than the installed driver.
    Older,
    /// Same or lower version at the same date.
    NotNewer,
    /// Boot-critical storage drivers come from Windows Update only (refused
    /// from driver packs and depots).
    StorageFromPack,
    /// Driver packs are offered for missing / problem devices only (default).
    PackForWorkingDevice,
    /// Name-only (null) INF on a device that already has a working driver.
    NameOnly,
}

/// Verdict for one candidate.
pub type Verdict = Result<OfferReason, RejectReason>;

/// User-adjustable policy options (hidden settings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PolicyOptions {
    /// Offer pack drivers for devices that already work. Default `false`.
    pub packs_for_working_devices: bool,
}

/// A bad driver/device pair. Fields left `None` match anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockEntry {
    /// Device hardware-id prefix (upper case), e.g. `PCI\VEN_10EC&DEV_8168`.
    pub hardware_id_prefix: Option<String>,
    /// Provider (case-insensitive).
    pub provider: Option<String>,
    /// Inclusive version range.
    pub versions: Option<(DriverVersion, DriverVersion)>,
    /// Shown to the user.
    pub reason: String,
}

/// Blocked driver/device pairs: Microsoft's vulnerable-driver list plus Detent's
/// signed, remotely updated list. Fetching and signature checks live elsewhere;
/// this is the matcher.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocklist {
    /// Entries.
    pub entries: Vec<BlockEntry>,
}

impl Blocklist {
    /// The first entry blocking `candidate` on `device`.
    #[must_use]
    pub fn find(&self, device: &Device, candidate: &Candidate) -> Option<&BlockEntry> {
        self.entries.iter().find(|e| {
            let hw_ok = e.hardware_id_prefix.as_ref().is_none_or(|p| {
                let p = p.to_ascii_uppercase();
                device
                    .hardware_ids
                    .iter()
                    .chain(&device.compatible_ids)
                    .any(|h: &HardwareId| h.as_str().starts_with(&p))
            });
            // A candidate that doesn't say its provider or version can't
            // prove it is outside an entry's provider or version range: it
            // stays blocked (fail closed).
            let prov_ok = e.provider.as_ref().is_none_or(|p| {
                candidate
                    .provider
                    .as_ref()
                    .is_none_or(|cp| cp.eq_ignore_ascii_case(p))
            });
            let ver_ok = e
                .versions
                .is_none_or(|(lo, hi)| candidate.version.is_none_or(|v| (lo..=hi).contains(&v)));
            hw_ok && prov_ok && ver_ok
        })
    }
}

/// Effective policy tier for `(device, candidate)`: if the candidate's own
/// setup class is stricter (e.g. a `Firmware` or `SCSIAdapter` INF targeting a
/// device that has no class GUID yet), the stricter tier applies.
fn effective_tier(device: &Device, candidate: &Candidate) -> Tier {
    device.tier().max(crate::category::tier_for(
        candidate.class_guid.as_ref(),
        None,
    ))
}

/// Decides whether `candidate` should be offered for `device`.
pub fn evaluate(
    device: &Device,
    candidate: &Candidate,
    blocklist: &Blocklist,
    options: PolicyOptions,
) -> Verdict {
    if candidate.device != device.instance_id {
        return Err(RejectReason::WrongDevice);
    }
    if let Some(entry) = blocklist.find(device, candidate) {
        return Err(RejectReason::Blocklisted(entry.reason.clone()));
    }
    if candidate.signer.trust() == 0 {
        return Err(RejectReason::UntrustedSignature);
    }
    let tier = effective_tier(device, candidate);
    let kind = candidate.source.kind();
    let from_pack = kind == SourceKind::Pack;
    // A depot, or Detent itself without one, slices vendor packages and
    // SDIO packs into bundles: the same limits as packs for storage and
    // firmware, but working devices may be updated.
    let repackaged = from_pack || matches!(kind, SourceKind::Depot | SourceKind::Upstream);
    if repackaged && tier == Tier::BootCriticalStorage {
        return Err(RejectReason::StorageFromPack);
    }
    if repackaged && tier == Tier::Firmware {
        return Err(RejectReason::Blocklisted(match kind {
            SourceKind::Pack => "firmware updates cannot come from driver packs".into(),
            SourceKind::Depot => "firmware updates cannot come from a driver server".into(),
            _ => "firmware updates come from Windows Update only".into(),
        }));
    }
    if candidate.is_extension() {
        if from_pack && !options.packs_for_working_devices && !device.needs_driver() {
            return Err(RejectReason::PackForWorkingDevice);
        }
        return match installed_extension(device, candidate) {
            Some(ext) => rank_on(device, ext, candidate),
            None => Ok(OfferReason::AddsExtension),
        };
    }
    if device.needs_driver() {
        return Ok(OfferReason::MissingDriver);
    }
    if from_pack && !options.packs_for_working_devices {
        return Err(RejectReason::PackForWorkingDevice);
    }
    if candidate.effect == PackageEffect::NameOnly {
        return Err(RejectReason::NameOnly);
    }
    match &device.installed {
        Some(installed) => rank_on(device, installed, candidate),
        None => Ok(OfferReason::MissingDriver),
    }
}

/// The device's installed extension INF from the candidate's provider: the
/// one an extension candidate replaces (or `None`: it adds one).
#[must_use]
pub fn installed_extension<'d>(device: &'d Device, c: &Candidate) -> Option<&'d InstalledDriver> {
    let provider = c.provider.as_deref()?;
    device
        .extensions
        .iter()
        .find(|e| e.provider.eq_ignore_ascii_case(provider))
}

/// How specific a driver's match on a device is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchKind {
    /// An id that names the product (`PCI\VEN_10DE&DEV_1C03`, which
    /// Windows lists among the compatible ids, counts).
    Specific,
    /// A generic id ([`HardwareId::is_generic`]), hardware or compatible.
    Generic,
    /// Not known (no match rank, or no device to look the id up in).
    Unknown,
}

fn match_kind(device: Option<&Device>, rank: Option<MatchRank>) -> MatchKind {
    let id = match (device, rank) {
        (Some(d), Some(MatchRank::HardwareId(i))) => d.hardware_ids.get(usize::from(i)),
        (Some(d), Some(MatchRank::CompatibleId(i))) => d.compatible_ids.get(usize::from(i)),
        _ => None,
    };
    match id {
        Some(id) if id.is_generic() => MatchKind::Generic,
        Some(_) => MatchKind::Specific,
        None => MatchKind::Unknown,
    }
}

/// Whether two INF providers are one vendor: the same first word, case
/// ignored ("Intel" and "Intel Corporation", "Realtek" and "Realtek
/// Semiconductor Corp.").
fn same_vendor(a: &str, b: &str) -> bool {
    let first = |s: &str| {
        s.split(|ch: char| !ch.is_alphanumeric())
            .find(|w| !w.is_empty())
            .map(str::to_ascii_lowercase)
    };
    first(a).is_some_and(|w| Some(w) == first(b))
}

/// Compares a candidate with the installed driver of a working device (see
/// module docs), knowing the match ranks but not the device's ids, so
/// without the generic-id rules. [`evaluate`] uses [`rank_on`].
pub fn rank(installed: &InstalledDriver, c: &Candidate) -> Verdict {
    rank_kinds(installed, c, None)
}

/// [`rank`] for `device`, whose ids tell generic hardware ids apart.
pub fn rank_on(device: &Device, installed: &InstalledDriver, c: &Candidate) -> Verdict {
    rank_kinds(installed, c, Some(device))
}

/// Whether the candidate's date is when NVIDIA released it, not its INF's
/// date (module docs).
fn has_release_date(c: &Candidate) -> bool {
    match &c.source {
        CandidateSource::Nvidia { .. } => true,
        CandidateSource::Depot { upstream, .. } => upstream == "nvidia",
        _ => false,
    }
}

fn rank_kinds(installed: &InstalledDriver, c: &Candidate, device: Option<&Device>) -> Verdict {
    use std::cmp::Ordering::{Equal, Greater, Less};

    // A storage controller on Windows' own driver is not "replaced as
    // generic": versions decide (module docs).
    let storage = match device {
        Some(d) => effective_tier(d, c),
        None => crate::category::tier_for(c.class_guid.as_ref(), None),
    } == Tier::BootCriticalStorage;

    if c.signer.trust() == 0 {
        return Err(RejectReason::UntrustedSignature);
    }
    // 1. Match quality (only when both are known; smaller MatchRank is
    //    better), as Windows ranks first.
    let matched = match (c.match_rank, installed.match_rank) {
        (Some(cm), Some(im)) => im.cmp(&cm), // Greater = candidate better
        _ => Equal,
    };
    if matched == Less {
        return Err(RejectReason::WorseMatch);
    }
    let c_kind = match_kind(device, c.match_rank);
    if c_kind == MatchKind::Generic {
        return Err(RejectReason::GenericMatch);
    }
    // The installed driver matched a generic id, the candidate one naming
    // the product: a generic driver would make way for the device's own.
    let better_kind = match_kind(device, installed.match_rank) == MatchKind::Generic
        && c_kind == MatchKind::Specific;
    // 2. Signature. An installed signature we could not read is a tie, not
    //    a reason to call every candidate better signed.
    //    WHQL and attestation compare equal here, as Windows ranks them: the
    //    installed side comes from SetupAPI, which scores both as WHQL, while
    //    candidates are classed from their certificate's EKUs (module docs).
    let windows_trust = |s: SignerClass| match s {
        SignerClass::Attestation => SignerClass::Whql.trust(),
        s => s.trust(),
    };
    let sig = if installed.signer == SignerClass::Unknown {
        Equal
    } else {
        windows_trust(c.signer).cmp(&windows_trust(installed.signer))
    };
    if sig == Less {
        return Err(RejectReason::WeakerSignature);
    }
    // The same driver is "better signed" only by the source's own word, and
    // only over an unsigned or attestation-signed one (module docs).
    let better_signed = matches!(
        installed.signer,
        SignerClass::Unsigned | SignerClass::Attestation
    ) && c.signer == SignerClass::Whql
        && c.source.signer_known();
    let strictly_better = || {
        if better_signed {
            Ok(OfferReason::BetterSignature)
        } else if matched == Greater {
            Ok(OfferReason::BetterMatch)
        } else {
            Err(RejectReason::NotNewer)
        }
    };
    let compare_versions = |unknown_as_not_newer: bool| match (c.version, installed.version) {
        (Some(cv), Some(iv)) => match cv.cmp(&iv) {
            Greater => Ok(OfferReason::Newer),
            Equal => strictly_better(),
            Less => Err(RejectReason::NotNewer),
        },
        _ if unknown_as_not_newer => Err(RejectReason::NotNewer),
        _ => Err(RejectReason::UnknownDate),
    };

    let same_provider = c
        .provider
        .as_deref()
        .is_some_and(|p| same_vendor(p, &installed.provider));
    // 3. Date, with sentinels. Without one, only the vendor's own version
    //    numbers can tell.
    let Some(c_date) = c.date else {
        return if same_provider {
            compare_versions(false)
        } else {
            Err(RejectReason::UnknownDate)
        };
    };
    let i_sentinel = installed.date.map(DriverDate::sentinel);
    match (c_date.sentinel(), i_sentinel) {
        // Both placeholder-dated (e.g. Intel INF 1968 over Intel INF 1968): versions decide.
        (Some(cs), Some(Some(is))) if cs == is => compare_versions(false),
        // A placeholder-dated candidate never beats anything on date.
        (Some(_), _) => Err(RejectReason::SentinelDate),
        // Installed has no meaningful date.
        (None, None | Some(Some(_))) => {
            let generic =
                matches!(i_sentinel, Some(Some(_))) || installed.signer == SignerClass::Inbox;
            if same_provider {
                compare_versions(false)
            } else if generic && better_kind && !storage {
                Ok(OfferReason::ReplacesGeneric)
            } else if generic {
                // Windows' own (or a placeholder) driver for this very id:
                // its version is the only real information (module docs).
                compare_versions(true)
            } else {
                // Unknown installed date, different provider: we can't prove it's newer.
                Err(RejectReason::UnknownDate)
            }
        }
        (None, Some(None)) => {
            let i_date = installed.date.unwrap_or(c_date);
            match c_date.cmp(&i_date) {
                Less => Err(RejectReason::Older),
                Greater if same_provider && has_release_date(c) => compare_versions(false),
                Greater => Ok(OfferReason::Newer),
                Equal => compare_versions(true),
            }
        }
    }
}

/// A candidate that passed policy, ready for the UI list and batch planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferedUpdate {
    /// The candidate.
    pub candidate: Candidate,
    /// Device name (untrusted text, copied for display).
    pub device_name: crate::device::UntrustedText,
    /// The installed driver's version, for "566.36 → 581.42". For an
    /// extension candidate: the installed extension it replaces (same
    /// provider), `None` when it adds one.
    pub installed_version: Option<DriverVersion>,
    /// UI group.
    pub category: Category,
    /// Policy tier.
    pub tier: Tier,
    /// Why it's offered.
    pub reason: OfferReason,
}

impl OfferedUpdate {
    /// Why this offer is left out of "Install all" by default, if it is.
    /// Explicit choices (`Selection::Only`, or clicking Include in the UI)
    /// can still install it.
    #[must_use]
    pub fn left_out(&self) -> Option<LeftOut> {
        if self.tier == Tier::Firmware {
            Some(LeftOut::Firmware)
        } else if self.candidate.effect == PackageEffect::InboxWrapper
            && self.reason != OfferReason::MissingDriver
        {
            Some(LeftOut::AddsSoftware)
        } else {
            None
        }
    }

    /// Best human-facing name for this offer: the package's per-model title
    /// when replacing a generic inbox driver or filling a placeholder
    /// unknown-device name from a per-model source (SDIO or local packs),
    /// otherwise Windows' own device name (`device_name`).
    #[must_use]
    pub fn display_name(&self) -> &str {
        let has_model_title = match &self.candidate.source {
            CandidateSource::Pack { .. } => true,
            CandidateSource::Depot { upstream, .. }
            | CandidateSource::Upstream { upstream, .. } => upstream == "sdio",
            _ => false,
        };
        let prefer_title = has_model_title
            && (self.reason == OfferReason::ReplacesGeneric
                || (self.reason == OfferReason::MissingDriver
                    && is_placeholder_device_name(self.device_name.as_str())));
        let title = self.candidate.title.as_str().trim();
        if prefer_title && !title.is_empty() {
            title
        } else {
            self.device_name.as_str()
        }
    }

    /// Whether installing this offer is likely to require a restart (the
    /// source's own flag, plus Display drivers, boot-critical storage, and
    /// firmware).
    #[must_use]
    pub fn reboot_likely(&self) -> bool {
        self.candidate.reboot_likely
            || self.category == Category::Display
            || matches!(self.tier, Tier::BootCriticalStorage | Tier::Firmware)
    }
}

/// Result of evaluating every candidate from a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evaluation {
    /// At most one offer per device (the best), in input order.
    pub offered: Vec<OfferedUpdate>,
    /// Everything else, with the reason.
    pub rejected: Vec<(CandidateId, RejectReason)>,
}

/// Gives candidates that share an id across different devices (one source
/// item for several identical devices) device-qualified ids
/// ([`CandidateId::for_device`]). Ids used by one device stay as they are.
#[must_use]
pub fn qualify_shared_ids(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    let mut devices_of: BTreeMap<String, std::collections::BTreeSet<DeviceInstanceId>> =
        BTreeMap::new();
    for c in &candidates {
        devices_of
            .entry(c.id.base().to_owned())
            .or_default()
            .insert(c.device.clone());
    }
    for c in &mut candidates {
        if devices_of.get(c.id.base()).is_some_and(|d| d.len() > 1) {
            c.id = c.id.for_device(&c.device);
        }
    }
    candidates
}

/// Compares two valid competing candidates for the same device under the same
/// ranking order used by [`rank`]: match quality (when both are known) →
/// signature trust → real non-sentinel date → version. Returns `(a_beats_b, reason)`
/// where `reason` explains why the loser was dropped.
fn compare_candidates(a: &Candidate, b: &Candidate) -> (bool, RejectReason) {
    use std::cmp::Ordering::{Equal, Greater, Less};
    if let (Some(am), Some(bm)) = (a.match_rank, b.match_rank) {
        // Smaller MatchRank is better.
        match bm.cmp(&am) {
            Greater => return (true, RejectReason::WorseMatch),
            Less => return (false, RejectReason::WorseMatch),
            Equal => {}
        }
    }
    match a.signer.trust().cmp(&b.signer.trust()) {
        Greater => return (true, RejectReason::WeakerSignature),
        Less => return (false, RejectReason::WeakerSignature),
        Equal => {}
    }
    let real_date = |d: Option<DriverDate>| d.filter(|d| d.sentinel().is_none());
    match real_date(a.date).cmp(&real_date(b.date)) {
        Greater => return (true, RejectReason::NotNewer),
        Less => return (false, RejectReason::NotNewer),
        Equal => {}
    }
    (a.version > b.version, RejectReason::NotNewer)
}

/// Evaluates candidates against the device list; keeps the best offer per
/// device (and, separately, the best extension offer per device).
#[must_use]
pub fn evaluate_all(
    devices: &[Device],
    candidates: impl IntoIterator<Item = Candidate>,
    blocklist: &Blocklist,
    options: PolicyOptions,
) -> Evaluation {
    let by_id: BTreeMap<&DeviceInstanceId, &Device> =
        devices.iter().map(|d| (&d.instance_id, d)).collect();
    let candidates = qualify_shared_ids(candidates.into_iter().collect());
    let mut out = Evaluation::default();
    // One offer per (device, function driver or extension).
    let mut best: BTreeMap<(DeviceInstanceId, bool), usize> = BTreeMap::new();
    for c in candidates {
        let Some(device) = by_id.get(&c.device) else {
            out.rejected.push((c.id.clone(), RejectReason::WrongDevice));
            continue;
        };
        match evaluate(device, &c, blocklist, options) {
            Err(r) => out.rejected.push((c.id.clone(), r)),
            Ok(reason) => {
                let offer = OfferedUpdate {
                    device_name: device.name.clone(),
                    installed_version: if c.is_extension() {
                        installed_extension(device, &c).and_then(|i| i.version)
                    } else {
                        device.installed.as_ref().and_then(|i| i.version)
                    },
                    category: device.category(),
                    tier: effective_tier(device, &c),
                    reason,
                    candidate: c,
                };
                let key = (
                    offer.candidate.device.clone(),
                    offer.candidate.is_extension(),
                );
                if let Some(&i) = best.get(&key) {
                    let prev = &out.offered[i];
                    let (beats, drop_reason) =
                        compare_candidates(&offer.candidate, &prev.candidate);
                    let (keep, drop) = if beats {
                        (offer, prev.clone())
                    } else {
                        (prev.clone(), offer)
                    };
                    out.rejected.push((drop.candidate.id.clone(), drop_reason));
                    out.offered[i] = keep;
                } else {
                    best.insert(key, out.offered.len());
                    out.offered.push(offer);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        device::{MatchRank, UntrustedText},
        ids::{ClassGuid, DepotOfferId, ManifestId, UpdateId},
        version::DriverDate,
    };

    fn date(s: &str) -> DriverDate {
        DriverDate::parse(s).unwrap()
    }
    fn ver(s: &str) -> DriverVersion {
        s.parse().unwrap()
    }

    fn installed(d: &str, v: &str, signer: SignerClass) -> InstalledDriver {
        InstalledDriver {
            inf_name: "oem1.inf".into(),
            provider: "Contoso".into(),
            version: Some(ver(v)),
            date: Some(date(d)),
            signer,
            match_rank: Some(MatchRank::HardwareId(1)),
        }
    }

    fn device(class: &str, inst: Option<InstalledDriver>) -> Device {
        Device {
            instance_id: DeviceInstanceId::new(r"PCI\VEN_1234&DEV_5678\0").unwrap(),
            hardware_ids: vec![HardwareId::new(r"PCI\VEN_1234&DEV_5678").unwrap()],
            compatible_ids: vec![],
            class_guid: None,
            class_name: Some(class.into()),
            name: UntrustedText::new("Test device"),
            manufacturer: None,
            installed: inst,
            problem_code: None,
            extensions: Vec::new(),
        }
    }

    fn wu(d: Option<&str>, v: Option<&str>, signer: SignerClass) -> Candidate {
        let source = CandidateSource::WindowsUpdate {
            update_id: UpdateId::new("0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b").unwrap(),
            revision: 1,
        };
        Candidate {
            id: source.candidate_id(),
            device: DeviceInstanceId::new(r"PCI\VEN_1234&DEV_5678\0").unwrap(),
            source,
            version: v.map(ver),
            date: d.map(date),
            provider: Some("Contoso".into()),
            size_bytes: 1,
            signer,
            match_rank: Some(MatchRank::HardwareId(1)),
            class_guid: None::<ClassGuid>,
            title: UntrustedText::new("Contoso - Display - 1.0"),
            reboot_likely: false,
            effect: PackageEffect::Unknown,
        }
    }

    fn pack(c: Candidate) -> Candidate {
        let source = CandidateSource::Pack {
            pack: "DP_Test.7z".into(),
            inf_path: "x/y.inf".into(),
            manifest_id: ManifestId::new("dp-test-y").unwrap(),
        };
        Candidate {
            id: source.candidate_id(),
            source,
            ..c
        }
    }

    const W: SignerClass = SignerClass::Whql;
    const A: SignerClass = SignerClass::Attestation;

    #[test]
    fn newer_date_is_offered() {
        let i = installed("2024-01-01", "1.0.0.0", W);
        assert_eq!(
            rank(&i, &wu(Some("2024-06-01"), Some("1.1"), W)),
            Ok(OfferReason::Newer)
        );
    }

    #[test]
    fn date_beats_version() {
        // Windows ranks by date before version: newer date, lower version still wins.
        let i = installed("2024-01-01", "30.0.0.0", W);
        assert_eq!(
            rank(&i, &wu(Some("2024-06-01"), Some("27.0"), W)),
            Ok(OfferReason::Newer)
        );
    }

    #[test]
    fn same_date_higher_version_is_offered() {
        let i = installed("2024-01-01", "1.0.0.0", W);
        assert_eq!(
            rank(&i, &wu(Some("2024-01-01"), Some("1.0.0.1"), W)),
            Ok(OfferReason::Newer)
        );
        assert_eq!(
            rank(&i, &wu(Some("2024-01-01"), Some("1.0.0.0"), W)),
            Err(RejectReason::NotNewer)
        );
    }

    #[test]
    fn unigetui_6016_older_driver_from_windows_update_is_rejected() {
        // WU offered a 2017 driver while a 2022 one was installed.
        let i = installed("2022-05-10", "27.20.100.9999", W);
        let c = wu(Some("2017-03-01"), Some("21.20.16.4590"), W);
        assert_eq!(rank(&i, &c), Err(RejectReason::Older));
    }

    #[test]
    fn older_date_rejected_even_with_better_signature() {
        let i = installed("2022-05-10", "2.0", SignerClass::Authenticode);
        assert_eq!(
            rank(&i, &wu(Some("2021-01-01"), Some("3.0"), W)),
            Err(RejectReason::Older)
        );
    }

    #[test]
    fn whql_and_attestation_tie_against_the_installed_driver() {
        // SetupAPI scores an installed attestation-signed driver as WHQL: a
        // vendor's newer attested driver replaces its older one (REVIEW M17).
        let i = installed("2024-01-01", "1.0", W);
        assert_eq!(
            rank(&i, &wu(Some("2025-01-01"), Some("2.0"), A)),
            Ok(OfferReason::Newer)
        );
        // A tie on signature is not "better signed": same date and version is not newer.
        let i = installed("2024-01-01", "1.0", A);
        assert_eq!(
            rank(&i, &wu(Some("2024-01-01"), Some("1.0"), W)),
            Err(RejectReason::NotNewer)
        );
        let i = installed("2024-01-01", "1.0", W);
        assert_eq!(
            rank(&i, &wu(Some("2024-01-01"), Some("1.0"), A)),
            Err(RejectReason::NotNewer)
        );
        // An older attested driver is still refused on date.
        assert_eq!(
            rank(&i, &wu(Some("2023-01-01"), Some("2.0"), A)),
            Err(RejectReason::Older)
        );
        // A signature Detent only assumes never makes the same driver
        // "better signed", not even over third-party Authenticode.
        let i = installed("2024-01-01", "1.0", SignerClass::Authenticode);
        assert_eq!(
            rank(&i, &wu(Some("2024-01-01"), Some("1.0"), A)),
            Err(RejectReason::NotNewer)
        );
    }

    fn nvidia(c: Candidate) -> Candidate {
        let source = CandidateSource::Nvidia {
            download_id: 280_034,
            studio: false,
            hardware_id: HardwareId::new(r"PCI\VEN_1234&DEV_5678").unwrap(),
        };
        Candidate {
            id: source.candidate_id(),
            source,
            ..c
        }
    }

    #[test]
    fn better_signature_only_when_known_and_installed_is_weak() {
        // NVIDIA states WHQL in its index: the same version replaces an
        // unsigned or attestation-signed install.
        for weak in [SignerClass::Unsigned, A] {
            let i = installed("2024-01-01", "1.0", weak);
            assert_eq!(
                rank(&i, &nvidia(wu(Some("2024-01-01"), Some("1.0"), W))),
                Ok(OfferReason::BetterSignature),
                "{weak:?}"
            );
        }
        // Not over Authenticode or WHQL, and never on an assumed signature.
        for strong in [SignerClass::Authenticode, W] {
            let i = installed("2024-01-01", "1.0", strong);
            assert_eq!(
                rank(&i, &nvidia(wu(Some("2024-01-01"), Some("1.0"), W))),
                Err(RejectReason::NotNewer),
                "{strong:?}"
            );
        }
        let i = installed("2024-01-01", "1.0", A);
        assert_eq!(
            rank(&i, &wu(Some("2024-01-01"), Some("1.0"), W)),
            Err(RejectReason::NotNewer)
        );
    }

    #[test]
    fn nvidias_release_date_does_not_make_the_installed_driver_newer() {
        // GTX 1060: 582.78's INF is dated 2026-06-25, NVIDIA released it on
        // 2026-09-30. Once installed, it was offered again and again.
        let mut i = installed("2026-06-25", "32.0.15.8278", W);
        i.provider = "NVIDIA".into();
        let offer = |v: &str| {
            let mut c = wu(Some("2026-09-30"), Some(v), W);
            c.provider = Some("NVIDIA".into());
            c
        };
        let through_depot = |v: &str| {
            let mut c = offer(v);
            c.source = CandidateSource::Depot {
                offer_id: DepotOfferId::new("nvidia:280034:grd").unwrap(),
                bundle_sha256: None,
                hardware_id: HardwareId::new(r"PCI\VEN_1234&DEV_5678").unwrap(),
                upstream: "nvidia".into(),
            };
            c
        };
        for list in [
            &(|v: &str| nvidia(offer(v))) as &dyn Fn(&str) -> Candidate,
            &through_depot,
        ] {
            assert_eq!(rank(&i, &list("32.0.15.8278")), Err(RejectReason::NotNewer));
            // Released later, but an older version (a hotfix is installed).
            assert_eq!(rank(&i, &list("32.0.15.8266")), Err(RejectReason::NotNewer));
            assert_eq!(rank(&i, &list("32.0.15.8290")), Ok(OfferReason::Newer));
        }
        // A depot can't always tell the Windows version.
        let mut unknown = through_depot("1.0");
        unknown.version = None;
        assert_eq!(rank(&i, &unknown), Err(RejectReason::UnknownDate));
        // Windows Update has the INF's own date, which still decides.
        assert_eq!(rank(&i, &offer("32.0.15.8278")), Ok(OfferReason::Newer));
        // Another vendor's installed driver has other version numbers.
        i.provider = "Contoso".into();
        assert_eq!(
            rank(&i, &nvidia(offer("32.0.15.8278"))),
            Ok(OfferReason::Newer)
        );
    }

    #[test]
    fn whql_beats_attestation_between_candidates() {
        let d = device("Display", Some(installed("2024-01-01", "1.0", W)));
        let att = wu(Some("2025-01-01"), Some("2.0"), A);
        let mut whql = wu(Some("2025-01-01"), Some("2.0"), W);
        whql.source = CandidateSource::WindowsUpdate {
            update_id: UpdateId::new("1b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b").unwrap(),
            revision: 1,
        };
        whql.id = whql.source.candidate_id();
        let e = evaluate_all(
            &[d],
            [att.clone(), whql.clone()],
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        assert_eq!(e.offered.len(), 1);
        assert_eq!(e.offered[0].candidate.id, whql.id);
        assert!(
            e.rejected
                .contains(&(att.id, RejectReason::WeakerSignature))
        );
    }

    #[test]
    fn unknown_or_unsigned_never_offered() {
        let i = installed("2024-01-01", "1.0", SignerClass::Unknown);
        for s in [SignerClass::Unknown, SignerClass::Unsigned] {
            assert_eq!(
                rank(&i, &wu(Some("2025-01-01"), Some("2.0"), s)),
                Err(RejectReason::UntrustedSignature)
            );
        }
    }

    #[test]
    fn worse_match_rejected_better_match_offered() {
        let i = installed("2024-01-01", "1.0", W);
        let mut c = wu(Some("2025-01-01"), Some("2.0"), W);
        c.match_rank = Some(MatchRank::CompatibleId(0));
        assert_eq!(rank(&i, &c), Err(RejectReason::WorseMatch));
        let mut c = wu(Some("2024-01-01"), Some("1.0"), W);
        c.match_rank = Some(MatchRank::HardwareId(0));
        assert_eq!(rank(&i, &c), Ok(OfferReason::BetterMatch));
    }

    #[test]
    fn undated_candidate_from_the_same_vendor_is_compared_by_version() {
        // Intel's feed: Wi-Fi 6 AX200 (PCI\VEN_8086&DEV_2723), 24.20.2.1,
        // no DriverVer date; the installed Netwtw driver's provider is
        // "Intel", the feed's "Intel".
        let mut i = installed("2024-03-01", "23.40.0.4", W);
        i.provider = "Intel Corporation".into();
        let mut c = wu(None, Some("24.20.2.1"), W);
        c.provider = Some("Intel".into());
        assert_eq!(rank(&i, &c), Ok(OfferReason::Newer));
        i.version = Some(ver("24.20.2.1"));
        assert_eq!(rank(&i, &c), Err(RejectReason::NotNewer));
        i.version = Some(ver("24.30.0.5"));
        assert_eq!(rank(&i, &c), Err(RejectReason::NotNewer));
        // Another vendor's driver: without a date, never newer.
        i.provider = "Killer Networking".into();
        i.version = Some(ver("23.40.0.4"));
        assert_eq!(rank(&i, &c), Err(RejectReason::UnknownDate));
        assert!(same_vendor("Realtek Semiconductor Corp.", "realtek"));
        assert!(!same_vendor("", ""));
    }

    #[test]
    fn unparseable_title_never_newer() {
        let i = installed("2024-01-01", "1.0", W);
        assert_eq!(rank(&i, &wu(None, None, W)), Err(RejectReason::UnknownDate));
        // Same date but version unknown: not newer.
        assert_eq!(
            rank(&i, &wu(Some("2024-01-01"), None, W)),
            Err(RejectReason::NotNewer)
        );
    }

    #[test]
    fn inbox_class_driver_is_replaced_by_the_products_own_driver() {
        // Windows' HD Audio class driver matched `HDAUDIO\FUNC_01`;
        // Realtek's driver matches the codec. Its lower version doesn't make
        // it older: the two are not the same driver.
        let mut d = device("MEDIA", None);
        d.hardware_ids =
            vec![HardwareId::new(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_10431603").unwrap()];
        d.compatible_ids = vec![
            HardwareId::new(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897").unwrap(),
            HardwareId::new(r"HDAUDIO\FUNC_01").unwrap(),
        ];
        let mut i = installed("2006-06-21", "10.0.22621.1", SignerClass::Inbox);
        i.provider = "Microsoft".into();
        i.match_rank = Some(MatchRank::CompatibleId(1));
        d.installed = Some(i);
        let mut c = wu(Some("2023-01-01"), Some("6.0.1"), W);
        c.device = d.instance_id.clone();
        c.provider = Some("Realtek".into());
        c.match_rank = Some(MatchRank::CompatibleId(0));
        let v = |d: &Device, c: &Candidate| {
            evaluate(d, c, &Blocklist::default(), PolicyOptions::default())
        };
        assert_eq!(v(&d, &c), Ok(OfferReason::ReplacesGeneric));
        // Matched on the same id as the inbox driver, the inbox driver's
        // version counts: a lower one is not newer, a higher one is.
        let i = d.installed.as_mut().unwrap();
        i.match_rank = Some(MatchRank::CompatibleId(0));
        assert_eq!(v(&d, &c), Err(RejectReason::NotNewer));
        c.version = Some(ver("10.0.22621.2"));
        assert_eq!(v(&d, &c), Ok(OfferReason::Newer));
    }

    #[test]
    fn generic_match_never_replaces_a_working_driver() {
        let mut d = device("USB", Some(installed("2020-01-01", "1.0", W)));
        d.compatible_ids = vec![HardwareId::new(r"USB\CLASS_E0&SUBCLASS_01&PROT_01").unwrap()];
        let mut c = wu(Some("2025-01-01"), Some("2.0"), W);
        c.match_rank = Some(MatchRank::CompatibleId(0));
        d.installed.as_mut().unwrap().match_rank = Some(MatchRank::CompatibleId(0));
        let v = |d: &Device| evaluate(d, &c, &Blocklist::default(), PolicyOptions::default());
        assert_eq!(v(&d), Err(RejectReason::GenericMatch));
        // A device without a working driver still gets it.
        d.installed = None;
        assert_eq!(v(&d), Ok(OfferReason::MissingDriver));
        // A compatible id that names the product is not generic.
        let mut d = device("Display", Some(installed("2020-01-01", "1.0", W)));
        d.compatible_ids = vec![HardwareId::new(r"PCI\VEN_1234&DEV_5678&REV_A1").unwrap()];
        d.installed.as_mut().unwrap().match_rank = Some(MatchRank::CompatibleId(0));
        assert_eq!(v(&d), Ok(OfferReason::Newer));
    }

    /// A device as the PC's inventory read it on a real Windows 11 24H2 PC.
    fn real_device(instance: &str, hw: &[&str], class: &str, inst: InstalledDriver) -> Device {
        Device {
            instance_id: DeviceInstanceId::new(instance).unwrap(),
            hardware_ids: hw.iter().map(|h| HardwareId::new(*h).unwrap()).collect(),
            compatible_ids: vec![],
            class_guid: None,
            class_name: Some(class.into()),
            name: UntrustedText::new("device"),
            manufacturer: None,
            installed: Some(inst),
            problem_code: None,
            extensions: Vec::new(),
        }
    }

    fn real_installed(
        inf: &str,
        provider: &str,
        v: &str,
        d: &str,
        signer: SignerClass,
        hw: u8,
    ) -> InstalledDriver {
        InstalledDriver {
            inf_name: inf.into(),
            provider: provider.into(),
            version: Some(ver(v)),
            date: Some(date(d)),
            signer,
            match_rank: Some(MatchRank::HardwareId(hw)),
        }
    }

    #[test]
    fn regression_working_inbox_ahci_keeps_windows_driver() {
        // A real PC (build 26200): the boot disk's AMD SATA controller on
        // mshdc.inf 10.0.26100.9818 (2006-06-21), matched on
        // PCI\CC_010601; the catalog offered "AMD - HDC - 3/19/2015 ...
        // 1.3.1.276" as replaces_generic, in install-all.
        let mut d = real_device(
            r"PCI\VEN_1022&DEV_7901&SUBSYS_B0021458&REV_51\4&2B9CC193&0&0241",
            &[
                r"PCI\VEN_1022&DEV_7901&SUBSYS_B0021458&REV_51",
                r"PCI\VEN_1022&DEV_7901&SUBSYS_B0021458",
                r"PCI\VEN_1022&DEV_7901&CC_010601",
                r"PCI\VEN_1022&DEV_7901&CC_0106",
            ],
            "HDC",
            real_installed(
                "mshdc.inf",
                "Microsoft",
                "10.0.26100.9818",
                "2006-06-21",
                SignerClass::Inbox,
                0,
            ),
        );
        d.compatible_ids = [
            r"PCI\VEN_1022&DEV_7901&REV_51",
            r"PCI\VEN_1022&DEV_7901",
            r"PCI\VEN_1022&CC_010601",
            r"PCI\VEN_1022&CC_0106",
            r"PCI\VEN_1022",
            r"PCI\CC_010601",
            r"PCI\CC_0106",
        ]
        .iter()
        .map(|h| HardwareId::new(*h).unwrap())
        .collect();
        d.installed.as_mut().unwrap().match_rank = Some(MatchRank::CompatibleId(5));
        let mut c = wu(Some("2015-03-19"), Some("1.3.1.276"), W);
        c.device = d.instance_id.clone();
        c.provider = Some("AMD".into());
        c.match_rank = Some(MatchRank::HardwareId(1));
        assert_eq!(verdict(&d, &c), Err(RejectReason::NotNewer));
        // A codec on the HD Audio class driver is still replaced by its
        // vendor's driver, whose lower version is another driver's.
        let mut audio = d.clone();
        audio.class_name = Some("MEDIA".into());
        assert_eq!(verdict(&audio, &c), Ok(OfferReason::ReplacesGeneric));
    }

    /// A depot candidate (signature assumed attestation, as the depot does)
    /// matching `device`'s id `hwid`.
    fn depot_offer(device: &Device, hwid: &str, provider: &str, v: &str, d: &str) -> Candidate {
        let hwid = HardwareId::new(hwid).unwrap();
        let source = CandidateSource::Depot {
            offer_id: crate::ids::DepotOfferId::new("sdio:x/y.inf").unwrap(),
            bundle_sha256: None,
            hardware_id: hwid.clone(),
            upstream: "sdio".into(),
        };
        Candidate {
            id: source.candidate_id(),
            device: device.instance_id.clone(),
            source,
            version: Some(ver(v)),
            date: Some(date(d)),
            provider: Some(provider.into()),
            size_bytes: 0,
            signer: A,
            match_rank: device.match_rank_of(&hwid),
            class_guid: None,
            title: UntrustedText::new("offer"),
            reboot_likely: false,
            effect: PackageEffect::Unknown,
        }
    }

    fn verdict(d: &Device, c: &Candidate) -> Verdict {
        evaluate(d, c, &Blocklist::default(), PolicyOptions::default())
    }

    #[test]
    fn regression_hpet_keeps_windows_newer_inbox_driver() {
        // Offered: Intel's 2008 chipset INF (dmi_pci.inf, 7.0.1.1011) over
        // Windows' machine.inf, 10.0.26100.9818, both on `*PNP0103`.
        let d = real_device(
            r"ACPI\PNP0103\2&DABA3FF&0",
            &[r"ACPI\VEN_PNP&DEV_0103", r"ACPI\PNP0103", "*PNP0103"],
            "System",
            real_installed(
                "machine.inf",
                "Microsoft",
                "10.0.26100.9818",
                "2006-06-21",
                SignerClass::Inbox,
                2,
            ),
        );
        let c = depot_offer(&d, "*PNP0103", "Intel", "7.0.1.1011", "2008-11-07");
        assert_eq!(verdict(&d, &c), Err(RejectReason::GenericMatch));
        // Even on a product id of its own, a lower version than Windows'
        // inbox driver for the same id is not newer.
        let mut on_own_id = c.clone();
        on_own_id.match_rank = Some(MatchRank::HardwareId(0));
        let mut i = d.installed.clone().unwrap();
        i.match_rank = Some(MatchRank::HardwareId(0));
        assert_eq!(rank(&i, &on_own_id), Err(RejectReason::NotNewer));
    }

    #[test]
    fn regression_logitech_hid_keeps_inbox_driver_over_samsung_generic() {
        // Offered: Samsung's 2012 "Radio HID Mini-driver" (20.57.1.735),
        // which lists `HID_DEVICE_UP:FF00_U:0001`, for a Logitech G502's
        // vendor-defined HID collection on Windows' input.inf.
        let d = real_device(
            r"HID\VID_046D&PID_C08B&MI_01&COL04\8&155B1BBC&0&0003",
            &[
                r"HID\VID_046D&PID_C08B&REV_2700&MI_01&COL04",
                r"HID\VID_046D&PID_C08B&MI_01&COL04",
                r"HID\VID_046D&UP:FF00_U:0001",
                "HID_DEVICE_UP:FF00_U:0001",
                "HID_DEVICE_UPR:FF00-FFFF",
                "HID_DEVICE",
            ],
            "HIDClass",
            real_installed(
                "input.inf",
                "Microsoft",
                "10.0.26100.9818",
                "2006-06-21",
                SignerClass::Inbox,
                5,
            ),
        );
        let c = depot_offer(
            &d,
            "HID_DEVICE_UP:FF00_U:0001",
            "Samsung Electronics Co. Ltd.",
            "20.57.1.735",
            "2012-07-27",
        );
        assert_eq!(c.match_rank, Some(MatchRank::HardwareId(3)));
        assert_eq!(verdict(&d, &c), Err(RejectReason::GenericMatch));
    }

    #[test]
    fn regression_oculus_same_version_is_not_better_signed() {
        // Offered: the same Oculus Virtual Gamepad Emulation Bus driver,
        // 1.5.8.0 of 2017-08-02, as "better signed" than the installed
        // Authenticode-signed copy.
        let d = real_device(
            r"ROOT\SYSTEM\0001",
            &[r"ROOT\OCULUS_VIGEMBUS"],
            "System",
            real_installed(
                "oem21.inf",
                "Facebook, Inc.",
                "1.5.8.0",
                "2017-08-02",
                SignerClass::Authenticode,
                0,
            ),
        );
        let c = depot_offer(
            &d,
            r"ROOT\OCULUS_VIGEMBUS",
            "Facebook, Inc.",
            "1.5.8.0",
            "2017-08-02",
        );
        assert_eq!(verdict(&d, &c), Err(RejectReason::NotNewer));
    }

    #[test]
    fn intel_placeholder_candidate_never_wins_on_date() {
        let i = installed("2023-01-01", "1.0", W);
        assert_eq!(
            rank(&i, &wu(Some("1968-07-18"), Some("10.1.99.9"), W)),
            Err(RejectReason::SentinelDate)
        );
        // 1970 too.
        assert_eq!(
            rank(&i, &wu(Some("1970-01-01"), Some("10.1.99.9"), W)),
            Err(RejectReason::SentinelDate)
        );
    }

    #[test]
    fn intel_placeholder_both_sides_compares_versions() {
        let i = installed("1968-07-18", "10.1.18.1", W);
        assert_eq!(
            rank(&i, &wu(Some("1968-07-18"), Some("10.1.19.4"), W)),
            Ok(OfferReason::Newer)
        );
        assert_eq!(
            rank(&i, &wu(Some("1968-07-18"), Some("10.1.17.0"), W)),
            Err(RejectReason::NotNewer)
        );
    }

    #[test]
    fn missing_driver_offered_but_packs_not_for_working_devices() {
        let d = device("Biometric", None);
        let c = pack(wu(Some("2023-01-01"), Some("3.12.804.1"), W));
        assert_eq!(
            evaluate(&d, &c, &Blocklist::default(), PolicyOptions::default()),
            Ok(OfferReason::MissingDriver)
        );
        let d = device("Biometric", Some(installed("2020-01-01", "1.0", W)));
        assert_eq!(
            evaluate(&d, &c, &Blocklist::default(), PolicyOptions::default()),
            Err(RejectReason::PackForWorkingDevice)
        );
        let opts = PolicyOptions {
            packs_for_working_devices: true,
        };
        assert_eq!(
            evaluate(&d, &c, &Blocklist::default(), opts),
            Ok(OfferReason::Newer)
        );
    }

    #[test]
    fn problem_device_counts_as_missing() {
        let mut d = device("System", Some(installed("2024-01-01", "1.0", W)));
        d.problem_code = Some(crate::device::CM_PROB_FAILED_INSTALL);
        let c = wu(Some("2020-01-01"), Some("0.9"), W);
        assert_eq!(
            evaluate(&d, &c, &Blocklist::default(), PolicyOptions::default()),
            Ok(OfferReason::MissingDriver)
        );
    }

    #[test]
    fn storage_never_from_packs() {
        let d = device("SCSIAdapter", None);
        let c = pack(wu(Some("2025-01-01"), Some("2.0"), W));
        assert_eq!(
            evaluate(&d, &c, &Blocklist::default(), PolicyOptions::default()),
            Err(RejectReason::StorageFromPack)
        );
    }

    fn depot(c: Candidate) -> Candidate {
        let source = CandidateSource::Depot {
            offer_id: crate::ids::DepotOfferId::new("sdio:x/y.inf").unwrap(),
            bundle_sha256: None,
            hardware_id: HardwareId::new(r"PCI\VEN_1&DEV_2").unwrap(),
            upstream: "sdio".into(),
        };
        Candidate {
            id: source.candidate_id(),
            source,
            ..c
        }
    }

    #[test]
    fn depot_follows_pack_rules_for_storage_and_firmware_only() {
        let opts = PolicyOptions::default();
        let none = Blocklist::default();
        let storage = device("SCSIAdapter", None);
        let c = depot(wu(Some("2025-01-01"), Some("2.0"), W));
        assert_eq!(
            evaluate(&storage, &c, &none, opts),
            Err(RejectReason::StorageFromPack)
        );
        let fw = device("Firmware", None);
        assert!(matches!(
            evaluate(&fw, &c, &none, opts),
            Err(RejectReason::Blocklisted(ref why)) if why.contains("driver server")
        ));
        // A working device may be updated from a depot (not from a pack).
        let net = device("Net", Some(installed("2020-01-01", "1.0", W)));
        assert_eq!(
            evaluate(&net, &c, &none, opts),
            evaluate(&net, &wu(Some("2025-01-01"), Some("2.0"), W), &none, opts)
        );
        assert!(evaluate(&net, &c, &none, opts).is_ok());
        // The same for a driver Detent found in an upstream itself.
        let source = CandidateSource::Upstream {
            upstream: "intel".into(),
            offer_id: crate::ids::DepotOfferId::new("intel:x").unwrap(),
            bundle_sha256: None,
            hardware_id: HardwareId::new(r"PCI\VEN_1&DEV_2").unwrap(),
        };
        let u = Candidate {
            id: source.candidate_id(),
            source,
            ..c.clone()
        };
        assert_eq!(
            evaluate(&storage, &u, &none, opts),
            Err(RejectReason::StorageFromPack)
        );
        assert!(matches!(
            evaluate(&fw, &u, &none, opts),
            Err(RejectReason::Blocklisted(_))
        ));
        assert!(evaluate(&net, &u, &none, opts).is_ok());
    }

    #[test]
    fn blocklist_matches_hwid_provider_and_version() {
        let d = device("Net", Some(installed("2020-01-01", "1.0", W)));
        let c = wu(Some("2025-01-01"), Some("2.5"), W);
        let bl = Blocklist {
            entries: vec![BlockEntry {
                hardware_id_prefix: Some(r"pci\ven_1234".into()),
                provider: Some("contoso".into()),
                versions: Some((ver("2.0"), ver("2.9"))),
                reason: "BSOD on resume".into(),
            }],
        };
        assert_eq!(
            evaluate(&d, &c, &bl, PolicyOptions::default()),
            Err(RejectReason::Blocklisted("BSOD on resume".into()))
        );
        let c = wu(Some("2025-01-01"), Some("3.0"), W);
        assert_eq!(
            evaluate(&d, &c, &bl, PolicyOptions::default()),
            Ok(OfferReason::Newer)
        );
        // No version or no provider: can't prove it's outside the entry (fail closed).
        let c = wu(Some("2025-01-01"), None, W);
        assert_eq!(
            evaluate(&d, &c, &bl, PolicyOptions::default()),
            Err(RejectReason::Blocklisted("BSOD on resume".into()))
        );
        let mut c = wu(Some("2025-01-01"), Some("2.5"), W);
        c.provider = None;
        assert_eq!(
            evaluate(&d, &c, &bl, PolicyOptions::default()),
            Err(RejectReason::Blocklisted("BSOD on resume".into()))
        );
        // Another provider is outside the entry.
        c.provider = Some("Fabrikam".into());
        assert!(evaluate(&d, &c, &bl, PolicyOptions::default()).is_ok());
    }

    #[test]
    fn wrong_device_rejected() {
        let mut d = device("Net", None);
        d.instance_id = DeviceInstanceId::new(r"PCI\OTHER\1").unwrap();
        let c = wu(Some("2025-01-01"), Some("3.0"), W);
        assert_eq!(
            evaluate(&d, &c, &Blocklist::default(), PolicyOptions::default()),
            Err(RejectReason::WrongDevice)
        );
    }

    #[test]
    fn evaluate_all_keeps_best_offer_per_device() {
        let d = device("Display", Some(installed("2020-01-01", "1.0", W)));
        let mut a = wu(Some("2024-01-01"), Some("2.0"), W);
        let mut b = wu(Some("2025-01-01"), Some("3.0"), W);
        a.id = CandidateId::new("wu:a:1").unwrap();
        b.id = CandidateId::new("wu:b:1").unwrap();
        let old = wu(Some("2019-01-01"), Some("0.5"), W);
        let ev = evaluate_all(
            std::slice::from_ref(&d),
            [a, b, old],
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        assert_eq!(ev.offered.len(), 1);
        assert_eq!(ev.offered[0].candidate.id.as_str(), "wu:b:1");
        assert_eq!(ev.offered[0].category, Category::Display);
        assert_eq!(ev.rejected.len(), 2);
    }

    #[test]
    fn unknown_installed_signer_is_not_beaten_on_signature_alone() {
        // Same date and version: without the fix every candidate was
        // "better signed" than a driver whose signature we could not read.
        let i = installed("2024-01-01", "1.0.0.0", SignerClass::Unknown);
        assert_eq!(
            rank(&i, &wu(Some("2024-01-01"), Some("1.0.0.0"), W)),
            Err(RejectReason::NotNewer)
        );
        // A real update is still offered.
        assert_eq!(
            rank(&i, &wu(Some("2024-06-01"), Some("1.1"), W)),
            Ok(OfferReason::Newer)
        );
        // And an older one is still rejected.
        assert_eq!(
            rank(&i, &wu(Some("2023-01-01"), Some("0.9"), A)),
            Err(RejectReason::Older)
        );
    }

    fn extension(c: Candidate) -> Candidate {
        Candidate {
            class_guid: Some(ClassGuid::new(crate::device::EXTENSION_CLASS_GUID).unwrap()),
            provider: Some("SteelSeries ApS".into()),
            ..c
        }
    }

    fn usb_composite_inbox() -> Device {
        // WU offered "SteelSeries ApS Extension Driver Update 1.0.19.0" for a
        // USB Composite Device bound to inbox usb.inf 10.0.26100.9818.
        let mut d = device(
            "USB",
            Some(InstalledDriver {
                inf_name: "usb.inf".into(),
                provider: "Microsoft".into(),
                version: Some(ver("10.0.26100.9818")),
                date: Some(date("2006-06-21")),
                signer: SignerClass::Inbox,
                match_rank: Some(MatchRank::CompatibleId(0)),
            }),
        );
        d.class_guid = Some(ClassGuid::new("{36fc9e60-c465-11cf-8056-444553540000}").unwrap());
        d
    }

    #[test]
    fn extension_without_installed_extension_is_new_not_a_downgrade() {
        let d = usb_composite_inbox();
        let c = extension(wu(Some("2023-05-02"), Some("1.0.19.0"), W));
        assert!(c.is_extension());
        assert_eq!(
            evaluate(&d, &c, &Blocklist::default(), PolicyOptions::default()),
            Ok(OfferReason::AddsExtension)
        );
        // Without the Extension class it would be ranked against usb.inf.
        let plain = wu(Some("2023-05-02"), Some("1.0.19.0"), W);
        assert_ne!(
            evaluate(&d, &plain, &Blocklist::default(), PolicyOptions::default()),
            Ok(OfferReason::AddsExtension)
        );
    }

    #[test]
    fn extension_is_ranked_against_same_provider_extension() {
        let mut d = usb_composite_inbox();
        d.extensions.push(InstalledDriver {
            inf_name: "oem77.inf".into(),
            provider: "steelseries aps".into(),
            version: Some(ver("1.0.19.0")),
            date: Some(date("2023-05-02")),
            signer: W,
            match_rank: None,
        });
        // Another vendor's extension does not count.
        d.extensions.push(InstalledDriver {
            inf_name: "oem78.inf".into(),
            provider: "Contoso".into(),
            version: Some(ver("9.0")),
            date: Some(date("2026-01-01")),
            signer: W,
            match_rank: None,
        });
        let same = extension(wu(Some("2023-05-02"), Some("1.0.19.0"), W));
        assert_eq!(
            evaluate(&d, &same, &Blocklist::default(), PolicyOptions::default()),
            Err(RejectReason::NotNewer)
        );
        let newer = extension(wu(Some("2024-02-01"), Some("1.0.20.0"), W));
        assert_eq!(
            evaluate(&d, &newer, &Blocklist::default(), PolicyOptions::default()),
            Ok(OfferReason::Newer)
        );
        let older = extension(wu(Some("2022-02-01"), Some("1.0.18.0"), W));
        assert_eq!(
            evaluate(&d, &older, &Blocklist::default(), PolicyOptions::default()),
            Err(RejectReason::Older)
        );
    }

    #[test]
    fn extension_and_function_offers_coexist_per_device() {
        let d = device("Display", Some(installed("2020-01-01", "1.0", W)));
        let mut f = wu(Some("2024-01-01"), Some("2.0"), W);
        f.id = CandidateId::new("wu:f:1").unwrap();
        let mut e = extension(wu(Some("2024-01-01"), Some("1.0"), W));
        e.id = CandidateId::new("wu:e:1").unwrap();
        let ev = evaluate_all(
            std::slice::from_ref(&d),
            [f, e],
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        assert_eq!(ev.offered.len(), 2, "{ev:?}");
        assert!(ev.rejected.is_empty());
        // The extension adds one: no "1.0 → 1.0" from the function driver.
        let ext = ev
            .offered
            .iter()
            .find(|o| o.candidate.is_extension())
            .unwrap();
        assert_eq!(ext.installed_version, None);
        let func = ev
            .offered
            .iter()
            .find(|o| !o.candidate.is_extension())
            .unwrap();
        assert_eq!(func.installed_version.unwrap().to_string(), "1.0.0.0");
    }

    #[test]
    fn identical_devices_get_distinct_ids() {
        let d1 = device("USB", Some(installed("2020-01-01", "1.0", W)));
        let mut d2 = d1.clone();
        d2.instance_id = DeviceInstanceId::new(r"PCI\VEN_1234&DEV_5678\1").unwrap();
        let c1 = wu(Some("2024-01-01"), Some("2.0"), W);
        let c2 = Candidate {
            device: d2.instance_id.clone(),
            ..c1.clone()
        };
        assert_eq!(c1.id, c2.id, "the source gives both the same id");
        let ev = evaluate_all(
            &[d1.clone(), d2],
            [c1.clone(), c2],
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        assert_eq!(ev.offered.len(), 2);
        assert_ne!(ev.offered[0].candidate.id, ev.offered[1].candidate.id);
        assert_eq!(ev.offered[0].candidate.id.base(), c1.id.as_str());
        // A single device keeps its plain id.
        let ev = evaluate_all(
            std::slice::from_ref(&d1),
            [c1.clone()],
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        assert_eq!(ev.offered[0].candidate.id, c1.id);
    }

    #[test]
    fn zero_size_is_unknown() {
        let mut c = wu(Some("2024-01-01"), Some("2.0"), W);
        c.size_bytes = 0;
        assert_eq!(c.known_size(), None);
        c.size_bytes = 5;
        assert_eq!(c.known_size(), Some(5));
    }

    #[test]
    fn tiers_from_class() {
        assert_eq!(device("Net", None).tier(), Tier::Network);
        assert_eq!(device("Firmware", None).tier(), Tier::Firmware);
        assert_eq!(device("hdc", None).tier(), Tier::BootCriticalStorage);
        assert_eq!(device("MEDIA", None).tier(), Tier::Normal);
    }

    #[test]
    fn lower_version_on_same_or_sentinel_date_is_not_offered_for_better_sig_or_match() {
        // Same real date, stronger signature, LOWER version -> must NOT downgrade.
        let i = installed("2024-01-01", "2.0", SignerClass::Authenticode);
        assert_eq!(
            rank(&i, &wu(Some("2024-01-01"), Some("1.0"), W)),
            Err(RejectReason::NotNewer)
        );
        // Unknown candidate version on same real date must not offer BetterSignature.
        assert_eq!(
            rank(&i, &wu(Some("2024-01-01"), None, W)),
            Err(RejectReason::NotNewer)
        );
        // Same sentinel date, stronger signature, lower version -> must NOT downgrade.
        let i = installed("1968-07-18", "10.1.18.1", SignerClass::Authenticode);
        assert_eq!(
            rank(&i, &wu(Some("1968-07-18"), Some("10.1.17.0"), W)),
            Err(RejectReason::NotNewer)
        );
        // Same sentinel date, equal version, an assumed stronger signature:
        // not better.
        assert_eq!(
            rank(&i, &wu(Some("1968-07-18"), Some("10.1.18.1"), W)),
            Err(RejectReason::NotNewer)
        );
    }

    #[test]
    fn evaluate_all_prefers_stronger_signature_and_match_over_date() {
        let d = device("Display", Some(installed("2020-01-01", "1.0", A)));
        let mut whql = wu(Some("2024-01-01"), Some("2.0"), W);
        whql.id = CandidateId::new("wu:whql:1").unwrap();
        let mut att = wu(Some("2025-06-01"), Some("3.0"), A);
        att.id = CandidateId::new("wu:att:1").unwrap();
        let ev = evaluate_all(
            std::slice::from_ref(&d),
            [att, whql],
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        assert_eq!(ev.offered.len(), 1);
        assert_eq!(ev.offered[0].candidate.id.as_str(), "wu:whql:1");
        assert_eq!(
            ev.rejected,
            vec![(
                CandidateId::new("wu:att:1").unwrap(),
                RejectReason::WeakerSignature
            )]
        );

        // Same signature: better hardware match beats newer compatible-id driver.
        let d = device("Display", None);
        let mut exact = wu(Some("2024-01-01"), Some("2.0"), W);
        exact.id = CandidateId::new("wu:exact:1").unwrap();
        exact.match_rank = Some(MatchRank::HardwareId(0));
        let mut compat = wu(Some("2025-06-01"), Some("3.0"), W);
        compat.id = CandidateId::new("wu:compat:1").unwrap();
        compat.match_rank = Some(MatchRank::CompatibleId(0));
        let ev = evaluate_all(
            std::slice::from_ref(&d),
            [compat, exact],
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        assert_eq!(ev.offered[0].candidate.id.as_str(), "wu:exact:1");
        assert_eq!(
            ev.rejected,
            vec![(
                CandidateId::new("wu:compat:1").unwrap(),
                RejectReason::WorseMatch
            )]
        );
    }

    #[test]
    fn firmware_never_from_packs_and_candidate_class_raises_tier() {
        let d = device("Firmware", None);
        let c = pack(wu(Some("2025-01-01"), Some("2.0"), W));
        assert!(matches!(
            evaluate(&d, &c, &Blocklist::default(), PolicyOptions::default()),
            Err(RejectReason::Blocklisted(_))
        ));

        // Even when the device has no class yet, a Firmware-class candidate is
        // treated as Firmware tier (refused from packs, and never in Update all).
        let mut unknown = device("Other", None);
        unknown.class_name = None;
        let mut fw_wu = wu(Some("2025-01-01"), Some("2.0"), W);
        fw_wu.class_guid = Some(ClassGuid::new("{f2e7dd72-6468-4e36-b6f1-6488f42c1b52}").unwrap());
        let fw_pack = pack(fw_wu.clone());
        assert!(matches!(
            evaluate(
                &unknown,
                &fw_pack,
                &Blocklist::default(),
                PolicyOptions::default()
            ),
            Err(RejectReason::Blocklisted(_))
        ));
        let ev = evaluate_all(
            &[unknown],
            [fw_wu],
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        assert_eq!(ev.offered.len(), 1);
        assert_eq!(ev.offered[0].tier, Tier::Firmware);
    }

    #[test]
    fn blocklist_matches_compatible_ids() {
        let mut d = device("Net", Some(installed("2020-01-01", "1.0", W)));
        d.compatible_ids
            .push(HardwareId::new(r"PCI\CC_020000").unwrap());
        let c = wu(Some("2025-01-01"), Some("2.5"), W);
        let bl = Blocklist {
            entries: vec![BlockEntry {
                hardware_id_prefix: Some(r"PCI\CC_0200".into()),
                provider: None,
                versions: None,
                reason: "vulnerable compatible class".into(),
            }],
        };
        assert_eq!(
            evaluate(&d, &c, &bl, PolicyOptions::default()),
            Err(RejectReason::Blocklisted(
                "vulnerable compatible class".into()
            ))
        );
    }

    #[test]
    fn name_only_rejected_on_working_device_kept_when_missing_driver() {
        let working = device("System", Some(installed("2020-01-01", "1.0", W)));
        let mut null_cand = wu(Some("2026-07-08"), Some("2.0.0.29"), W);
        null_cand.effect = PackageEffect::NameOnly;
        assert_eq!(
            evaluate(
                &working,
                &null_cand,
                &Blocklist::default(),
                PolicyOptions::default()
            ),
            Err(RejectReason::NameOnly)
        );

        let missing = device("System", None);
        assert_eq!(
            evaluate(
                &missing,
                &null_cand,
                &Blocklist::default(),
                PolicyOptions::default()
            ),
            Ok(OfferReason::MissingDriver)
        );
    }

    #[test]
    fn inbox_wrapper_left_out_on_working_device_not_on_missing() {
        let mut working = device(
            "HIDClass",
            Some(installed("2006-06-21", "10.0.26100.1", SignerClass::Inbox)),
        );
        working.compatible_ids = vec![HardwareId::new(r"USB\Class_03").unwrap()];
        if let Some(inst) = working.installed.as_mut() {
            inst.provider = "Microsoft".into();
            inst.match_rank = Some(MatchRank::CompatibleId(0));
        }
        let mut wrap = wu(Some("2018-10-31"), Some("1.0.29"), W);
        wrap.provider = Some("Corsair".into());
        wrap.effect = PackageEffect::InboxWrapper;
        wrap.match_rank = Some(MatchRank::HardwareId(0));
        let ev = evaluate_all(
            &[working],
            [wrap.clone()],
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        assert_eq!(ev.offered.len(), 1);
        assert_eq!(ev.offered[0].left_out(), Some(LeftOut::AddsSoftware));

        let missing = device("HIDClass", None);
        let ev = evaluate_all(
            &[missing],
            [wrap],
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        assert_eq!(ev.offered.len(), 1);
        assert_eq!(ev.offered[0].left_out(), None);
    }

    #[test]
    fn display_name_prefers_model_title_for_generic_or_placeholder() {
        let mut c = wu(Some("2025-01-01"), Some("1.0.29"), W);
        c.source = CandidateSource::Depot {
            upstream: "sdio".into(),
            offer_id: DepotOfferId::new("sdio:DP_Misc.7z/Corsair/Corsair.inf").unwrap(),
            bundle_sha256: None,
            hardware_id: HardwareId::new(r"USB\VID_1B1C&PID_0C0B").unwrap(),
        };
        c.title = UntrustedText::new("Corsair Lighting Node PRO");

        let mut o = OfferedUpdate {
            candidate: c.clone(),
            device_name: UntrustedText::new("USB Input Device"),
            installed_version: None,
            category: Category::Input,
            tier: Tier::Normal,
            reason: OfferReason::ReplacesGeneric,
        };
        assert_eq!(o.display_name(), "Corsair Lighting Node PRO");

        // Normal newer update keeps Windows' device name.
        o.reason = OfferReason::Newer;
        assert_eq!(o.display_name(), "USB Input Device");

        // Missing driver with placeholder name uses per-model title.
        o.reason = OfferReason::MissingDriver;
        o.device_name = UntrustedText::new("PCI Device");
        assert_eq!(o.display_name(), "Corsair Lighting Node PRO");

        // Missing driver with real name keeps Windows' name.
        o.device_name = UntrustedText::new("Realtek Gaming 2.5GbE Family Controller");
        assert_eq!(o.display_name(), "Realtek Gaming 2.5GbE Family Controller");

        // Non-SDIO source (e.g. Catalog) keeps Windows' name even on ReplacesGeneric.
        o.reason = OfferReason::ReplacesGeneric;
        o.device_name = UntrustedText::new("USB Input Device");
        o.candidate.source = CandidateSource::Depot {
            upstream: "catalog".into(),
            offer_id: DepotOfferId::new("catalog:abc").unwrap(),
            bundle_sha256: None,
            hardware_id: HardwareId::new(r"USB\VID_1B1C&PID_0C0B").unwrap(),
        };
        assert_eq!(o.display_name(), "USB Input Device");
    }

    #[test]
    fn reboot_likely_includes_display_storage_and_firmware() {
        let make = |category, tier, flag| OfferedUpdate {
            candidate: {
                let mut c = wu(Some("2025-01-01"), Some("2.0"), W);
                c.reboot_likely = flag;
                c
            },
            device_name: UntrustedText::new("Dev"),
            installed_version: None,
            category,
            tier,
            reason: OfferReason::Newer,
        };
        assert!(make(Category::Display, Tier::Normal, false).reboot_likely());
        assert!(make(Category::Storage, Tier::BootCriticalStorage, false).reboot_likely());
        assert!(make(Category::System, Tier::Firmware, false).reboot_likely());
        assert!(make(Category::Audio, Tier::Normal, true).reboot_likely());
        assert!(!make(Category::Audio, Tier::Normal, false).reboot_likely());
    }
}
