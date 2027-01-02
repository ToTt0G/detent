//! Batch planning: what "Update all" (or an explicit selection) installs, and in which order.
//!
//! - Selection is the offered list **minus the skip set** (skipped candidates
//!   or whole categories). An explicit selection (`Selection::Only`) is the
//!   user's direct choice and ignores the skip set.
//! - Firmware is **never** part of `Selection::All`; it must be selected explicitly.
//! - Order: normal → network → boot-critical storage → **graphics** →
//!   firmware (stable otherwise). Graphics drivers go last (before firmware,
//!   which is only ever chosen explicitly): installing one blanks or flickers
//!   the screen and can take minutes, so everything else is done first and
//!   the user is not left wondering whether other installs are stuck.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{
    category::Category,
    effect::LeftOut,
    ids::CandidateId,
    policy::{OfferedUpdate, Tier},
};

/// Candidates and categories the user has chosen to leave out.
/// Persisted by the app; the CLI accepts it as flags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipSet {
    /// Skipped individual candidates.
    pub candidates: BTreeSet<CandidateId>,
    /// Skipped categories.
    pub categories: BTreeSet<Category>,
}

impl SkipSet {
    /// Whether `offer` is skipped.
    #[must_use]
    pub fn skips(&self, offer: &OfferedUpdate) -> bool {
        self.candidates.contains(&offer.candidate.id) || self.categories.contains(&offer.category)
    }

    /// Toggles one candidate. Returns `true` if it is now skipped.
    pub fn toggle(&mut self, id: &CandidateId) -> bool {
        if self.candidates.remove(id) {
            false
        } else {
            self.candidates.insert(id.clone());
            true
        }
    }

    /// Toggles a category. Returns `true` if it is now skipped.
    pub fn toggle_category(&mut self, c: Category) -> bool {
        if self.categories.remove(&c) {
            false
        } else {
            self.categories.insert(c);
            true
        }
    }
}

/// What the user asked to install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "ids")]
pub enum Selection {
    /// "Update all": every offer except skipped ones and firmware.
    All,
    /// Exactly these candidates (firmware allowed; skip set ignored).
    Only(BTreeSet<CandidateId>),
}

/// Why an offered update is not in the batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exclusion {
    /// In the skip set.
    Skipped,
    /// Firmware needs an explicit, separate choice.
    FirmwareNeedsExplicitChoice,
    /// Wraps Windows' inbox driver only to add vendor software; skipped by
    /// default unless chosen explicitly.
    AddsSoftware,
    /// Not in the explicit selection.
    NotSelected,
}

/// Whether the batch needs a restore point first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestorePointRule {
    /// Storage or firmware in the batch: no restore point, no install.
    Required,
    /// Default for everything else; the user may turn it off (hidden setting).
    Recommended,
}

/// An ordered install plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPlan {
    /// Items in install order.
    pub items: Vec<OfferedUpdate>,
    /// Offers left out, with the reason.
    pub excluded: Vec<(CandidateId, Exclusion)>,
    /// Restore point rule.
    pub restore_point: RestorePointRule,
}

impl BatchPlan {
    /// Total download size.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.items
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.candidate.size_bytes))
    }

    /// Whether anything in the plan is likely to need a restart.
    #[must_use]
    pub fn reboot_likely(&self) -> bool {
        self.items.iter().any(OfferedUpdate::reboot_likely)
    }
}

/// Builds the install plan. `offers` should come from
/// [`crate::policy::evaluate_all`] (one per device).
#[must_use]
pub fn plan(offers: &[OfferedUpdate], selection: &Selection, skip: &SkipSet) -> BatchPlan {
    let mut items = Vec::new();
    let mut excluded = Vec::new();
    for o in offers {
        let why = match selection {
            Selection::All => match o.left_out() {
                Some(LeftOut::Firmware) => Some(Exclusion::FirmwareNeedsExplicitChoice),
                Some(LeftOut::AddsSoftware) => Some(Exclusion::AddsSoftware),
                None if skip.skips(o) => Some(Exclusion::Skipped),
                None => None,
            },
            Selection::Only(ids) if ids.contains(&o.candidate.id) => None,
            Selection::Only(_) => Some(Exclusion::NotSelected),
        };
        match why {
            Some(w) => excluded.push((o.candidate.id.clone(), w)),
            None => items.push(o.clone()),
        }
    }
    // Stable: keeps the offer order within a group.
    items.sort_by_key(|o| {
        (
            o.tier == Tier::Firmware,
            o.category == Category::Display,
            o.tier,
        )
    });
    let restore_point = if items
        .iter()
        .any(|o| matches!(o.tier, Tier::BootCriticalStorage | Tier::Firmware))
    {
        RestorePointRule::Required
    } else {
        RestorePointRule::Recommended
    };
    BatchPlan {
        items,
        excluded,
        restore_point,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        device::{Candidate, CandidateSource, SignerClass, UntrustedText},
        ids::{DeviceInstanceId, UpdateId},
        policy::OfferReason,
    };

    fn offer(n: u8, category: Category, tier: Tier) -> OfferedUpdate {
        let source = CandidateSource::WindowsUpdate {
            update_id: UpdateId::new(format!("00000000-0000-0000-0000-0000000000{n:02x}")).unwrap(),
            revision: 1,
        };
        OfferedUpdate {
            candidate: Candidate {
                id: source.candidate_id(),
                device: DeviceInstanceId::new(format!("DEV\\{n}")).unwrap(),
                source,
                version: None,
                date: None,
                provider: None,
                size_bytes: u64::from(n) * 1000,
                signer: SignerClass::Whql,
                match_rank: None,
                class_guid: None,
                title: UntrustedText::new(format!("driver {n}")),
                reboot_likely: n == 1,
                effect: crate::effect::PackageEffect::Unknown,
            },
            device_name: UntrustedText::new(format!("device {n}")),
            installed_version: None,
            category,
            tier,
            reason: OfferReason::Newer,
        }
    }

    fn sample() -> Vec<OfferedUpdate> {
        vec![
            offer(1, Category::Storage, Tier::BootCriticalStorage),
            offer(2, Category::Network, Tier::Network),
            offer(3, Category::Display, Tier::Normal),
            offer(4, Category::System, Tier::Firmware),
            offer(5, Category::Audio, Tier::Normal),
        ]
    }

    fn ids(p: &BatchPlan) -> Vec<String> {
        p.items.iter().map(|o| o.device_name.to_string()).collect()
    }

    #[test]
    fn all_orders_by_tier_and_excludes_firmware() {
        let p = plan(&sample(), &Selection::All, &SkipSet::default());
        // Display (3) goes after network and storage.
        assert_eq!(ids(&p), ["device 5", "device 2", "device 1", "device 3"]);
        assert_eq!(p.excluded.len(), 1);
        assert_eq!(p.excluded[0].1, Exclusion::FirmwareNeedsExplicitChoice);
        assert_eq!(p.restore_point, RestorePointRule::Required); // storage present
        assert!(p.reboot_likely());
        assert_eq!(p.total_bytes(), 11_000);
    }

    #[test]
    fn skip_set_by_candidate_and_category() {
        let offers = sample();
        let mut skip = SkipSet::default();
        assert!(skip.toggle(&offers[2].candidate.id)); // display
        assert!(skip.toggle_category(Category::Storage));
        let p = plan(&offers, &Selection::All, &skip);
        assert_eq!(ids(&p), ["device 5", "device 2"]);
        assert_eq!(p.restore_point, RestorePointRule::Recommended);
        assert!(!skip.toggle(&offers[2].candidate.id));
        assert!(!skip.toggle_category(Category::Storage));
        assert_eq!(skip, SkipSet::default());
    }

    #[test]
    fn explicit_selection_may_include_firmware_and_ignores_skips() {
        let offers = sample();
        let mut skip = SkipSet::default();
        skip.toggle_category(Category::System);
        let sel = Selection::Only([offers[3].candidate.id.clone()].into());
        let p = plan(&offers, &sel, &skip);
        assert_eq!(ids(&p), ["device 4"]);
        assert_eq!(p.restore_point, RestorePointRule::Required);
        assert_eq!(p.excluded.len(), 4);
    }

    #[test]
    fn graphics_install_last_but_before_firmware() {
        let mut offers = sample();
        offers.push(offer(6, Category::Display, Tier::Normal));
        let sel = Selection::Only(offers.iter().map(|o| o.candidate.id.clone()).collect());
        let p = plan(&offers, &sel, &SkipSet::default());
        assert_eq!(
            ids(&p),
            [
                "device 5", "device 2", "device 1", "device 3", "device 6", "device 4"
            ]
        );
    }

    #[test]
    fn empty_plan_is_fine() {
        let p = plan(&[], &Selection::All, &SkipSet::default());
        assert!(p.items.is_empty());
        assert_eq!(p.restore_point, RestorePointRule::Recommended);
    }

    #[test]
    fn adds_software_excluded_from_all_but_installable_explicitly() {
        let mut wrap = offer(7, Category::Input, Tier::Normal);
        wrap.candidate.effect = crate::effect::PackageEffect::InboxWrapper;
        wrap.reason = OfferReason::ReplacesGeneric;
        let normal = offer(8, Category::Audio, Tier::Normal);
        let offers = vec![wrap.clone(), normal];

        let p = plan(&offers, &Selection::All, &SkipSet::default());
        assert_eq!(ids(&p), ["device 8"]);
        assert_eq!(
            p.excluded,
            vec![(wrap.candidate.id.clone(), Exclusion::AddsSoftware)]
        );

        let sel = Selection::Only([wrap.candidate.id.clone()].into());
        let p = plan(&offers, &sel, &SkipSet::default());
        assert_eq!(ids(&p), ["device 7"]);
    }

    #[test]
    fn display_driver_marks_plan_reboot_likely() {
        let gpu = offer(3, Category::Display, Tier::Normal);
        assert!(!gpu.candidate.reboot_likely);
        let p = plan(&[gpu], &Selection::All, &SkipSet::default());
        assert!(p.reboot_likely());
    }
}
