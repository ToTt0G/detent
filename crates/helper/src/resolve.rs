//! Turns the ids in an `Install` request into offers, trusting nothing the
//! caller said (THREAT_MODEL T1).
//!
//! The helper reads the device list itself, asks each needed source to scan
//! again (for Windows Update that is a fresh WUA search) or, for sources
//! that can, looks the requested ids up directly ([`ItemLookup`]: the
//! Microsoft Update Catalog by update id, NVIDIA for the requested channel),
//! keeps only the candidates whose ids were requested, and runs
//! [`detent_core::policy::evaluate_all`] on them. A request succeeds only if
//! **every** requested item is found and offered by policy; otherwise nothing
//! is shown or installed and the error names what changed (the UI rescans).

use std::sync::Arc;

use detent_core::{
    device::{Candidate, CandidateSource, Device, SourceKind},
    policy::{self, Blocklist, OfferedUpdate, PolicyOptions, RejectReason},
    source::{Failure, Inventory, Source},
};
use detent_ipc::{ErrorCode, InstallItem, IpcError};
use futures::{StreamExt, future::BoxFuture};

/// Finds the candidates for requested items directly, instead of a full
/// scan of the source (which for a web source would repeat every search).
pub trait ItemLookup: Send + Sync {
    /// The source kind this looks up; replaces scanning sources of that kind.
    fn kind(&self) -> SourceKind;

    /// Candidates for those of `items` that are of [`ItemLookup::kind`],
    /// among `devices`.
    fn lookup<'a>(
        &'a self,
        items: &'a [InstallItem],
        devices: &'a [Device],
    ) -> BoxFuture<'a, Result<Vec<Candidate>, Failure>>;
}

/// Why a request could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    /// The device list could not be read.
    #[error("Detent's helper could not read the device list: {0}")]
    Inventory(Failure),
    /// A source failed, so some items could not be found.
    #[error("{0}")]
    Source(Failure),
    /// Items no source offers any more.
    #[error("{}", not_found_text(.0))]
    NotFound(Vec<InstallItem>),
    /// Items policy refuses, with the reason for each.
    #[error("Detent's helper refused: {}", policy_text(.0))]
    Policy(Vec<(String, RejectReason)>),
}

fn not_found_text(missing: &[InstallItem]) -> String {
    let what: Vec<String> = missing.iter().take(3).map(describe).collect();
    let detail = if what.is_empty() {
        String::new()
    } else if missing.len() > what.len() {
        format!(
            " ({}, +{} more)",
            what.join(", "),
            missing.len() - what.len()
        )
    } else {
        format!(" ({})", what.join(", "))
    };
    let mut t = format!(
        "{} of the requested drivers are no longer offered; scan again{detail}",
        missing.len()
    );
    if missing
        .iter()
        .any(|i| matches!(i, InstallItem::InstallPackDriver { .. }))
    {
        t.push_str(
            ". Driver packs install only from folders Detent's helper has been allowed \
             to use (add the folder again in Settings → Driver packs)",
        );
    }
    t
}

fn policy_text(v: &[(String, RejectReason)]) -> String {
    v.iter()
        .map(|(what, why)| format!("{what}: {}", reject_text(why)))
        .collect::<Vec<_>>()
        .join("; ")
}

impl ResolveError {
    /// The protocol error for this failure.
    #[must_use]
    pub fn to_ipc(&self) -> IpcError {
        let code = match self {
            Self::Inventory(_) | Self::Source(_) => ErrorCode::Internal,
            Self::NotFound(_) => ErrorCode::NotFound,
            Self::Policy(_) => ErrorCode::Policy,
        };
        IpcError {
            code,
            message: self.to_string(),
        }
    }
}

/// A user-facing reason for a policy refusal.
#[must_use]
pub fn reject_text(r: &RejectReason) -> String {
    match r {
        RejectReason::WrongDevice => "it is not for this device".into(),
        RejectReason::Blocklisted(why) => format!("it is on a blocklist ({why})"),
        RejectReason::UntrustedSignature => "its signature is not trusted".into(),
        RejectReason::WeakerSignature => {
            "its signature is weaker than the installed driver's".into()
        }
        RejectReason::WorseMatch => {
            "it matches the device less well than the installed driver".into()
        }
        RejectReason::GenericMatch => {
            "it matches only a generic id, and the device already works".into()
        }
        RejectReason::UnknownDate => "its date is unknown, so it can't be shown to be newer".into(),
        RejectReason::SentinelDate => "it carries a placeholder date".into(),
        RejectReason::Older => "it is older than the installed driver".into(),
        RejectReason::NotNewer => "it is not newer than the installed driver".into(),
        RejectReason::StorageFromPack => "storage drivers come from Windows Update only".into(),
        RejectReason::PackForWorkingDevice => {
            "driver packs are used only for devices without a working driver".into()
        }
        RejectReason::NameOnly => {
            "it only renames the device; the current driver already works".into()
        }
    }
}

/// Resolves requests against the helper's own sources.
pub struct Resolver<'a> {
    /// The device list.
    pub inventory: &'a dyn Inventory,
    /// One source per kind.
    pub sources: &'a [Arc<dyn Source>],
    /// Direct lookups; a kind with one is not scanned.
    pub lookups: &'a [Arc<dyn ItemLookup>],
    /// Blocked driver/device pairs.
    pub blocklist: &'a Blocklist,
    /// Policy options.
    pub policy: PolicyOptions,
}

impl std::fmt::Debug for Resolver<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver").finish_non_exhaustive()
    }
}

/// What a request resolved to.
#[derive(Debug, Clone)]
pub struct Resolved {
    /// The devices as read now.
    pub devices: Vec<Device>,
    /// One offer per requested item, in request order.
    pub offers: Vec<OfferedUpdate>,
}

/// Whether `c` is what `item` asks for.
#[must_use]
pub fn matches(item: &InstallItem, c: &Candidate) -> bool {
    match (item, &c.source) {
        (
            InstallItem::InstallWindowsUpdate { update_id },
            CandidateSource::WindowsUpdate { update_id: u, .. },
        )
        | (
            InstallItem::InstallCatalogDriver { update_id },
            CandidateSource::Catalog { update_id: u, .. },
        ) => u == update_id,
        (
            InstallItem::InstallPackDriver { manifest_id },
            CandidateSource::Pack { manifest_id: m, .. },
        ) => m == manifest_id,
        (
            InstallItem::InstallDepotDriver {
                offer_id,
                bundle_sha256,
                hardware_id,
            },
            CandidateSource::Depot {
                offer_id: o,
                bundle_sha256: b,
                hardware_id: h,
                ..
            },
        ) => o == offer_id && h == hardware_id && (bundle_sha256.is_none() || b == bundle_sha256),
        // A local upstream's bundle is only ever installed by its hash.
        (
            InstallItem::InstallUpstreamDriver {
                offer_id,
                bundle_sha256: Some(want),
                hardware_id,
            },
            CandidateSource::Upstream {
                offer_id: o,
                bundle_sha256: Some(b),
                hardware_id: h,
                ..
            },
        ) => o == offer_id && h == hardware_id && b == want,
        (
            InstallItem::InstallNvidiaDriver {
                download_id,
                studio,
            },
            CandidateSource::Nvidia {
                download_id: d,
                studio: s,
                ..
            },
        ) => d == download_id && s == studio,
        _ => false,
    }
}

/// The source kind an item comes from.
#[must_use]
pub fn kind_of(item: &InstallItem) -> SourceKind {
    match item {
        InstallItem::InstallWindowsUpdate { .. } => SourceKind::WindowsUpdate,
        InstallItem::InstallPackDriver { .. } => SourceKind::Pack,
        InstallItem::InstallCatalogDriver { .. } => SourceKind::Catalog,
        InstallItem::InstallNvidiaDriver { .. } => SourceKind::Nvidia,
        InstallItem::InstallDepotDriver { .. } => SourceKind::Depot,
        InstallItem::InstallUpstreamDriver { .. } => SourceKind::Upstream,
    }
}

fn describe(item: &InstallItem) -> String {
    match item {
        InstallItem::InstallWindowsUpdate { update_id } => format!("Windows Update {update_id}"),
        InstallItem::InstallPackDriver { manifest_id } => {
            format!("driver pack entry {manifest_id}")
        }
        InstallItem::InstallCatalogDriver { update_id } => {
            format!("Microsoft Update Catalog driver {update_id}")
        }
        InstallItem::InstallNvidiaDriver {
            download_id,
            studio,
        } => format!(
            "NVIDIA {} driver {download_id}",
            if *studio { "Studio" } else { "Game Ready" }
        ),
        InstallItem::InstallDepotDriver {
            offer_id,
            hardware_id,
            ..
        } => format!("driver server offer {offer_id} for {hardware_id}"),
        InstallItem::InstallUpstreamDriver {
            offer_id,
            hardware_id,
            ..
        } => format!("{offer_id} for {hardware_id}"),
    }
}

impl Resolver<'_> {
    /// Resolves `items` (duplicates are ignored).
    pub async fn resolve(&self, items: &[InstallItem]) -> Result<Resolved, ResolveError> {
        let mut wanted: Vec<InstallItem> = Vec::new();
        for i in items {
            if !wanted.contains(i) {
                wanted.push(i.clone());
            }
        }
        let devices = self
            .inventory
            .devices()
            .await
            .map_err(ResolveError::Inventory)?;

        let mut found: Vec<Candidate> = Vec::new();
        let mut scan_failure: Option<Failure> = None;
        for lookup in self.lookups {
            if !wanted.iter().any(|i| kind_of(i) == lookup.kind()) {
                continue;
            }
            match lookup.lookup(&wanted, &devices).await {
                Ok(cs) => found.extend(
                    cs.into_iter()
                        .filter(|c| wanted.iter().any(|i| matches(i, c))),
                ),
                Err(f) => {
                    scan_failure.get_or_insert(f);
                }
            }
        }
        for source in self.sources {
            if !wanted.iter().any(|i| kind_of(i) == source.kind())
                || self.lookups.iter().any(|l| l.kind() == source.kind())
            {
                continue;
            }
            let mut stream = source.scan(&devices);
            while let Some(r) = stream.next().await {
                match r {
                    Ok(c) if wanted.iter().any(|i| matches(i, &c)) => found.push(c),
                    Ok(_) => {}
                    Err(f) => {
                        scan_failure.get_or_insert(f);
                    }
                }
            }
        }

        let missing: Vec<InstallItem> = wanted
            .iter()
            .filter(|i| !found.iter().any(|c| matches(i, c)))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(match scan_failure {
                Some(f) => ResolveError::Source(f),
                None => ResolveError::NotFound(missing),
            });
        }

        let eval = policy::evaluate_all(&devices, found.clone(), self.blocklist, self.policy);
        let mut offers = Vec::new();
        let mut refused = Vec::new();
        for item in &wanted {
            // One source item can be offered for several identical devices
            // (device-qualified ids): every one of them is installed, and
            // the confirmation window lists each device.
            let mine: Vec<&OfferedUpdate> = eval
                .offered
                .iter()
                .filter(|o| matches(item, &o.candidate))
                .collect();
            if !mine.is_empty() {
                offers.extend(mine.into_iter().cloned());
                continue;
            }
            let reason = found
                .iter()
                .filter(|c| matches(item, c))
                .find_map(|c| {
                    eval.rejected
                        .iter()
                        .find(|(id, _)| *id == c.id)
                        .map(|(_, r)| r.clone())
                })
                .unwrap_or(RejectReason::NotNewer);
            refused.push((describe(item), reason));
        }
        if !refused.is_empty() {
            return Err(ResolveError::Policy(refused));
        }
        Ok(Resolved { devices, offers })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use detent_core::{
        fake::{FakeConfig, FakeScenario},
        ids::{ManifestId, UpdateId},
    };

    fn item(c: &Candidate) -> InstallItem {
        detent_ipc::client::install_item(c)
    }

    fn run(
        s: FakeScenario,
        items: &[InstallItem],
        opts: PolicyOptions,
    ) -> Result<Resolved, ResolveError> {
        let (inv, sources, _) = s.into_fakes(FakeConfig::instant());
        let r = Resolver {
            inventory: inv.as_ref(),
            sources: &sources,
            lookups: &[],
            blocklist: &Blocklist::default(),
            policy: opts,
        };
        futures::executor::block_on(r.resolve(items))
    }

    #[test]
    fn resolves_offered_items_in_request_order() {
        let s = FakeScenario::prototype();
        let eval = policy::evaluate_all(
            &s.devices,
            s.candidates.clone(),
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        let mut items: Vec<InstallItem> = eval.offered.iter().map(|o| item(&o.candidate)).collect();
        items.reverse();
        items.push(items[0].clone()); // duplicate: ignored
        let r = run(s, &items, PolicyOptions::default()).unwrap();
        assert_eq!(r.offers.len(), eval.offered.len());
        assert!(matches(&items[0], &r.offers[0].candidate));
    }

    #[test]
    fn unknown_ids_are_not_found() {
        let items = [InstallItem::InstallWindowsUpdate {
            update_id: UpdateId::new("00000000-0000-4000-8000-000000000000").unwrap(),
        }];
        let e = run(FakeScenario::prototype(), &items, PolicyOptions::default()).unwrap_err();
        assert!(matches!(e, ResolveError::NotFound(ref v) if v.len() == 1));
        assert_eq!(e.to_ipc().code, ErrorCode::NotFound);
        assert!(!e.to_string().contains("Driver packs"));
        let items = [InstallItem::InstallPackDriver {
            manifest_id: ManifestId::new("nope").unwrap(),
        }];
        let e = run(FakeScenario::prototype(), &items, PolicyOptions::default()).unwrap_err();
        assert!(matches!(e, ResolveError::NotFound(_)));
        assert!(e.to_string().contains("Settings → Driver packs"), "{e}");
    }

    #[test]
    fn policy_is_rechecked_not_trusted() {
        // The UI offered it, but the helper's own blocklist refuses it.
        let s = FakeScenario::prototype();
        let eval = policy::evaluate_all(
            &s.devices,
            s.candidates.clone(),
            &Blocklist::default(),
            PolicyOptions::default(),
        );
        let offered = eval.offered[0].candidate.clone();
        let (inv, sources, _) = s.into_fakes(FakeConfig::instant());
        let block = Blocklist {
            entries: vec![policy::BlockEntry {
                hardware_id_prefix: None,
                provider: offered.provider.clone(),
                versions: None,
                reason: "known bad".into(),
            }],
        };
        let r = Resolver {
            inventory: inv.as_ref(),
            sources: &sources,
            lookups: &[],
            blocklist: &block,
            policy: PolicyOptions::default(),
        };
        let e = futures::executor::block_on(r.resolve(&[item(&offered)])).unwrap_err();
        match &e {
            ResolveError::Policy(v) => {
                assert_eq!(v[0].1, RejectReason::Blocklisted("known bad".into()));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(e.to_ipc().code, ErrorCode::Policy);
        assert!(e.to_string().contains("blocklist (known bad)"));
    }
}
