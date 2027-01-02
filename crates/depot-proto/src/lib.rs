//! Wire types between a Detent **depot** (the self-hosted driver server,
//! `detent-depot`) and Detent on a PC. See `docs/DEPOT.md`.
//!
//! JSON over HTTP. Every request except `POST /v1/pair` carries
//! `Authorization: Bearer <token>`. Every type here is untrusted input on
//! the receiving side: the PC re-verifies anything it installs, and the depot
//! validates every inventory it stores.
//!
//! | Method | Path | Body → reply |
//! |---|---|---|
//! | POST | `/v1/pair` | [`PairRequest`] → [`PairResponse`] |
//! | POST | `/v1/inventory` | [`Inventory`] → [`InventoryAck`] |
//! | POST | `/v1/match` | [`Inventory`] → [`MatchResponse`] (no subscription change) |
//! | GET | `/v1/updates?after=<gen>&wait=<secs>` | → [`UpdatesResponse`] (long poll, `wait` ≤ 60) |
//! | GET | `/v1/offers/{offer_id}` | → [`Offer`] (re-resolve; 404 if withdrawn) |
//! | GET | `/v1/bundles/{sha256}` | → `application/zip` ([`BUNDLE_MANIFEST`] inside) |
//! | GET | `/v1/status` | → [`DepotStatus`] |
//! | DELETE | `/v1/device` | → 204 (unsubscribe, revoke this token) |

use detent_core::{
    device::Device,
    ids::{ClassGuid, DeviceInstanceId, HardwareId},
    version::{DriverDate, DriverVersion},
};
use serde::{Deserialize, Serialize};

/// Protocol version; the path prefix is `/v{API_VERSION}`.
pub const API_VERSION: u32 = 1;

/// Default TCP port.
pub const DEFAULT_PORT: u16 = 8740;

/// Name of the manifest file at the root of every bundle zip.
pub const BUNDLE_MANIFEST: &str = "detent-bundle.json";

/// Longest long-poll the depot honours, in seconds.
pub const MAX_WAIT_SECS: u32 = 60;

/// `POST /v1/pair`: exchange a one-time pairing code for a device token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairRequest {
    /// The one-time code `detent-depot pair` printed.
    pub code: String,
    /// The PC's name, for the depot's device list. Display only.
    pub device_name: String,
    /// Detent's version on the PC.
    pub client_version: String,
}

/// Reply to [`PairRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairResponse {
    /// This PC's id at the depot.
    pub device_id: String,
    /// Bearer token for every later request. Shown once.
    pub token: String,
    /// The depot's display name.
    pub depot_name: String,
    /// The depot's version.
    pub depot_version: String,
}

/// What the matcher needs about this Windows install (mirrors
/// `detent_sdio::matcher::Target`, which the proto does not depend on).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchTarget {
    /// `dwMajorVersion` (10 on Windows 10 and 11).
    pub major: i32,
    /// `dwMinorVersion`.
    pub minor: i32,
    /// Build number (22000+ = Windows 11).
    pub build: i32,
    /// `"amd64"`, `"x86"` or `"arm64"`.
    pub arch: String,
    /// Whether the PC is a notebook.
    pub laptop: bool,
    /// SDIO's notebook vendor marker for the system manufacturer.
    pub marker: String,
}

/// SMBIOS identity, used to pick OEM catalogs (Dell, HP, Lenovo). All
/// untrusted, all optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemInfo {
    /// System manufacturer (`Win32_ComputerSystem.Manufacturer`).
    pub manufacturer: Option<String>,
    /// System model / product name.
    pub model: Option<String>,
    /// System SKU (Dell system id, HP platform id are derived from this or
    /// the baseboard product).
    pub sku: Option<String>,
    /// Lenovo machine type (first 4 characters of the model, e.g. `21CB`).
    pub lenovo_machine_type: Option<String>,
    /// Baseboard manufacturer.
    pub baseboard_manufacturer: Option<String>,
    /// Baseboard product (HP platform id, motherboard model).
    pub baseboard_product: Option<String>,
}

/// A PC's inventory: `POST /v1/inventory` (subscribe/refresh) and
/// `POST /v1/match` (one-off).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    /// Present devices, as Detent's inventory reads them.
    pub devices: Vec<Device>,
    /// The Windows install.
    pub target: MatchTarget,
    /// SMBIOS identity.
    #[serde(default)]
    pub system: SystemInfo,
    /// Offer firmware too (off by default; firmware never joins "Install all"
    /// on the PC either).
    #[serde(default)]
    pub include_firmware: bool,
}

/// Reply to `POST /v1/inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryAck {
    /// The subscriber's generation now (unchanged if the inventory was).
    pub generation: u64,
    /// Offers the depot is still fetching for this PC.
    pub pending: u32,
}

/// Which upstream an offer comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamKind {
    /// SDIO / SamLab driver packs.
    Sdio,
    /// Microsoft Update Catalog.
    Catalog,
    /// NVIDIA.
    Nvidia,
    /// AMD.
    Amd,
    /// Intel (Driver & Support Assistant catalog).
    Intel,
    /// Dell Command Update catalogs.
    Dell,
    /// HP Image Assistant reference files.
    Hp,
    /// Lenovo update catalogs.
    Lenovo,
    /// ASUS support-site driver lists.
    Asus,
}

/// Where an offer's files are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum Payload {
    /// On the shelf: `GET /v1/bundles/{sha256}`.
    Ready {
        /// Lowercase hex SHA-256 of the bundle zip.
        sha256: String,
        /// Bundle size in bytes.
        size_bytes: u64,
    },
    /// Being fetched (or queued); `Ready` later.
    Pending {
        /// Upstream download size if known (for the PC's ETA), else 0.
        upstream_bytes: u64,
    },
    /// Indexed but not installable through the depot (e.g. a source whose
    /// terms forbid storing copies, or a format the depot cannot slice).
    /// Shown for information; never installed.
    Unavailable {
        /// Short reason. Untrusted display text.
        reason: String,
    },
}

/// One installable driver package for one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    /// Stable id at this depot (`<upstream>:<upstream-specific id>`), e.g.
    /// `sdio:DP_WLAN_25071/intel/x64/netwtw14.inf` or `catalog:<guid>`.
    pub offer_id: String,
    /// Upstream.
    pub upstream: UpstreamKind,
    /// The device this offer is for.
    pub device: DeviceInstanceId,
    /// The device id the offer matched. The PC requires the INF to list it.
    pub hardware_id: HardwareId,
    /// INF `DriverVer` version.
    pub version: Option<DriverVersion>,
    /// INF `DriverVer` date.
    pub date: Option<DriverDate>,
    /// INF provider. Untrusted display text.
    pub provider: Option<String>,
    /// INF class GUID; the extension class means an extension driver.
    pub class_guid: Option<ClassGuid>,
    /// Display title. Untrusted display text.
    pub title: String,
    /// Firmware package (never in "Install all").
    #[serde(default)]
    pub firmware: bool,
    /// What the package installs, when known (omitted when unknown so wire
    /// JSON stays backwards-compatible with v1 clients).
    #[serde(
        default,
        skip_serializing_if = "detent_core::PackageEffect::is_unknown"
    )]
    pub effect: detent_core::PackageEffect,
    /// The files.
    pub payload: Payload,
}

/// Reply to `POST /v1/match`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchResponse {
    /// Best offer per device that is newer than the installed driver
    /// (at most one function driver and any extensions per device).
    pub offers: Vec<Offer>,
}

/// Reply to `GET /v1/updates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatesResponse {
    /// The subscriber's generation. Pass it back as `after` next time.
    pub generation: u64,
    /// The whole current plan's offers whose payload is `Ready`.
    pub ready: Vec<Offer>,
    /// Offers in the plan still `Pending`.
    pub pending: u32,
    /// Offer ids that became ready after the requested generation (what a
    /// notification should mention).
    pub new_since: Vec<String>,
}

/// `detent-bundle.json` at the root of a bundle zip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    /// Offer the bundle was sliced for.
    pub offer_id: String,
    /// Upstream.
    pub upstream: UpstreamKind,
    /// Path of the INF inside the zip (forward slashes, relative): the one
    /// that lists the most of the offer's hardware ids.
    pub inf: String,
    /// Every INF in the bundle when there is more than one (a vendor package
    /// with an INF per device family), `inf` first; empty otherwise. The PC
    /// installs the one that lists the device's hardware id.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub infs: Vec<String>,
    /// Where the depot got it (display/audit only).
    pub provenance: Provenance,
}

/// Where a bundle's files came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Upstream URL or torrent file path.
    pub source: String,
    /// Upstream SHA-256 if the upstream published one and it matched.
    pub upstream_sha256: Option<String>,
    /// When the depot fetched it (RFC 3339).
    pub fetched_at: String,
}

/// `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepotStatus {
    /// Display name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Per upstream.
    pub upstreams: Vec<UpstreamStatus>,
    /// Bytes on the shelf.
    pub shelf_bytes: u64,
    /// Shelf quota in bytes.
    pub shelf_quota_bytes: u64,
    /// Subscribed PCs.
    pub subscribers: u32,
}

/// One upstream in [`DepotStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamStatus {
    /// Which.
    pub upstream: UpstreamKind,
    /// Enabled in `depot.toml`.
    pub enabled: bool,
    /// Offers indexed.
    pub offers: u64,
    /// Last successful index (RFC 3339).
    pub last_indexed: Option<String>,
    /// Last error, if the latest run failed. Untrusted display text.
    pub last_error: Option<String>,
}

/// Error body for any non-2xx reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Machine-readable code, e.g. `bad_token`, `not_found`, `bad_request`.
    pub code: String,
    /// Human-readable message.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_tags_are_stable() {
        let p = Payload::Ready {
            sha256: "ab".into(),
            size_bytes: 3,
        };
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"state":"ready","sha256":"ab","size_bytes":3}"#
        );
        assert_eq!(
            serde_json::to_string(&UpstreamKind::Sdio).unwrap(),
            r#""sdio""#
        );
    }
}
