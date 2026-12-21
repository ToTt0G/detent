// SPDX-License-Identifier: GPL-3.0-or-later

//! # detent-catalog
//!
//! Two driver [`Source`](detent_core::Source)s that look on the network,
//! beyond Windows Update, and only ever point at the vendor's or Microsoft's
//! own downloads (see `docs/SOURCES.md`):
//!
//! - [`CatalogSource`]: the **Microsoft Update Catalog**
//!   (catalog.update.microsoft.com), the public web front end of the
//!   packages Windows Update serves. Searched by the device's hardware ids;
//!   every hit's details page must list one of the device's ids, for x64 and
//!   a Windows 10/11 product that covers this PC's build. Packages are `.cab`
//!   files from Microsoft's download hosts, checked against the SHA-256 the
//!   catalog publishes.
//! - [`NvidiaSource`]: **NVIDIA's driver lookup** (the service NVIDIA's own
//!   app uses) for GeForce/RTX/Quadro GPUs: the newest Game Ready (or Studio)
//!   DCH driver for the GPU's device id and this Windows build. The package is
//!   NVIDIA's installer EXE from `us.download.nvidia.com`; we **never run
//!   it**: it is a 7-Zip self-extracting archive, and we extract only its
//!   `Display.Driver` folder and install that INF like any other driver.
//!
//! Neither service has an official API. Everything they return is untrusted:
//! pages and JSON are parsed defensively ([`mucat::parse`],
//! [`nvidia::parse`]), downloads go only to allow-listed hosts over HTTPS
//! ([`net`]), archives are extracted with path and size checks
//! ([`extract`]), and [`package`] re-reads the extracted INF and its
//! catalog the same way the driver-pack source does, so the helper's
//! `WinVerifyTrust` runs on what we actually install.
//!
//! Network etiquette: a plain `Detent/<version>` user agent, at most two
//! requests in flight to each service with a pause between them
//! ([`net::Limiter`]), and an on-disk cache ([`cache`]) so a second scan
//! does not ask again. A service that can't be reached is one soft failure
//! in the scan stream; it never stops the other sources.
//!
//! [`dedupe`] drops catalog/NVIDIA candidates that Windows Update already
//! offers (Windows trusts its own channel most).

#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod blocking;
mod cab_extract;
pub mod cache;
pub mod dedupe;
pub mod embedded;
pub mod error;
pub mod extract;
pub mod mucat;
pub mod net;
pub mod nvidia;
pub mod package;
pub mod signer;

pub use mucat::{CatalogConfig, CatalogSource};
pub use nvidia::{NvidiaConfig, NvidiaSource};
pub use package::VerifiedDriver;

/// See [`detent_sdio::source::device_suffix`].
pub(crate) fn device_suffix(id: &detent_core::CandidateId) -> String {
    detent_sdio::source::device_suffix(id)
}

/// The user agent of every request: the product and where to find it.
/// Nothing about the user or the PC.
pub const USER_AGENT: &str = concat!(
    "Detent/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/ToTt0G/detent)"
);
