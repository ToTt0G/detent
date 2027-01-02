//! # detent-core
//!
//! Everything Detent knows and decides, with no Windows APIs, no UI and no
//! admin rights, so it builds and is unit-tested on any OS.
//!
//! - [`ids`], [`version`], [`device`]: the domain model (devices, installed
//!   drivers, candidates, untrusted third-party text).
//! - [`category`]: the one device-class table (UI group + policy tier).
//! - [`policy`]: Windows' driver ranking plus Detent's stricter rules; tiers.
//! - [`batch`]: skip set, selection, install order.
//! - [`pipeline`]: the parallel-download / serial-install scheduler (pure state machine).
//! - [`eta`]: honest, coarse time estimates.
//! - [`journal`]: before/after records, restore points, undoable rollbacks.
//! - [`source`]: the seams other crates implement (`Inventory`, `Source`,
//!   `Installer`, `BatchRunner`).
//! - [`runner`]: `LocalRunner`, which drives the scheduler with real work.
//! - [`fake`] (feature `fake`): the prototype's data for UI/CLI development.
//!
//! Runtime-agnostic: only `futures` traits; the app runs this on GPUI's
//! executor, the helper and CLI on whatever they choose.

#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod batch;
pub mod category;
pub mod device;
pub mod effect;
pub mod eta;
#[cfg(any(test, feature = "fake"))]
pub mod fake;
pub mod ids;
pub mod journal;
pub mod pipeline;
pub mod policy;
pub mod runner;
pub mod source;
pub mod version;

pub use batch::{BatchPlan, Selection, SkipSet};
pub use category::Category;
pub use device::{
    Candidate, CandidateSource, Device, InstalledDriver, SignerClass, UntrustedText, is_invisible,
};
pub use effect::{LeftOut, PackageEffect};
pub use ids::{CandidateId, DeviceInstanceId, HardwareId, ManifestId, UpdateId};
pub use pipeline::{Scheduler, SchedulerConfig};
pub use policy::{OfferedUpdate, Tier};
pub use source::{BatchRunner, Failure, Installer, Inventory, Source};
