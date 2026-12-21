//! Detent depot: a self-hosted driver server. See `docs/DEPOT.md`.
//!
//! The server binary, HTTP API, index store, subscribers, plans, shelf and
//! feed build on [`source`]: one [`source::Indexer`] and one
//! [`source::Fetcher`] per upstream.
//!
//! With only the `upstreams` feature (no `server`), the crate is the
//! upstreams alone: [`source`], [`bundle`], [`sources`] and the matching in
//! [`plan`]. Detent uses that half to search every upstream itself when no
//! depot is paired (`detent-sources`' local upstreams).

pub mod bundle;
pub mod plan;
pub mod source;
pub mod sources;

#[cfg(feature = "server")]
pub mod api;
#[cfg(feature = "server")]
pub mod config;
#[cfg(feature = "server")]
pub mod depot;
#[cfg(feature = "server")]
pub mod guard;
#[cfg(feature = "server")]
pub mod net;
#[cfg(feature = "server")]
pub mod page;
#[cfg(feature = "server")]
pub mod shelf;
#[cfg(feature = "server")]
pub mod store;
#[cfg(all(test, feature = "server"))]
mod testing;
