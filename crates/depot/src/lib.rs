//! Detent depot: a self-hosted driver server. See `docs/DEPOT.md`.
//!
//! The server binary, HTTP API, index store, subscribers, plans, shelf and
//! feed build on [`source`]: one [`source::Indexer`] and one
//! [`source::Fetcher`] per upstream.

pub mod api;
pub mod bundle;
pub mod config;
pub mod depot;
pub mod guard;
pub mod net;
pub mod page;
pub mod plan;
pub mod shelf;
pub mod source;
pub mod sources;
pub mod store;
#[cfg(test)]
mod testing;
