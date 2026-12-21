// SPDX-License-Identifier: GPL-3.0-or-later
//
// Parts of this crate are ports of Snappy Driver Installer Origin (SDIO),
// Copyright (C) Glenn Delahoy and contributors, GPL-3.0-or-later; each
// ported file names the C++ it follows. See this crate's NOTICE.

//! # detent-sdio
//!
//! Driver packs from Snappy Driver Installer Origin (SDIO) that the user
//! **already has on disk**, as a Detent [`Source`](detent_core::Source):
//! [`PackSource`]. Pure Rust; nothing here downloads packs (PLAN §6).
//!
//! The user points Detent at an SDIO folder (`drivers\DP_*.7z` +
//! `indexes\SDIO\*.bin`). Then:
//!
//! 1. [`collection`] finds the packs and loads each one's index
//!    ([`sdw`] container, [`index`] records). Packs without a readable
//!    index are reported, not guessed at.
//! 2. [`matcher`] ranks every index entry that matches a device the way
//!    SDIO does and picks SDIO's choice; [`PackSource`] turns it into a
//!    [`CandidateSource::Pack`](detent_core::CandidateSource::Pack)
//!    candidate with its [`MatchRank`](detent_core::device::MatchRank).
//! 3. [`extract`] unpacks only that driver's folder into the helper's
//!    staging folder, decoding only the 7z blocks that hold it.
//! 4. [`verify`] treats the index as untrusted: it re-reads the extracted
//!    INF ([`inf`], a port of SDIO's own INF indexer) and its catalog
//!    ([`catalog`]) and checks they say what the candidate claimed. The
//!    helper then checks the catalog's signature (WinVerifyTrust) on the
//!    [`VerifiedPackage`](verify::VerifiedPackage) this returns.
//!
//! [`listing`] reads indexes without their packs, one record per INF, for
//! a server that only knows the packs from a torrent's file list.
//!
//! All parsers take untrusted bytes: they bound sizes and counts, return
//! errors instead of panicking, and are property-tested on garbage input.

#![cfg_attr(test, allow(clippy::unwrap_used))]
pub mod catalog;
pub mod collection;
pub mod error;
pub mod extract;
pub mod index;
pub mod inf;
pub mod listing;
pub mod matcher;
pub mod sdw;
pub mod source;
pub mod verify;

pub use source::PackSource;
