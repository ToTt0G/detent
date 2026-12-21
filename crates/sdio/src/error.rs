// SPDX-License-Identifier: GPL-3.0-or-later

//! Error types. Every parser here returns one of these instead of panicking:
//! indexes, INFs, catalogs and packs come from disk and are untrusted.

use std::path::PathBuf;

use detent_core::source::{Failure, FailureKind};

/// An SDIO `.bin` index could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IndexError {
    /// The data ended early.
    #[error("index truncated in {0}")]
    Truncated(&'static str),
    /// Not an `"SDW"` file.
    #[error("not an SDIO index (bad magic)")]
    BadMagic,
    /// A format version SDIO itself would not load.
    #[error("unsupported SDIO index version {0:#x}")]
    UnsupportedVersion(i32),
    /// Claims to inflate to more than we accept.
    #[error("index too large ({0} bytes uncompressed)")]
    TooLarge(u64),
    /// Structurally invalid.
    #[error("corrupt index: {0}")]
    Corrupt(&'static str),
}

/// A driver pack or its index could not be used.
#[derive(Debug, thiserror::Error)]
pub enum PackError {
    /// Reading a file failed.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The pack's index is unusable.
    #[error("{path}: {source}")]
    Index {
        /// The index file.
        path: PathBuf,
        /// What is wrong with it.
        source: IndexError,
    },
    /// The 7z archive is unusable.
    #[error("{path}: {message}")]
    Archive {
        /// The pack.
        path: PathBuf,
        /// What went wrong.
        message: String,
    },
    /// The pack has no SDIO index next to it.
    #[error("{0}: no SDIO index for this pack (index it with SDIO first)")]
    NoIndex(PathBuf),
    /// The pack's file name can't be used in a manifest id.
    #[error("{0}: unsupported pack file name")]
    BadName(PathBuf),
    /// A manifest id names no known pack or entry.
    #[error("unknown driver-pack entry {0}")]
    UnknownEntry(String),
    /// The index points at files the pack doesn't contain, or the extracted
    /// files contradict what the index claims.
    #[error("{0}")]
    Mismatch(String),
    /// Extraction or verification was cancelled.
    #[error("cancelled")]
    Cancelled,
}

impl PackError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// The matching [`Failure`] for the `Source` seam.
    #[must_use]
    pub fn into_failure(self, kind: FailureKind) -> Failure {
        let kind = match &self {
            Self::Cancelled => FailureKind::Cancelled,
            Self::Mismatch(_) => FailureKind::Verification,
            _ => kind,
        };
        // Disk errors (a pack on a USB stick that was pulled) may go away.
        let retryable = matches!(self, Self::Io { .. });
        Failure::new(kind, self.to_string(), retryable)
    }
}
