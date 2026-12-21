// SPDX-License-Identifier: GPL-3.0-or-later

//! One error type for both sources, and its mapping to core's [`Failure`].

use std::path::{Path, PathBuf};

use detent_core::source::{Failure, FailureKind};

/// What went wrong in a catalog or NVIDIA operation.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    /// The service could not be reached, or the transfer broke off.
    #[error("{service} could not be reached: {message}")]
    Network {
        /// Which service.
        service: &'static str,
        /// Detail.
        message: String,
    },
    /// The service answered with an HTTP error.
    #[error("{service} answered HTTP {status}")]
    Http {
        /// Which service.
        service: &'static str,
        /// The status code.
        status: u16,
    },
    /// The answer was not what we expect (the page layout or the JSON
    /// changed, or it is not the service at all).
    #[error("{service} sent an answer Detent does not understand: {message}")]
    Unexpected {
        /// Which service.
        service: &'static str,
        /// Detail.
        message: String,
    },
    /// A URL outside the allow-list, or not HTTPS.
    #[error(
        "refused to download from {}: not an allowed HTTPS host",
        short_url(.0)
    )]
    NotAllowed(String),
    /// A response or file is larger than we accept.
    #[error("{what} is larger than {limit} bytes")]
    TooLarge {
        /// What.
        what: &'static str,
        /// The cap.
        limit: u64,
    },
    /// The downloaded file's hash is not the one the service published.
    #[error("the downloaded file's SHA-256 does not match the one the catalog published")]
    HashMismatch,
    /// The candidate or staged token is not ours, or the service now
    /// describes a different driver than the one that was offered.
    #[error("{0}")]
    Mismatch(String),
    /// The extracted package is not what was offered.
    #[error("{0}")]
    Verification(String),
    /// An archive (cab or 7z) could not be read.
    #[error("{path}: {message}")]
    Archive {
        /// The archive.
        path: PathBuf,
        /// Detail.
        message: String,
    },
    /// File system error.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// Nothing to do this with (no staging folder, unsupported system).
    #[error("{0}")]
    Unavailable(String),
    /// Cancelled by dropping the future or stream.
    #[error("cancelled")]
    Cancelled,
}

impl SourceError {
    /// An I/O error on `path`.
    pub fn io(path: impl AsRef<Path>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.as_ref().to_owned(),
            source,
        }
    }

    /// Core's failure for this error.
    #[must_use]
    pub fn into_failure(self) -> Failure {
        let (kind, retryable) = match &self {
            Self::Network { .. } => (FailureKind::Network, true),
            Self::Http { status, .. } => (FailureKind::Network, *status >= 500 || *status == 429),
            Self::Unexpected { .. } | Self::Unavailable(_) => {
                (FailureKind::ServiceUnavailable, false)
            }
            Self::NotAllowed(_)
            | Self::HashMismatch
            | Self::Mismatch(_)
            | Self::Verification(_)
            | Self::Archive { .. }
            | Self::TooLarge { .. } => (FailureKind::Verification, false),
            Self::Io { .. } => (FailureKind::Other, true),
            Self::Cancelled => (FailureKind::Cancelled, false),
        };
        Failure::new(kind, self.to_string(), retryable)
    }
}

impl From<SourceError> for Failure {
    fn from(e: SourceError) -> Self {
        e.into_failure()
    }
}

impl From<detent_sdio::error::PackError> for SourceError {
    fn from(e: detent_sdio::error::PackError) -> Self {
        Self::Verification(e.to_string())
    }
}

/// A server-supplied URL for a message: escaped, at most 200 characters.
fn short_url(u: &str) -> String {
    let mut s: String = u.chars().take(200).flat_map(char::escape_debug).collect();
    if u.chars().nth(200).is_some() {
        s.push('…');
    }
    s
}
