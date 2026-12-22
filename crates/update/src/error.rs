use std::path::PathBuf;

/// Everything that can stop an update. None of these is fatal for the app:
/// the caller logs it, shows nothing (background check) or a short message
/// (user-initiated), and tries again on the next schedule.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UpdateError {
    /// The network request failed (offline, DNS, TLS, HTTP status).
    #[error("network: {0}")]
    Network(String),
    /// GitHub's release list could not be read as one.
    #[error("the release list is not valid: {0}")]
    BadReleaseList(String),
    /// A response was larger than the cap for its kind.
    #[error("{what} is larger than {limit} bytes")]
    TooLarge { what: &'static str, limit: u64 },
    /// No feed key is compiled in for this build (release key not created
    /// yet): nothing can be verified, so nothing is installed.
    #[error("this build has no update-feed key; it cannot install updates")]
    NoFeedKey,
    /// The minisign signature over the feed is missing, malformed or wrong.
    #[error("the update feed signature is not valid: {0}")]
    BadSignature(String),
    /// The signed trusted comment does not match what we expect.
    #[error("the update feed is for another channel or format: {0}")]
    BadTrustedComment(String),
    /// The feed is older than one we have already seen (rollback or freeze).
    #[error("the update feed is older than one already seen ({seen} > {got})")]
    StaleFeed { seen: u64, got: u64 },
    /// The feed is signed but its content is not what we expect.
    #[error("the update feed is malformed: {0}")]
    BadFeed(String),
    /// The package does not match the size or SHA-256 in the signed feed.
    #[error("the downloaded package does not match the signed feed: {0}")]
    PackageMismatch(String),
    /// A file in the package is not Authenticode-signed by our publisher.
    #[error("{file}: publisher check failed: {reason}")]
    Publisher { file: String, reason: String },
    /// The package could not be read as a Velopack package.
    #[error("the package is not a valid Velopack package: {0}")]
    BadPackage(String),
    /// The operation needs Windows (Authenticode, UAC, Velopack apply).
    #[error("not supported on this platform")]
    Unsupported,
    /// Detent is not installed per-machine (portable or dev run): nothing to apply to.
    #[error("Detent is not installed in Program Files; cannot apply updates here: {0}")]
    NotInstalled(String),
    /// The user declined the UAC prompt.
    #[error("the update was cancelled at the administrator prompt")]
    ElevationCancelled,
    /// A file operation failed.
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// Velopack's Update.exe failed or a Win32 call failed.
    #[error("{0}")]
    Apply(String),
}

impl UpdateError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        UpdateError::Io {
            path: path.into(),
            source,
        }
    }
}
