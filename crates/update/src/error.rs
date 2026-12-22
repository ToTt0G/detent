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
    /// GitHub's answer about a release doesn't vouch for it (no-key builds:
    /// a draft, a digest missing or different, sizes that disagree, a file
    /// from elsewhere, no package for this app).
    #[error("the release on GitHub does not check out: {0}")]
    GitHubRelease(String),
    /// The helper could not ask GitHub about the release (offline, GitHub
    /// down or rate-limited). The detail is for logs; the message is what a
    /// person sees.
    #[error("Couldn't check the update with GitHub, so nothing was changed.")]
    GitHubUnreachable(String),
    /// The update is not newer than the installed version.
    #[error("{offered} is not newer than the installed {installed}")]
    NotNewer { offered: String, installed: String },
    /// The package does not match the size or SHA-256 its release names.
    #[error("the downloaded package does not match its release: {0}")]
    PackageMismatch(String),
    /// A file in the package is not Authenticode-signed by our publisher.
    #[error("{file}: publisher check failed: {reason}")]
    Publisher { file: String, reason: String },
    /// The package could not be read as a Velopack package.
    #[error("the package is not a valid Velopack package: {0}")]
    BadPackage(String),
    /// A driver install, or another update, has the PC-wide batch lock.
    #[error("Detent is installing something, so the update was not started.")]
    Busy,
    /// The operation needs Windows (Authenticode, UAC, replacing files).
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
    /// Replacing the files failed, or a Win32 call did.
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
