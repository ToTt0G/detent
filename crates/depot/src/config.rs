//! `depot.toml`: the depot's settings, read from its data folder.
//!
//! Every key is optional; a missing file means all defaults. Unknown keys
//! are an error, so a typo is reported instead of silently ignored.
//!
//! ```toml
//! name = "Home depot"
//! # bind = "100.101.102.103"   # default: this machine's Tailscale address, else 127.0.0.1
//! port = 8740
//! # url = "https://depot.tailnet-name.ts.net"   # for pairing links; default http://<bind>:<port>
//! allow_any_address = false    # true to allow binding 0.0.0.0 / ::
//! shelf_quota_gb = 100
//! bundle_grace_days = 14
//!
//! [torrent]
//! upload_limit_kib = 1024      # KiB/s
//! seed_hours = 24
//! seed_ratio = 1.0
//! peer_port = 8741
//!
//! [upstreams.intel]
//! enabled = true
//! store = false                # Intel's terms forbid copies; PCs download from Intel
//! ```

use std::{
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use detent_depot_proto::{DEFAULT_PORT, UpstreamKind};
use serde::{Deserialize, Serialize};

/// The settings file's name inside the data folder.
pub const CONFIG_FILE: &str = "depot.toml";

/// Every upstream, in the order the status page lists them.
pub const ALL_UPSTREAMS: [UpstreamKind; 8] = [
    UpstreamKind::Sdio,
    UpstreamKind::Catalog,
    UpstreamKind::Nvidia,
    UpstreamKind::Amd,
    UpstreamKind::Intel,
    UpstreamKind::Dell,
    UpstreamKind::Hp,
    UpstreamKind::Lenovo,
];

/// The depot's settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// The data folder (where `depot.toml` was read). Not a key in the file.
    #[serde(skip)]
    pub data_dir: PathBuf,
    /// Display name, shown to PCs and on the status page.
    pub name: String,
    /// Address to listen on. `None`: this machine's Tailscale address if it
    /// has one, else `127.0.0.1`.
    pub bind: Option<IpAddr>,
    /// TCP port.
    pub port: u16,
    /// The URL PCs reach the depot at, for pairing links (e.g. a
    /// `tailscale serve` HTTPS name). Default: `http://<bind address>:<port>`.
    pub url: Option<String>,
    /// Allow binding an unspecified address (`0.0.0.0` or `::`). Off: the
    /// depot must not be reachable from everywhere.
    pub allow_any_address: bool,
    /// Shelf size limit, in GB (10^9 bytes).
    pub shelf_quota_gb: u64,
    /// Days an unpinned bundle stays on the shelf.
    pub bundle_grace_days: u64,
    /// The SDIO torrent.
    pub torrent: TorrentConfig,
    /// Per-upstream switches, keyed by upstream (`sdio`, `catalog`, ...).
    pub upstreams: HashMap<UpstreamKind, UpstreamConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::new(),
            name: "Detent depot".into(),
            bind: None,
            port: DEFAULT_PORT,
            url: None,
            allow_any_address: false,
            shelf_quota_gb: 100,
            bundle_grace_days: 14,
            torrent: TorrentConfig::default(),
            upstreams: HashMap::new(),
        }
    }
}

/// Torrent limits (the SDIO upstream).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TorrentConfig {
    /// Upload cap in KiB/s.
    pub upload_limit_kib: u32,
    /// A downloaded pack seeds at most this many hours.
    pub seed_hours: u64,
    /// ... or until it has uploaded this many times its size.
    pub seed_ratio: f64,
    /// TCP/UDP port for peers.
    pub peer_port: u16,
}

impl Default for TorrentConfig {
    fn default() -> Self {
        Self {
            upload_limit_kib: 1024,
            seed_hours: 24,
            seed_ratio: 1.0,
            peer_port: DEFAULT_PORT + 1,
        }
    }
}

impl TorrentConfig {
    /// The upload cap in bytes per second.
    #[must_use]
    pub fn upload_limit_bytes(&self) -> u64 {
        u64::from(self.upload_limit_kib) * 1024
    }

    /// The seeding window.
    #[must_use]
    pub fn seed_window(&self) -> Duration {
        Duration::from_secs(self.seed_hours * 3600)
    }
}

/// One upstream's switches. Missing values take the upstream's default
/// ([`Config::upstream`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Index this upstream.
    pub enabled: Option<bool>,
    /// Store its payloads on the shelf. Off: its offers are shown to PCs as
    /// unavailable through the depot.
    pub store: Option<bool>,
    /// Hours between scheduled refreshes.
    pub refresh_hours: Option<u64>,
}

/// An upstream's effective switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamSettings {
    /// Index it.
    pub enabled: bool,
    /// Store its payloads.
    pub store: bool,
    /// Refresh schedule override, if set.
    pub refresh: Option<Duration>,
}

/// A `depot.toml` that could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// I/O.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// TOML syntax or an unknown key.
    #[error("{path}: {message}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
    /// A value out of range.
    #[error("{0}")]
    Invalid(String),
}

impl Config {
    /// Reads `<data_dir>/depot.toml` (defaults if it does not exist).
    pub fn load(data_dir: &Path) -> Result<Self, ConfigError> {
        let path = data_dir.join(CONFIG_FILE);
        let mut cfg = match std::fs::read_to_string(&path) {
            Ok(text) => Self::parse(&text).map_err(|message| ConfigError::Parse {
                path: path.clone(),
                message,
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(source) => return Err(ConfigError::Io { path, source }),
        };
        cfg.data_dir = data_dir.to_path_buf();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parses `depot.toml` text (without a data folder).
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: &str| Err(ConfigError::Invalid(m.to_owned()));
        if self.name.trim().is_empty() || self.name.chars().count() > 64 {
            return bad("name must be 1 to 64 characters");
        }
        if self
            .url
            .as_deref()
            .is_some_and(|u| !(u.starts_with("http://") || u.starts_with("https://")))
        {
            return bad("url must start with http:// or https://");
        }
        if self.shelf_quota_gb == 0 {
            return bad("shelf_quota_gb must be at least 1");
        }
        if !(self.torrent.seed_ratio.is_finite() && self.torrent.seed_ratio >= 0.0) {
            return bad("torrent.seed_ratio must be a number ≥ 0");
        }
        if self.upstreams.values().any(|u| u.refresh_hours == Some(0)) {
            return bad("refresh_hours must be at least 1");
        }
        Ok(())
    }

    /// The shelf quota in bytes.
    #[must_use]
    pub fn shelf_quota_bytes(&self) -> u64 {
        self.shelf_quota_gb.saturating_mul(1_000_000_000)
    }

    /// How long an unpinned bundle stays.
    #[must_use]
    pub fn bundle_grace(&self) -> Duration {
        Duration::from_secs(self.bundle_grace_days.saturating_mul(86_400))
    }

    /// `upstream`'s effective switches: what `depot.toml` says, else the
    /// default (every upstream on; Intel's payloads not stored, because
    /// Intel's terms forbid copying them to another server).
    #[must_use]
    pub fn upstream(&self, upstream: UpstreamKind) -> UpstreamSettings {
        let u = self.upstreams.get(&upstream).cloned().unwrap_or_default();
        UpstreamSettings {
            enabled: u.enabled.unwrap_or(true),
            store: u.store.unwrap_or(upstream != UpstreamKind::Intel),
            refresh: u.refresh_hours.map(|h| Duration::from_secs(h * 3600)),
        }
    }

    /// `<data>/shelf/`.
    #[must_use]
    pub fn shelf_dir(&self) -> PathBuf {
        self.data_dir.join("shelf")
    }

    /// `<data>/upstreams/<kind>/`.
    #[must_use]
    pub fn upstream_dir(&self, upstream: UpstreamKind) -> PathBuf {
        self.data_dir
            .join("upstreams")
            .join(upstream_name(upstream))
    }

    /// `<data>/tmp/`, scratch for fetches; emptied at start.
    #[must_use]
    pub fn temp_dir(&self) -> PathBuf {
        self.data_dir.join("tmp")
    }

    /// `<data>/depot.sqlite`.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("depot.sqlite")
    }
}

/// An upstream's `snake_case` name (`sdio`, `catalog`, ...), as in
/// `depot.toml` and on the wire.
#[must_use]
pub fn upstream_name(upstream: UpstreamKind) -> &'static str {
    match upstream {
        UpstreamKind::Sdio => "sdio",
        UpstreamKind::Catalog => "catalog",
        UpstreamKind::Nvidia => "nvidia",
        UpstreamKind::Amd => "amd",
        UpstreamKind::Intel => "intel",
        UpstreamKind::Dell => "dell",
        UpstreamKind::Hp => "hp",
        UpstreamKind::Lenovo => "lenovo",
    }
}

/// The upstream named `name` (see [`upstream_name`]).
#[must_use]
pub fn parse_upstream(name: &str) -> Option<UpstreamKind> {
    ALL_UPSTREAMS
        .into_iter()
        .find(|u| upstream_name(*u).eq_ignore_ascii_case(name.trim()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn defaults() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.port, 8740);
        assert_eq!(c.shelf_quota_bytes(), 100_000_000_000);
        assert_eq!(c.bundle_grace(), Duration::from_secs(14 * 86_400));
        assert_eq!(c.torrent.upload_limit_bytes(), 1024 * 1024);
        assert_eq!(c.torrent.seed_window(), Duration::from_secs(24 * 3600));
        assert!(!c.allow_any_address);
        assert!(c.upstream(UpstreamKind::Sdio).store);
        assert!(c.upstream(UpstreamKind::Intel).enabled);
        assert!(!c.upstream(UpstreamKind::Intel).store);
    }

    #[test]
    fn file_overrides() {
        let c = Config::parse(
            "name = \"Home\"\nbind = \"127.0.0.1\"\nport = 9000\n\
             [torrent]\npeer_port = 7000\n\
             [upstreams.sdio]\nenabled = false\n\
             [upstreams.intel]\nstore = true\nrefresh_hours = 6\n",
        )
        .unwrap();
        assert_eq!(c.name, "Home");
        assert_eq!(c.bind, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(c.port, 9000);
        assert_eq!(c.torrent.peer_port, 7000);
        assert_eq!(c.torrent.seed_ratio, 1.0);
        assert!(!c.upstream(UpstreamKind::Sdio).enabled);
        let intel = c.upstream(UpstreamKind::Intel);
        assert!(intel.store && intel.enabled);
        assert_eq!(intel.refresh, Some(Duration::from_secs(6 * 3600)));
    }

    #[test]
    fn typos_and_bad_values_are_errors() {
        assert!(Config::parse("prot = 1").is_err());
        assert!(Config::parse("[upstreams.sdoi]\nenabled = true").is_err());
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(CONFIG_FILE), "shelf_quota_gb = 0").unwrap();
        assert!(matches!(
            Config::load(d.path()),
            Err(ConfigError::Invalid(_))
        ));
        std::fs::write(d.path().join(CONFIG_FILE), "name = \"x\"").unwrap();
        assert_eq!(Config::load(d.path()).unwrap().data_dir, d.path());
    }

    #[test]
    fn upstream_names_round_trip() {
        for u in ALL_UPSTREAMS {
            assert_eq!(parse_upstream(upstream_name(u)), Some(u));
            assert_eq!(
                serde_json::to_string(&u).unwrap(),
                format!("\"{}\"", upstream_name(u))
            );
        }
        assert_eq!(parse_upstream("nope"), None);
    }
}
