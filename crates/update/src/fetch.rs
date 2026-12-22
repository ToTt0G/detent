//! HTTP GETs: the only network traffic of the updater. No identifiers, no
//! cookies, a generic `Detent` user agent (PLAN: no telemetry beyond the
//! update check). HTTPS only, to a pinned list of hosts only
//! ([`ALLOWED_HOSTS`] for the updater), including every redirect (followed
//! here, one hop at a time, so each is checked).
//!
//! Two kinds of agent:
//!
//! - [`Http::default`] / [`Http::with_timeout`], for the unelevated app:
//!   Windows' own certificate verifier (enterprise roots, revocation) and
//!   the proxy from the environment, like any other program of the user.
//! - [`Http::elevated`], for the elevated helper, whose answers decide what
//!   runs as administrator. Nothing an unelevated user controls may steer
//!   it: **no proxy** (ureq would read `HTTPS_PROXY` and friends, which a
//!   user sets in `HKCU\Environment` and an elevated process inherits) and
//!   **Mozilla's root certificates compiled into the binary** (Windows'
//!   default chain engine also trusts the user's own `CurrentUser\Root`
//!   store, which the user can extend). A network that intercepts TLS
//!   therefore breaks the helper's downloads; that is intended.

use std::{io::Read, time::Duration};

use crate::UpdateError;

/// Something that can GET a URL. The real one is [`Http`]; tests use a map.
pub trait Fetch: Send + Sync {
    /// The whole body, refused if it exceeds `limit` bytes.
    fn get_bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>, UpdateError>;
    /// Streams the body into `sink`, at most `limit` bytes; returns the count.
    fn get_to(
        &self,
        url: &str,
        limit: u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), UpdateError>,
    ) -> Result<u64, UpdateError>;
}

/// The only hosts the updater talks to: GitHub's API (the release list),
/// github.com (release downloads) and the storage it redirects downloads to.
/// Other users of [`Http`] pass their own list ([`Http::with_hosts`]).
pub const ALLOWED_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

/// Small responses (the release list, a feed, a signature) must arrive
/// within this; packages get the agent's longer timeout.
pub const SHORT_TIMEOUT: Duration = Duration::from_secs(20);

/// Redirect hops followed per request.
const MAX_REDIRECTS: usize = 5;

/// Accepts only `https://<host in hosts>/…`: no user info, no port, no
/// other scheme or host.
pub fn check_url_in(url: &str, hosts: &[&str]) -> Result<(), UpdateError> {
    let refuse = || {
        UpdateError::Network(format!(
            "refusing {}",
            url.chars().take(120).collect::<String>()
        ))
    };
    let rest = url.strip_prefix("https://").ok_or_else(refuse)?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.contains(['@', ':']) || !hosts.iter().any(|h| host.eq_ignore_ascii_case(h)) {
        return Err(refuse());
    }
    Ok(())
}

/// [`check_url_in`] with the updater's [`ALLOWED_HOSTS`].
pub fn check_url(url: &str) -> Result<(), UpdateError> {
    check_url_in(url, ALLOWED_HOSTS)
}

/// Where a redirect from `from` to `location` goes: absolute `https://` URLs
/// as they are, absolute paths on the same host; anything else is refused.
fn redirect_target(from: &str, location: &str, hosts: &[&str]) -> Result<String, UpdateError> {
    let target = if location.starts_with("https://") {
        location.to_owned()
    } else if location.starts_with('/') && !location.starts_with("//") {
        let rest = from.strip_prefix("https://").unwrap_or_default();
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        format!("https://{host}{location}")
    } else {
        return Err(UpdateError::Network(format!(
            "bad redirect to {location:?}"
        )));
    };
    check_url_in(&target, hosts)?;
    Ok(target)
}

/// ureq over rustls (ring), HTTPS to pinned hosts only.
#[derive(Debug, Clone)]
pub struct Http {
    agent: ureq::Agent,
    hosts: &'static [&'static str],
}

impl Default for Http {
    fn default() -> Self {
        Self::with_timeout(Duration::from_secs(30 * 60))
    }
}

impl Http {
    /// The app's agent ([`ALLOWED_HOSTS`]): gives up on any one request
    /// after `global` (connecting gives up after 20 s, or `global` if
    /// shorter). Windows' certificate verifier; the environment's proxy.
    #[must_use]
    pub fn with_timeout(global: Duration) -> Self {
        Self::build(global, ureq::tls::RootCerts::PlatformVerifier, true)
    }

    /// The elevated helper's agent: like [`Http::with_timeout`], but with no
    /// proxy and only the compiled-in roots (see the module docs).
    #[must_use]
    pub fn elevated(global: Duration) -> Self {
        Self::build(global, ureq::tls::RootCerts::WebPki, false)
    }

    /// The same agent, allowed to talk to `hosts` instead of
    /// [`ALLOWED_HOSTS`] (every redirect hop included).
    #[must_use]
    pub fn with_hosts(mut self, hosts: &'static [&'static str]) -> Self {
        self.hosts = hosts;
        self
    }

    /// Does this agent ignore every proxy setting? (For tests.)
    #[must_use]
    pub fn ignores_proxies(&self) -> bool {
        self.agent.config().proxy().is_none()
    }

    /// Does this agent trust only the compiled-in roots? (For tests.)
    #[must_use]
    pub fn uses_bundled_roots(&self) -> bool {
        matches!(
            self.agent.config().tls_config().root_certs(),
            ureq::tls::RootCerts::WebPki
        )
    }

    // ring is deprecated in rustls only for lacking post-quantum key
    // exchange. That protects confidentiality against future decryption;
    // our downloads are public and their integrity rests on the checks of
    // the caller, not TLS alone. ring avoids aws-lc's C/cmake build when
    // cross-compiling for Windows.
    #[allow(deprecated, reason = "see comment: ring's only gap is PQ key exchange")]
    fn build(global: Duration, roots: ureq::tls::RootCerts, env_proxy: bool) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(roots)
            .unversioned_rustls_crypto_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .build();
        let mut config = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(true)
            .max_redirects(0)
            .timeout_connect(Some(global.min(Duration::from_secs(20))))
            .timeout_global(Some(global))
            .user_agent("Detent");
        if !env_proxy {
            config = config.proxy(None);
        }
        Http {
            agent: config.build().into(),
            hosts: ALLOWED_HOSTS,
        }
    }
}

fn net(e: impl std::fmt::Display) -> UpdateError {
    UpdateError::Network(e.to_string())
}

impl Http {
    /// GETs `url`, following redirects only to allowed hosts. `timeout`
    /// overrides the agent's for this request.
    fn call(
        &self,
        url: &str,
        timeout: Option<Duration>,
    ) -> Result<ureq::http::Response<ureq::Body>, UpdateError> {
        check_url_in(url, self.hosts)?;
        let mut url = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            let mut req = self.agent.get(&url).config();
            if let Some(t) = timeout {
                req = req.timeout_global(Some(t));
            }
            let resp = req.build().call().map_err(net)?;
            if !resp.status().is_redirection() {
                return Ok(resp);
            }
            let location = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| UpdateError::Network("redirect without a location".into()))?;
            url = redirect_target(&url, location, self.hosts)?;
        }
        Err(UpdateError::Network("too many redirects".into()))
    }
}

impl Fetch for Http {
    fn get_bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>, UpdateError> {
        #[cfg(feature = "update-test")]
        if let Some(body) = crate::update_test::get(url) {
            return body;
        }
        let mut resp = self.call(url, Some(SHORT_TIMEOUT))?;
        let mut out = Vec::new();
        resp.body_mut()
            .with_config()
            .limit(limit.saturating_add(1))
            .reader()
            .take(limit.saturating_add(1))
            .read_to_end(&mut out)
            .map_err(net)?;
        if out.len() as u64 > limit {
            return Err(UpdateError::TooLarge {
                what: "response",
                limit,
            });
        }
        Ok(out)
    }

    fn get_to(
        &self,
        url: &str,
        limit: u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), UpdateError>,
    ) -> Result<u64, UpdateError> {
        #[cfg(feature = "update-test")]
        if let Some(body) = crate::update_test::get(url) {
            let body = body?;
            sink(&body)?;
            return Ok(body.len() as u64);
        }
        let mut resp = self.call(url, None)?;
        let mut reader = resp
            .body_mut()
            .with_config()
            .limit(limit.saturating_add(1))
            .reader();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf).map_err(net)?;
            if n == 0 {
                return Ok(total);
            }
            total += n as u64;
            if total > limit {
                return Err(UpdateError::TooLarge {
                    what: "package",
                    limit,
                });
            }
            sink(&buf[..n])?;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    #[test]
    fn only_pinned_https_hosts() {
        for ok in [
            "https://api.github.com/repos/ToTt0G/detent/releases?per_page=10",
            "https://github.com/ToTt0G/detent/releases/download/v1.0.0/releases.win.json",
            "https://release-assets.githubusercontent.com/x?sig=1",
            "https://GitHub.com",
        ] {
            assert!(check_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://github.com/x",
            "https://github.com.evil.test/x",
            "https://evil.test/github.com",
            "https://user@github.com/x",
            "https://github.com:8443/x",
            "https://evil.test?github.com",
            "ftp://github.com/x",
            "",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn redirects_stay_on_pinned_hosts() {
        let from = "https://github.com/o/r/releases/download/v1/a";
        assert_eq!(
            redirect_target(from, "/o/r/b", ALLOWED_HOSTS).unwrap(),
            "https://github.com/o/r/b"
        );
        assert!(
            redirect_target(
                from,
                "https://release-assets.githubusercontent.com/p",
                ALLOWED_HOSTS
            )
            .is_ok()
        );
        for bad in [
            "https://evil.test/a",
            "//evil.test/a",
            "http://github.com/a",
            "a/b",
        ] {
            assert!(redirect_target(from, bad, ALLOWED_HOSTS).is_err(), "{bad}");
        }
        // Another agent's list: GitHub's storage is off it.
        let ms = &["aka.ms", "download.microsoft.com"];
        assert!(
            redirect_target("https://aka.ms/x", "https://download.microsoft.com/y", ms).is_ok()
        );
        assert!(
            redirect_target(
                "https://aka.ms/x",
                "https://release-assets.githubusercontent.com/p",
                ms
            )
            .is_err()
        );
    }

    /// The elevated agent never takes a proxy from the environment (which
    /// the unelevated user controls) and trusts only compiled-in roots; the
    /// app's agent does take the environment's proxy, which shows the
    /// variable was seen.
    #[test]
    fn elevated_agent_ignores_proxies_and_user_roots() {
        // SAFETY: this is the only test in the crate that touches the
        // environment, and nothing else reads proxy variables concurrently.
        unsafe { std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:9") };
        let elevated = Http::elevated(SHORT_TIMEOUT);
        let app = Http::with_timeout(SHORT_TIMEOUT);
        // SAFETY: as above.
        unsafe { std::env::remove_var("HTTPS_PROXY") };
        assert!(elevated.ignores_proxies());
        assert!(elevated.uses_bundled_roots());
        assert!(!app.ignores_proxies());
        assert!(!app.uses_bundled_roots());
        // Hosts are still pinned, before any connection.
        assert!(matches!(
            elevated.get_bytes("https://evil.test/x", 10),
            Err(UpdateError::Network(_))
        ));
    }

    /// Real GitHub: the release list, and a feed behind its redirect to
    /// release storage. `cargo test -p detent-update -- --ignored live`.
    #[test]
    #[ignore = "network"]
    fn live_github() {
        let http = Http::default();
        let list = http
            .get_bytes(
                crate::latest::RELEASES_API_URL,
                crate::latest::MAX_LIST_BYTES,
            )
            .unwrap();
        let newest = crate::latest::newest_release(&list, &semver::Version::new(0, 0, 0)).unwrap();
        assert!(newest.is_some());
        let feed = http
            .get_bytes(
                "https://github.com/ToTt0G/detent/releases/download/v0.2.1/releases.win.json",
                crate::feed::MAX_FEED_BYTES,
            )
            .unwrap();
        assert!(crate::feed::releases(&feed, crate::PACKAGE_ID).is_ok());
    }
}
