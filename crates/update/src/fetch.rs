//! HTTP GETs: the only network traffic of the updater. No identifiers, no
//! cookies, a generic `Detent` user agent (PLAN: no telemetry beyond the
//! update check). HTTPS only, to [`ALLOWED_HOSTS`] only, including every
//! redirect (followed here, one hop at a time, so each is checked).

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

/// Accepts only `https://<allowed host>/…`: no user info, no port, no other
/// scheme or host.
pub fn check_url(url: &str) -> Result<(), UpdateError> {
    let refuse = || {
        UpdateError::Network(format!(
            "refusing {}",
            url.chars().take(120).collect::<String>()
        ))
    };
    let rest = url.strip_prefix("https://").ok_or_else(refuse)?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.contains(['@', ':']) || !ALLOWED_HOSTS.iter().any(|h| host.eq_ignore_ascii_case(h)) {
        return Err(refuse());
    }
    Ok(())
}

/// Where a redirect from `from` to `location` goes: absolute `https://` URLs
/// as they are, absolute paths on the same host; anything else is refused.
fn redirect_target(from: &str, location: &str) -> Result<String, UpdateError> {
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
    check_url(&target)?;
    Ok(target)
}

/// ureq over rustls (ring) with the operating system's certificate verifier.
#[derive(Debug, Clone)]
pub struct Http {
    agent: ureq::Agent,
}

impl Default for Http {
    fn default() -> Self {
        Self::with_timeout(Duration::from_secs(30 * 60))
    }
}

impl Http {
    /// An agent that gives up on any one request after `global` (connecting
    /// gives up after 20 s, or `global` if shorter).
    // ring is deprecated in rustls only for lacking post-quantum key
    // exchange. That protects confidentiality against future decryption;
    // our downloads are public and their integrity rests on minisign and
    // Authenticode, not TLS. ring avoids aws-lc's C/cmake build when
    // cross-compiling for Windows.
    #[allow(deprecated, reason = "see comment: ring's only gap is PQ key exchange")]
    #[must_use]
    pub fn with_timeout(global: Duration) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(true)
            .max_redirects(0)
            .timeout_connect(Some(global.min(Duration::from_secs(20))))
            .timeout_global(Some(global))
            .user_agent("Detent")
            .build()
            .into();
        Http { agent }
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
        check_url(url)?;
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
            url = redirect_target(&url, location)?;
        }
        Err(UpdateError::Network("too many redirects".into()))
    }
}

impl Fetch for Http {
    fn get_bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>, UpdateError> {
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
            redirect_target(from, "/o/r/b").unwrap(),
            "https://github.com/o/r/b"
        );
        assert!(redirect_target(from, "https://release-assets.githubusercontent.com/p").is_ok());
        for bad in [
            "https://evil.test/a",
            "//evil.test/a",
            "http://github.com/a",
            "a/b",
        ] {
            assert!(redirect_target(from, bad).is_err(), "{bad}");
        }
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
