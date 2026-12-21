//! HTTP GETs: the only network traffic of the updater. No query strings, no
//! identifiers, a plain `Detent/<version>` user agent (PLAN: no telemetry
//! beyond the feed GET). HTTPS only, including redirects.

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
            .max_redirects(5)
            .timeout_connect(Some(global.min(Duration::from_secs(20))))
            .timeout_global(Some(global))
            .user_agent(concat!("Detent/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Http { agent }
    }
}

fn net(e: impl std::fmt::Display) -> UpdateError {
    UpdateError::Network(e.to_string())
}

impl Fetch for Http {
    fn get_bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>, UpdateError> {
        let mut resp = self.agent.get(url).call().map_err(net)?;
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
        let mut resp = self.agent.get(url).call().map_err(net)?;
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
