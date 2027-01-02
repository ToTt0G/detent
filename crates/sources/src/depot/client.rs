//! HTTP to a depot (`detent-depot-proto`'s API table).
//!
//! - Every request goes to the configured [`Endpoint`] only: redirects are
//!   never followed (a `3xx` is an error), so the depot can't send the PC
//!   to another host.
//! - JSON answers are capped at [`MAX_JSON_BYTES`]; a bundle at the size
//!   its offer states (at most [`MAX_BUNDLE_BYTES`]), and its SHA-256 is
//!   checked while it streams to disk.
//! - A fixed user agent and the bearer token; nothing else about the PC
//!   beyond what the request itself is (the inventory).
//!
//! Blocking (ureq); callers run it on threads of their own.

use std::{
    io::{Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use detent_core::ids::{DepotOfferId, Sha256Digest};
use detent_depot_proto::{
    ApiError, DepotStatus, Inventory, InventoryAck, MAX_WAIT_SECS, MatchResponse, Offer,
    PairRequest, PairResponse, UpdatesResponse,
};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::{DepotError, Endpoint, path_segment};

/// Largest JSON answer read (a plan for a few hundred devices is far less).
pub const MAX_JSON_BYTES: u64 = 8 * 1024 * 1024;
/// Largest bundle downloaded (a sliced display driver is about 1 GB).
pub const MAX_BUNDLE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The user agent of every request.
pub const USER_AGENT: &str = concat!("Detent/", env!("CARGO_PKG_VERSION"));

/// A depot client. Cheap to clone.
#[derive(Clone)]
pub struct Client {
    endpoint: Endpoint,
    token: Option<String>,
    api: ureq::Agent,
    download: ureq::Agent,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client for `endpoint`, with the device token once paired.
    #[must_use]
    // ring lacks only post-quantum key exchange; see detent-update's fetch.rs.
    #[allow(deprecated, reason = "ring's only gap is PQ key exchange")]
    pub fn new(endpoint: Endpoint, token: Option<String>) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent = |body: Duration| -> ureq::Agent {
            ureq::Agent::config_builder()
                .tls_config(tls.clone())
                .max_redirects(0)
                .http_status_as_error(false)
                .timeout_connect(Some(Duration::from_secs(10)))
                // Long polls hold the answer for up to a minute.
                .timeout_recv_response(Some(Duration::from_secs(u64::from(MAX_WAIT_SECS) + 15)))
                .timeout_recv_body(Some(body))
                .user_agent(USER_AGENT)
                .build()
                .into()
        };
        Self {
            endpoint,
            token,
            api: agent(Duration::from_secs(60)),
            download: agent(Duration::from_secs(3 * 60 * 60)),
        }
    }

    /// The depot.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    fn auth<B>(&self, req: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        match &self.token {
            Some(t) => req.header("Authorization", format!("Bearer {t}")),
            None => req,
        }
    }

    /// `POST /v1/pair`: exchanges a one-time code for a token.
    ///
    /// # Errors
    /// See [`DepotError`].
    pub fn pair(&self, code: &str, device_name: &str) -> Result<PairResponse, DepotError> {
        let body = PairRequest {
            code: code.to_owned(),
            device_name: device_name.to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
        };
        let r: PairResponse = self.post("/v1/pair", &body, "that pairing code")?;
        if r.token.is_empty()
            || r.token.len() > 512
            || !r.token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(DepotError::Protocol(
                "the token it sent is not usable".into(),
            ));
        }
        Ok(r)
    }

    /// `POST /v1/inventory`: subscribes or refreshes this PC's inventory.
    ///
    /// # Errors
    /// See [`DepotError`].
    pub fn post_inventory(&self, inv: &Inventory) -> Result<InventoryAck, DepotError> {
        self.post("/v1/inventory", inv, "this PC")
    }

    /// `POST /v1/match`: the depot's offers for an inventory.
    ///
    /// # Errors
    /// See [`DepotError`].
    pub fn match_inventory(&self, inv: &Inventory) -> Result<MatchResponse, DepotError> {
        self.post("/v1/match", inv, "this PC")
    }

    /// `GET /v1/updates?after=<gen>&wait=<secs>`.
    ///
    /// # Errors
    /// See [`DepotError`].
    pub fn updates(&self, after: u64, wait_secs: u32) -> Result<UpdatesResponse, DepotError> {
        let wait = wait_secs.min(MAX_WAIT_SECS);
        self.get(&format!("/v1/updates?after={after}&wait={wait}"), "this PC")
    }

    /// `GET /v1/offers/{id}`: the offer as the depot has it now, or `None`
    /// once it is withdrawn.
    ///
    /// # Errors
    /// See [`DepotError`].
    pub fn offer(&self, id: &DepotOfferId) -> Result<Option<Offer>, DepotError> {
        self.offer_for(id, None, None)
    }

    /// [`Self::offer`], optionally narrowed to one device instance and/or
    /// matched hardware id when one offer applies to several devices on the
    /// PC.
    ///
    /// # Errors
    /// See [`DepotError`].
    pub fn offer_for(
        &self,
        id: &DepotOfferId,
        device: Option<&detent_core::ids::DeviceInstanceId>,
        hardware_id: Option<&detent_core::ids::HardwareId>,
    ) -> Result<Option<Offer>, DepotError> {
        let mut path = format!("/v1/offers/{}", path_segment(id.as_str()));
        let mut sep = '?';
        if let Some(d) = device {
            path.push(sep);
            path.push_str("device=");
            path.push_str(&path_segment(d.as_str()));
            sep = '&';
        }
        if let Some(h) = hardware_id {
            path.push(sep);
            path.push_str("hardware_id=");
            path.push_str(&path_segment(h.as_str()));
        }
        match self.get::<Offer>(&path, "it") {
            Ok(o) => Ok(Some(o)),
            Err(DepotError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `GET /v1/status`.
    ///
    /// # Errors
    /// See [`DepotError`].
    pub fn status(&self) -> Result<DepotStatus, DepotError> {
        self.get("/v1/status", "a status page")
    }

    /// `DELETE /v1/device`: unsubscribes and revokes this token.
    ///
    /// # Errors
    /// See [`DepotError`].
    pub fn unsubscribe(&self) -> Result<(), DepotError> {
        let resp = self
            .auth(self.api.delete(self.endpoint.url("/v1/device")))
            .call()
            .map_err(net)?;
        check(resp, "this PC").map(drop)
    }

    /// `GET /v1/bundles/{sha}` into `dest` (created new; removed again on
    /// any error), `size` bytes exactly, checking the SHA-256 as it
    /// streams. `progress(done, total)`; `cancel` is checked between chunks.
    ///
    /// # Errors
    /// See [`DepotError`]; a wrong size or hash is
    /// [`DepotError::Verification`].
    pub fn download_bundle(
        &self,
        sha: &Sha256Digest,
        size: u64,
        dest: &Path,
        progress: &dyn Fn(u64, u64),
        cancel: &AtomicBool,
    ) -> Result<(), DepotError> {
        if size == 0 || size > MAX_BUNDLE_BYTES {
            return Err(DepotError::Protocol(format!(
                "a bundle of {size} bytes is not plausible"
            )));
        }
        let resp = self
            .auth(
                self.download
                    .get(self.endpoint.url(&format!("/v1/bundles/{}", sha.as_str()))),
            )
            .call()
            .map_err(net)?;
        let resp = check(resp, "that driver")?;
        let mut body = resp.into_body().into_with_config().limit(size + 1).reader();
        let result = (|| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dest)
                .map_err(|e| DepotError::Io(format!("{}: {e}", dest.display())))?;
            let mut hasher = Sha256::new();
            let mut done = 0u64;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return Err(DepotError::Cancelled);
                }
                let n = body.read(&mut buf).map_err(|e| net(e.to_string()))?;
                if n == 0 {
                    break;
                }
                done += n as u64;
                if done > size {
                    return Err(DepotError::Verification(
                        "The driver from the server is larger than it said.".into(),
                    ));
                }
                hasher.update(&buf[..n]);
                file.write_all(&buf[..n])
                    .map_err(|e| DepotError::Io(format!("{}: {e}", dest.display())))?;
                progress(done, size);
            }
            if done != size {
                return Err(DepotError::Network(format!(
                    "the download stopped after {done} of {size} bytes"
                )));
            }
            if hex(&hasher.finalize()) != sha.as_str() {
                return Err(DepotError::Verification(
                    "The driver from the server doesn't match its SHA-256.".into(),
                ));
            }
            file.sync_all()
                .map_err(|e| DepotError::Io(format!("{}: {e}", dest.display())))
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(dest);
        }
        result
    }

    fn get<T: DeserializeOwned>(&self, path: &str, what: &str) -> Result<T, DepotError> {
        let resp = self
            .auth(self.api.get(self.endpoint.url(path)))
            .call()
            .map_err(net)?;
        json(check(resp, what)?)
    }

    fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        what: &str,
    ) -> Result<T, DepotError> {
        let bytes = serde_json::to_vec(body)
            .map_err(|e| DepotError::Protocol(format!("couldn't encode the request: {e}")))?;
        let resp = self
            .auth(self.api.post(self.endpoint.url(path)))
            .content_type("application/json")
            .send(&bytes[..])
            .map_err(net)?;
        json(check(resp, what)?)
    }
}

fn net(e: impl std::fmt::Display) -> DepotError {
    DepotError::Network(e.to_string())
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Maps a non-2xx status to an error (with the depot's message, sanitized).
fn check(
    resp: ureq::http::Response<ureq::Body>,
    what: &str,
) -> Result<ureq::http::Response<ureq::Body>, DepotError> {
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        return Ok(resp);
    }
    if (300..400).contains(&status) {
        return Err(DepotError::Protocol(
            "it redirected the request, and Detent only talks to the server it paired with".into(),
        ));
    }
    let message = resp
        .into_body()
        .into_with_config()
        .limit(64 * 1024)
        .read_to_vec()
        .ok()
        .and_then(|b| serde_json::from_slice::<ApiError>(&b).ok())
        .map(|e| {
            detent_core::UntrustedText::new(e.message)
                .as_str()
                .to_owned()
        })
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| format!("HTTP {status}"));
    Err(match status {
        401 | 403 => DepotError::Unauthorized,
        404 | 410 => DepotError::NotFound(what.to_owned()),
        _ => DepotError::Server(message),
    })
}

fn json<T: DeserializeOwned>(resp: ureq::http::Response<ureq::Body>) -> Result<T, DepotError> {
    let bytes = resp
        .into_body()
        .into_with_config()
        .limit(MAX_JSON_BYTES)
        .read_to_vec()
        .map_err(|e| net(e.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|e| DepotError::Protocol(e.to_string()))
}
