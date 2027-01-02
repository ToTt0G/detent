// SPDX-License-Identifier: GPL-3.0-or-later

//! HTTP for both sources.
//!
//! - **HTTPS only**, every hop: redirects are followed here (at most five),
//!   and each target must be on the request's [`AllowList`]. A download link
//!   on an allowed Microsoft host that says `http://` is upgraded to
//!   `https://` (Microsoft's download hosts serve both); anything else that
//!   is not HTTPS is refused.
//! - **Polite:** [`Limiter`] keeps at most two page/API requests in flight
//!   to a service, with a pause between starts. Package downloads (CDNs built
//!   for it) are not throttled here; the batch scheduler bounds them.
//! - **Bounded:** every body is read with a size cap.
//! - **No identifiers:** a fixed [`USER_AGENT`](crate::USER_AGENT), no
//!   cookies, nothing about the PC beyond what the query itself needs
//!   (a hardware id, the Windows build).
//!
//! [`Transport`] is the seam: [`UreqTransport`] is the real one; tests use a
//! map of canned responses.

use std::{
    fmt, fs,
    io::{Read, Write},
    path::Path,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::error::SourceError;

/// HTTP method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// GET.
    Get,
    /// HEAD.
    Head,
    /// POST with a form body.
    Post,
}

/// One request (no redirects followed by the transport).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Method.
    pub method: Method,
    /// Absolute `https://` URL.
    pub url: String,
    /// `application/x-www-form-urlencoded` body for POST.
    pub form: Option<String>,
    /// Resume from this byte (`Range: bytes=N-`).
    pub range_from: Option<u64>,
    /// `If-Range` validator for a resumed download.
    pub if_range: Option<String>,
    /// A package download (a long body allowed); otherwise a page or API
    /// answer, which must arrive within minutes.
    pub download: bool,
    /// `Referer` header, for download hosts that refuse hot-linked
    /// requests without one (AMD). `None` for everything else.
    pub referer: Option<String>,
}

impl Request {
    /// A GET.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: Method::Get,
            url: url.into(),
            form: None,
            range_from: None,
            if_range: None,
            download: false,
            referer: None,
        }
    }
}

/// A response. The body is streamed.
pub struct Response {
    /// Status code.
    pub status: u16,
    /// `Location`, for redirects.
    pub location: Option<String>,
    /// `ETag`.
    pub etag: Option<String>,
    /// `Content-Length`.
    pub content_length: Option<u64>,
    /// First byte of a `206` (from `Content-Range`).
    pub range_start: Option<u64>,
    /// The body.
    pub body: Box<dyn Read + Send>,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("location", &self.location)
            .field("etag", &self.etag)
            .field("content_length", &self.content_length)
            .field("range_start", &self.range_start)
            .finish_non_exhaustive()
    }
}

/// Sends one request. Must not follow redirects.
pub trait Transport: Send + Sync + fmt::Debug {
    /// Sends `req`. `Err` only for transport failures (DNS, TLS, timeout);
    /// HTTP error statuses come back as responses.
    fn send(&self, req: &Request) -> Result<Response, String>;
}

/// ureq over rustls (ring) with the operating system's certificate verifier,
/// as in `detent-update`.
#[derive(Debug, Clone)]
pub struct UreqTransport {
    /// Pages and API answers.
    agent: ureq::Agent,
    /// Package downloads.
    download: ureq::Agent,
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::with_user_agent(crate::USER_AGENT)
    }
}

impl UreqTransport {
    /// The real transport, sending `user_agent` instead of
    /// [`USER_AGENT`](crate::USER_AGENT) (a server names itself).
    // ring lacks only post-quantum key exchange; see detent-update's fetch.rs.
    #[allow(deprecated, reason = "ring's only gap is PQ key exchange")]
    #[must_use]
    pub fn with_user_agent(user_agent: &str) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        // ureq's body timeout is a total for the whole body, not a stall
        // timer: pages get minutes (a trickling answer must not hold a
        // limiter slot and stall the scan for hours), packages hours.
        let agent = |body: Duration| -> ureq::Agent {
            let config = ureq::Agent::config_builder()
                .tls_config(tls.clone())
                .https_only(true)
                .max_redirects(0)
                .http_status_as_error(false)
                .timeout_connect(Some(Duration::from_secs(20)))
                .timeout_recv_response(Some(Duration::from_secs(60)))
                .timeout_recv_body(Some(body))
                .user_agent(user_agent)
                .build();
            ureq::Agent::with_parts(
                config,
                ureq::unversioned::transport::DefaultConnector::default(),
                Ipv4First,
            )
        };
        Self {
            agent: agent(Duration::from_secs(2 * 60)),
            download: agent(Duration::from_secs(3 * 60 * 60)),
        }
    }
}

impl Transport for UreqTransport {
    fn send(&self, req: &Request) -> Result<Response, String> {
        let agent = if req.download {
            &self.download
        } else {
            &self.agent
        };
        let result = match req.method {
            Method::Get | Method::Head => {
                let mut b = if req.method == Method::Get {
                    agent.get(&req.url)
                } else {
                    agent.head(&req.url)
                };
                if let Some(from) = req.range_from {
                    b = b.header("Range", format!("bytes={from}-"));
                }
                if let Some(v) = &req.if_range {
                    b = b.header("If-Range", v);
                }
                if let Some(v) = &req.referer {
                    b = b.header("Referer", v);
                }
                b.call()
            }
            Method::Post => agent
                .post(&req.url)
                .content_type("application/x-www-form-urlencoded")
                .send(req.form.as_deref().unwrap_or("")),
        };
        let resp = result.map_err(|e| e.to_string())?;
        let header = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let status = resp.status().as_u16();
        let location = header("location");
        let etag = header("etag");
        let content_length = header("content-length").and_then(|v| v.trim().parse().ok());
        let range_start = header("content-range").and_then(|v| parse_content_range(&v));
        let body = resp.into_body().into_with_config().limit(u64::MAX).reader();
        Ok(Response {
            status,
            location,
            etag,
            content_length,
            range_start,
            body: Box::new(body),
        })
    }
}

/// The system resolver, with IPv4 addresses tried before IPv6 ones.
///
/// ureq shares one connect timeout across a host's addresses (half of it to
/// the first, a quarter to the second, …). Where DNS answers IPv6 first and
/// the machine has no working IPv6 route, the IPv6 attempts can use up most
/// of it, and the download fails though IPv4 works. IPv4 first costs an
/// IPv6-only network nothing: its IPv4 attempts fail at once.
#[derive(Debug, Default)]
struct Ipv4First;

impl ureq::unversioned::resolver::Resolver for Ipv4First {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let mut addrs = ureq::unversioned::resolver::DefaultResolver::default()
            .resolve(uri, config, timeout)?;
        ipv4_first(&mut addrs);
        Ok(addrs)
    }
}

/// Moves IPv4 addresses ahead of IPv6 ones, keeping each family's order.
fn ipv4_first(addrs: &mut [std::net::SocketAddr]) {
    addrs.sort_by_key(std::net::SocketAddr::is_ipv6);
}

/// `bytes 100-199/200` → 100.
fn parse_content_range(v: &str) -> Option<u64> {
    let rest = v.trim().strip_prefix("bytes")?.trim_start();
    rest.split('-').next()?.trim().parse().ok()
}

/// Hosts a request may go to (each redirect hop included).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowList {
    /// Service name for messages.
    pub service: &'static str,
    /// Exact host names.
    pub hosts: &'static [&'static str],
    /// Allowed parent domains: `example.com` allows `a.example.com` (not
    /// `example.com` itself unless also in `hosts`).
    pub suffixes: &'static [&'static str],
    /// Whether `http://` URLs on these hosts may be upgraded to `https://`.
    pub upgrade_http: bool,
}

impl AllowList {
    /// The `https://` URL to request for `url`, or `None` if `url` is not
    /// allowed.
    #[must_use]
    pub fn check(&self, url: &str) -> Option<String> {
        if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return None;
        }
        let (scheme, rest) = url.split_once("://")?;
        let https = if scheme.eq_ignore_ascii_case("https")
            || (scheme.eq_ignore_ascii_case("http") && self.upgrade_http)
        {
            format!("https://{rest}")
        } else {
            return None;
        };
        let authority = rest.split(['/', '?', '#']).next()?;
        // No userinfo, no explicit port, no IP literals: plain host names.
        if authority.contains(['@', ':', '[', '\\']) || authority.is_empty() {
            return None;
        }
        let host = authority.to_ascii_lowercase();
        let host = host.strip_suffix('.').unwrap_or(&host);
        if host.is_empty()
            || host.starts_with('.')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return None;
        }
        let ok = self.hosts.contains(&host)
            || self.suffixes.iter().any(|s| {
                host.len() > s.len() + 1
                    && host.ends_with(s)
                    && host.as_bytes()[host.len() - s.len() - 1] == b'.'
            });
        ok.then_some(https)
    }
}

/// Resolves a redirect `location` against the request URL `base`.
fn resolve_location(base: &str, location: &str) -> Option<String> {
    // Absolute only with a scheme in front (`/x?u=https://…` is a path).
    let has_scheme = location.split_once("://").is_some_and(|(scheme, _)| {
        !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    });
    if has_scheme {
        return Some(location.to_owned());
    }
    let (scheme, rest) = base.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if let Some(net_path) = location.strip_prefix("//") {
        return Some(format!("{scheme}://{net_path}"));
    }
    if location.starts_with('/') {
        return Some(format!("{scheme}://{authority}{location}"));
    }
    // Relative path: replace the last segment of the base path.
    let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
    if let Some(slash) = rest[..path_end].rfind('/') {
        Some(format!("{scheme}://{}{location}", &rest[..=slash]))
    } else {
        Some(format!("{scheme}://{authority}/{location}"))
    }
}

/// RFC 9110 §13.1.5: `If-Range` requires a strong entity-tag (quoted, not `W/`).
fn is_strong_etag(tag: &str) -> bool {
    let t = tag.trim();
    t.len() >= 2 && t.starts_with('"') && t.ends_with('"') && !t.chars().any(char::is_control)
}

#[cfg(windows)]
fn is_plain_file_meta(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.is_file()
        && !meta.file_type().is_symlink()
        && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

#[cfg(not(windows))]
fn is_plain_file_meta(meta: &fs::Metadata) -> bool {
    meta.is_file() && !meta.file_type().is_symlink()
}

fn create_fresh_file(path: &Path) -> std::io::Result<fs::File> {
    let _ = fs::remove_file(path);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// At most `max` requests in flight, starts at least `gap` apart.
#[derive(Debug)]
pub struct Limiter {
    max: usize,
    gap: Duration,
    state: Mutex<(usize, Option<Instant>)>,
    freed: Condvar,
}

/// Held while a request is in flight.
#[derive(Debug)]
pub struct Permit<'a>(&'a Limiter);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut s = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.0 = s.0.saturating_sub(1);
        self.0.freed.notify_one();
    }
}

impl Limiter {
    /// A limiter.
    #[must_use]
    pub fn new(max: usize, gap: Duration) -> Self {
        Self {
            max: max.max(1),
            gap,
            state: Mutex::new((0, None)),
            freed: Condvar::new(),
        }
    }

    /// Two in flight, 250 ms between starts: what we ask of each service.
    #[must_use]
    pub fn polite() -> Self {
        Self::new(2, Duration::from_millis(250))
    }

    /// Waits for a slot.
    pub fn acquire(&self) -> Permit<'_> {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while s.0 >= self.max {
            s = self
                .freed
                .wait(s)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        s.0 += 1;
        let now = Instant::now();
        let start = s.1.map_or(now, |last| (last + self.gap).max(now));
        s.1 = Some(start);
        drop(s);
        let wait = start.saturating_duration_since(Instant::now());
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
        Permit(self)
    }
}

/// Reads at most `limit` bytes of `r`; more is an error.
pub fn read_capped(
    r: &mut dyn Read,
    limit: u64,
    what: &'static str,
) -> Result<Vec<u8>, SourceError> {
    let mut out = Vec::new();
    r.take(limit.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| SourceError::Network {
            service: what,
            message: e.to_string(),
        })?;
    if out.len() as u64 > limit {
        return Err(SourceError::TooLarge { what, limit });
    }
    Ok(out)
}

/// The client: a transport plus the redirect, allow-list and cap rules.
#[derive(Debug, Clone)]
pub struct Net {
    transport: Arc<dyn Transport>,
}

/// Most bytes of a page or API answer we read.
pub const MAX_PAGE_BYTES: u64 = 8 * 1024 * 1024;

impl Net {
    /// A client over `transport`.
    #[must_use]
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self { transport }
    }

    /// The real network.
    #[must_use]
    pub fn real() -> Self {
        Self::new(Arc::new(UreqTransport::default()))
    }

    /// Sends `req`, following redirects within `allow`; returns the final
    /// response (any status) and its URL. Retries transient transport resets
    /// (such as a dropped keep-alive socket) on non-download requests.
    fn send(&self, mut req: Request, allow: &AllowList) -> Result<(Response, String), SourceError> {
        req.url = allow
            .check(&req.url)
            .ok_or_else(|| SourceError::NotAllowed(req.url.clone()))?;
        let max_attempts = if req.download { 1 } else { 3 };
        for _ in 0..=5 {
            let mut last_err = None;
            let mut resp = None;
            for attempt in 0..max_attempts {
                match self.transport.send(&req) {
                    Ok(r) => {
                        resp = Some(r);
                        break;
                    }
                    Err(message) => {
                        last_err = Some(message);
                        if attempt + 1 < max_attempts {
                            let delay_ms = if cfg!(test) {
                                1
                            } else {
                                500 * u64::try_from(attempt + 1).unwrap_or(1)
                            };
                            std::thread::sleep(Duration::from_millis(delay_ms));
                        }
                    }
                }
            }
            let resp = match resp {
                Some(r) => r,
                None => {
                    return Err(SourceError::Network {
                        service: allow.service,
                        message: last_err.unwrap_or_default(),
                    });
                }
            };
            if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                return Ok((resp, req.url));
            }
            let loc = resp
                .location
                .as_deref()
                .and_then(|l| resolve_location(&req.url, l))
                .ok_or_else(|| SourceError::Unexpected {
                    service: allow.service,
                    message: "redirect without a usable Location".into(),
                })?;
            req.url = allow.check(&loc).ok_or(SourceError::NotAllowed(loc))?;
            if resp.status == 303 {
                req.method = Method::Get;
                req.form = None;
            }
        }
        Err(SourceError::Unexpected {
            service: allow.service,
            message: "too many redirects".into(),
        })
    }

    /// A page or API answer as text (lossy UTF-8), status 200 only, at most
    /// [`MAX_PAGE_BYTES`]. Waits for a `limiter` slot first.
    pub fn text(
        &self,
        req: Request,
        allow: &AllowList,
        limiter: &Limiter,
    ) -> Result<String, SourceError> {
        let _permit = limiter.acquire();
        let (mut resp, _) = self.send(req, allow)?;
        if resp.status != 200 {
            return Err(SourceError::Http {
                service: allow.service,
                status: resp.status,
            });
        }
        let body = read_capped(&mut resp.body, MAX_PAGE_BYTES, allow.service)?;
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    /// Like [`Net::text`], but returns the body with any final status.
    pub fn text_any_status(
        &self,
        req: Request,
        allow: &AllowList,
        limiter: &Limiter,
    ) -> Result<(u16, String), SourceError> {
        let _permit = limiter.acquire();
        let (mut resp, _) = self.send(req, allow)?;
        let body = read_capped(&mut resp.body, MAX_PAGE_BYTES, allow.service)?;
        Ok((resp.status, String::from_utf8_lossy(&body).into_owned()))
    }

    /// `Content-Length` of `url` from a HEAD request, if the server says.
    pub fn content_length(
        &self,
        url: &str,
        allow: &AllowList,
        limiter: &Limiter,
    ) -> Result<Option<u64>, SourceError> {
        let _permit = limiter.acquire();
        let req = Request {
            method: Method::Head,
            ..Request::get(url)
        };
        let (resp, _) = self.send(req, allow)?;
        if resp.status != 200 {
            return Err(SourceError::Http {
                service: allow.service,
                status: resp.status,
            });
        }
        Ok(resp.content_length)
    }

    /// Downloads `url` to `dest`, resuming a partial `dest.part` left by an
    /// earlier attempt when the server's `ETag` still matches. At most `max`
    /// bytes. `progress(done, total)`; `cancel` stops it (the partial file
    /// stays for the next attempt).
    pub fn download(
        &self,
        url: &str,
        allow: &AllowList,
        dest: &Path,
        max: u64,
        progress: &dyn Fn(u64, u64),
        cancel: &AtomicBool,
    ) -> Result<u64, SourceError> {
        self.download_with_referer(url, None, allow, dest, max, progress, cancel)
    }

    /// [`Net::download`], sending `referer` as the `Referer` header on every
    /// hop (for hosts that refuse downloads without one).
    #[allow(clippy::too_many_arguments, reason = "download's arguments plus one")]
    pub fn download_with_referer(
        &self,
        url: &str,
        referer: Option<&str>,
        allow: &AllowList,
        dest: &Path,
        max: u64,
        progress: &dyn Fn(u64, u64),
        cancel: &AtomicBool,
    ) -> Result<u64, SourceError> {
        let part = dest.with_extension("part");
        let tag_file = dest.with_extension("etag");
        let discard_partial = || {
            let _ = fs::remove_file(&part);
            let _ = fs::remove_file(&tag_file);
        };
        let mut resume = true;
        let (mut resp, mut file, mut done) = loop {
            let have = fs::symlink_metadata(&part)
                .ok()
                .filter(is_plain_file_meta)
                .map_or(0, |m| m.len());
            let old_tag = fs::symlink_metadata(&tag_file)
                .ok()
                .filter(is_plain_file_meta)
                .and_then(|_| fs::read_to_string(&tag_file).ok())
                .map(|t| t.trim().to_owned())
                .filter(|t| is_strong_etag(t));
            let mut req = Request::get(url);
            req.download = true;
            req.referer = referer.map(str::to_owned);
            let ranged = resume && have > 0 && have < max && old_tag.is_some();
            if ranged {
                req.range_from = Some(have);
                req.if_range.clone_from(&old_tag);
            }
            let (resp, _) = self.send(req, allow)?;
            let etag_matches = match (&resp.etag, &old_tag) {
                (Some(got), Some(want)) => got.trim() == want,
                (None, _) => true,
                (Some(_), None) => false,
            };
            match resp.status {
                206 if ranged && resp.range_start == Some(have) && etag_matches => {
                    let f = fs::OpenOptions::new()
                        .append(true)
                        .open(&part)
                        .map_err(|e| SourceError::io(&part, e))?;
                    break (resp, f, have);
                }
                200 => {
                    let f = create_fresh_file(&part).map_err(|e| SourceError::io(&part, e))?;
                    match resp
                        .etag
                        .as_deref()
                        .map(str::trim)
                        .filter(|t| is_strong_etag(t))
                    {
                        Some(t) => {
                            let mut tf = create_fresh_file(&tag_file)
                                .map_err(|e| SourceError::io(&tag_file, e))?;
                            tf.write_all(t.as_bytes())
                                .map_err(|e| SourceError::io(&tag_file, e))?;
                        }
                        None => {
                            let _ = fs::remove_file(&tag_file);
                        }
                    }
                    break (resp, f, 0);
                }
                // The partial file can't be continued (416 for a complete
                // or longer one, a 206 from the wrong offset, ...): drop it
                // and ask for the whole file once.
                _ if ranged => {
                    discard_partial();
                    resume = false;
                }
                status => {
                    return Err(SourceError::Http {
                        service: allow.service,
                        status,
                    });
                }
            }
        };
        let total = resp.content_length.map_or(0, |n| n.saturating_add(done));
        if total > max {
            drop(file);
            discard_partial();
            return Err(SourceError::TooLarge {
                what: "download",
                limit: max,
            });
        }
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(SourceError::Cancelled);
            }
            let n = resp.body.read(&mut buf).map_err(|e| SourceError::Network {
                service: allow.service,
                message: e.to_string(),
            })?;
            if n == 0 {
                break;
            }
            done = done.saturating_add(n as u64);
            if done > max {
                drop(file);
                discard_partial();
                return Err(SourceError::TooLarge {
                    what: "download",
                    limit: max,
                });
            }
            file.write_all(&buf[..n])
                .map_err(|e| SourceError::io(&part, e))?;
            progress(done, total.max(done));
        }
        if total != 0 && done != total {
            return Err(SourceError::Network {
                service: allow.service,
                message: format!("download ended after {done} of {total} bytes"),
            });
        }
        file.sync_all().map_err(|e| SourceError::io(&part, e))?;
        drop(file);
        fs::rename(&part, dest).map_err(|e| SourceError::io(dest, e))?;
        let _ = fs::remove_file(&tag_file);
        Ok(done)
    }
}

/// Percent-encodes `s` for a query value or path segment (RFC 3986
/// unreserved characters stay).
#[must_use]
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use super::*;

    /// Status, headers, body.
    type Canned = (u16, Vec<(String, String)>, Vec<u8>);

    #[test]
    fn ipv4_addresses_are_tried_first() {
        let mut addrs: Vec<std::net::SocketAddr> = [
            "[2001:db8::1]:443",
            "192.0.2.1:443",
            "[2001:db8::2]:443",
            "192.0.2.2:443",
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        ipv4_first(&mut addrs);
        let order: Vec<String> = addrs.iter().map(ToString::to_string).collect();
        assert_eq!(
            order,
            [
                "192.0.2.1:443",
                "192.0.2.2:443",
                "[2001:db8::1]:443",
                "[2001:db8::2]:443"
            ]
        );
    }

    /// Canned responses by `METHOD url`; records every request.
    #[derive(Debug, Default)]
    pub(crate) struct MapTransport {
        pub(crate) routes: Mutex<HashMap<String, Canned>>,
        pub(crate) log: Mutex<Vec<Request>>,
    }

    impl MapTransport {
        pub(crate) fn route(&self, method: &str, url: &str, status: u16, body: impl Into<Vec<u8>>) {
            self.routes
                .lock()
                .unwrap()
                .insert(format!("{method} {url}"), (status, Vec::new(), body.into()));
        }

        pub(crate) fn redirect(&self, url: &str, to: &str) {
            self.routes.lock().unwrap().insert(
                format!("GET {url}"),
                (302, vec![("location".into(), to.into())], Vec::new()),
            );
        }

        pub(crate) fn requests(&self) -> Vec<Request> {
            self.log.lock().unwrap().clone()
        }
    }

    impl Transport for MapTransport {
        fn send(&self, req: &Request) -> Result<Response, String> {
            self.log.lock().unwrap().push(req.clone());
            let m = match req.method {
                Method::Get => "GET",
                Method::Head => "HEAD",
                Method::Post => "POST",
            };
            let routes = self.routes.lock().unwrap();
            let (status, headers, body) = routes
                .get(&format!("{m} {}", req.url))
                .cloned()
                .ok_or_else(|| format!("no route for {m} {}", req.url))?;
            let h = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
            let (status, body) = match (req.range_from, status) {
                // Like a real server: a range past the end is 416.
                (Some(from), 200) if h("etag").is_some() && from >= body.len() as u64 => {
                    (416, Vec::new())
                }
                (Some(from), 200) if h("etag").is_some() => {
                    (206, body[usize::try_from(from).unwrap()..].to_vec())
                }
                _ => (status, body),
            };
            Ok(Response {
                status,
                location: h("location"),
                etag: h("etag"),
                content_length: Some(body.len() as u64),
                range_start: req.range_from.filter(|_| status == 206),
                body: Box::new(std::io::Cursor::new(body)),
            })
        }
    }

    const MS: AllowList = AllowList {
        service: "test",
        hosts: &["download.windowsupdate.com"],
        suffixes: &["download.windowsupdate.com"],
        upgrade_http: true,
    };

    #[test]
    fn allow_list() {
        assert_eq!(
            MS.check("http://download.windowsupdate.com/a.cab")
                .as_deref(),
            Some("https://download.windowsupdate.com/a.cab")
        );
        assert!(
            MS.check("https://catalog.s.download.windowsupdate.com/x")
                .is_some()
        );
        assert!(
            MS.check("https://evildownload.windowsupdate.com.evil.com/x")
                .is_none()
        );
        assert!(
            MS.check("https://evil-download.windowsupdate.com/x")
                .is_none()
        );
        assert!(MS.check("https://xdownload.windowsupdate.com/x").is_none());
        assert!(
            MS.check("https://download.windowsupdate.com:8443/x")
                .is_none()
        );
        assert!(
            MS.check("https://user@download.windowsupdate.com/x")
                .is_none()
        );
        assert!(MS.check("ftp://download.windowsupdate.com/x").is_none());
        assert!(MS.check("file:///C:/x").is_none());
        assert!(MS.check("https://DOWNLOAD.windowsupdate.com./x").is_some());
        assert_eq!(
            MS.check("HTTPS://download.windowsupdate.com/a.cab")
                .as_deref(),
            Some("https://download.windowsupdate.com/a.cab")
        );
        assert!(MS.check("https://..download.windowsupdate.com/x").is_none());
        assert!(MS.check("https://.download.windowsupdate.com/x").is_none());
        assert!(
            MS.check("https://download.windowsupdate.com/x\r\n")
                .is_none()
        );
        assert!(MS.check("https://download.windowsupdate.com/a b").is_none());
        let strict = AllowList {
            upgrade_http: false,
            ..MS
        };
        assert!(
            strict
                .check("http://download.windowsupdate.com/a")
                .is_none()
        );
    }

    #[test]
    fn redirects_are_checked_per_hop() {
        let t = Arc::new(MapTransport::default());
        t.redirect(
            "https://download.windowsupdate.com/a",
            "http://au.download.windowsupdate.com/b",
        );
        t.route("GET", "https://au.download.windowsupdate.com/b", 200, "ok");
        t.redirect(
            "https://download.windowsupdate.com/evil",
            "https://example.com/x",
        );
        let net = Net::new(t.clone());
        let lim = Limiter::new(2, Duration::ZERO);
        assert_eq!(
            net.text(
                Request::get("https://download.windowsupdate.com/a"),
                &MS,
                &lim
            )
            .unwrap(),
            "ok"
        );
        assert!(matches!(
            net.text(
                Request::get("https://download.windowsupdate.com/evil"),
                &MS,
                &lim
            ),
            Err(SourceError::NotAllowed(_))
        ));
    }

    #[test]
    fn referer_is_sent_on_every_hop() {
        let dir = crate::extract::tests::temp_dir("net-referer");
        let t = Arc::new(MapTransport::default());
        t.redirect(
            "https://download.windowsupdate.com/a.exe",
            "https://au.download.windowsupdate.com/a.exe",
        );
        t.route(
            "GET",
            "https://au.download.windowsupdate.com/a.exe",
            200,
            "x",
        );
        let net = Net::new(t.clone());
        net.download_with_referer(
            "https://download.windowsupdate.com/a.exe",
            Some("https://example.com/"),
            &MS,
            &dir.join("a.exe"),
            10,
            &|_, _| {},
            &AtomicBool::new(false),
        )
        .unwrap();
        let reqs = t.requests();
        assert_eq!(reqs.len(), 2);
        assert!(
            reqs.iter()
                .all(|r| r.referer.as_deref() == Some("https://example.com/"))
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn locations_resolve() {
        assert_eq!(
            resolve_location("https://a.com/x/y?q", "/z").as_deref(),
            Some("https://a.com/z")
        );
        assert_eq!(
            resolve_location("https://a.com/x/y?q", "z").as_deref(),
            Some("https://a.com/x/z")
        );
        assert_eq!(
            resolve_location("https://a.com", "z").as_deref(),
            Some("https://a.com/z")
        );
        assert_eq!(
            resolve_location("https://a.com?q=1", "z").as_deref(),
            Some("https://a.com/z")
        );
        assert_eq!(
            resolve_location("https://a.com/x", "//b.com/c").as_deref(),
            Some("https://b.com/c")
        );
        // A URL in the query string doesn't make a path absolute.
        assert_eq!(
            resolve_location("https://a.com/x", "/go?u=https://b.com/").as_deref(),
            Some("https://a.com/go?u=https://b.com/")
        );
        assert_eq!(
            resolve_location("https://a.com/x", "https://b.com/c").as_deref(),
            Some("https://b.com/c")
        );
        let e = SourceError::NotAllowed(format!("https://evil/{}\n", "a".repeat(10_000)));
        let m = e.to_string();
        assert!(m.len() < 400 && !m.contains('\n'), "{m}");
        assert_eq!(parse_content_range("bytes 100-199/200"), Some(100));
    }

    #[test]
    fn a_partial_file_that_cannot_be_resumed_is_dropped_and_fetched_whole() {
        let dir = crate::extract::tests::temp_dir("net-416");
        let t = Arc::new(MapTransport::default());
        let body: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        t.routes.lock().unwrap().insert(
            "GET https://download.windowsupdate.com/f.cab".into(),
            (200, vec![("etag".into(), "\"v1\"".into())], body.clone()),
        );
        let net = Net::new(t.clone());
        let dest = dir.join("f.cab");
        // Complete (but never renamed) from an earlier attempt: the server
        // answers the range with 416.
        fs::write(dir.join("f.part"), &body).unwrap();
        fs::write(dir.join("f.etag"), "\"v1\"").unwrap();
        let n = net
            .download(
                "https://download.windowsupdate.com/f.cab",
                &MS,
                &dest,
                10_000,
                &|_, _| {},
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(n, 1000);
        assert_eq!(fs::read(&dest).unwrap(), body);
        let reqs = t.requests();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].range_from, Some(1000));
        assert_eq!(reqs[1].range_from, None);
        // Too large: nothing is left behind for a later "resume".
        let err = net
            .download(
                "https://download.windowsupdate.com/f.cab",
                &MS,
                &dir.join("g.cab"),
                999,
                &|_, _| {},
                &AtomicBool::new(false),
            )
            .unwrap_err();
        assert!(matches!(err, SourceError::TooLarge { .. }), "{err}");
        assert!(!dir.join("g.part").exists() && !dir.join("g.etag").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn download_resumes_with_matching_etag() {
        let dir = crate::extract::tests::temp_dir("net-resume");
        let t = Arc::new(MapTransport::default());
        let body: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        t.routes.lock().unwrap().insert(
            "GET https://download.windowsupdate.com/f.cab".into(),
            (200, vec![("etag".into(), "\"v1\"".into())], body.clone()),
        );
        let net = Net::new(t.clone());
        let dest = dir.join("f.cab");
        // A partial file from an earlier attempt.
        fs::write(dir.join("f.part"), &body[..400]).unwrap();
        fs::write(dir.join("f.etag"), "\"v1\"").unwrap();
        let n = net
            .download(
                "https://download.windowsupdate.com/f.cab",
                &MS,
                &dest,
                10_000,
                &|_, _| {},
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(n, 1000);
        assert_eq!(fs::read(&dest).unwrap(), body);
        assert_eq!(t.requests()[0].range_from, Some(400));
        assert!(!dir.join("f.part").exists());

        // Weak ETag must not be used for If-Range resume.
        fs::write(dir.join("w.part"), &body[..400]).unwrap();
        fs::write(dir.join("w.etag"), "W/\"v1\"").unwrap();
        let before = t.requests().len();
        let n = net
            .download(
                "https://download.windowsupdate.com/f.cab",
                &MS,
                &dir.join("w.cab"),
                10_000,
                &|_, _| {},
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(n, 1000);
        assert_eq!(t.requests()[before].range_from, None);

        // A 206 whose ETag does not match the stored ETag discards the partial
        // file and refetches from scratch.
        t.routes.lock().unwrap().insert(
            "GET https://download.windowsupdate.com/changed.cab".into(),
            (200, vec![("etag".into(), "\"v2\"".into())], body.clone()),
        );
        fs::write(dir.join("c.part"), vec![0xFFu8; 400]).unwrap();
        fs::write(dir.join("c.etag"), "\"v1\"").unwrap();
        let before = t.requests().len();
        let n = net
            .download(
                "https://download.windowsupdate.com/changed.cab",
                &MS,
                &dir.join("c.cab"),
                10_000,
                &|_, _| {},
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(n, 1000);
        assert_eq!(fs::read(dir.join("c.cab")).unwrap(), body);
        assert_eq!(t.requests().len() - before, 2);
        assert_eq!(t.requests()[before].range_from, Some(400));
        assert_eq!(t.requests()[before + 1].range_from, None);

        // Too large.
        let err = net
            .download(
                "https://download.windowsupdate.com/f.cab",
                &MS,
                &dir.join("g.cab"),
                999,
                &|_, _| {},
                &AtomicBool::new(false),
            )
            .unwrap_err();
        assert!(matches!(err, SourceError::TooLarge { .. }), "{err}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn limiter_bounds_concurrency() {
        let lim = Arc::new(Limiter::new(2, Duration::from_millis(1)));
        let peak = Arc::new(Mutex::new((0usize, 0usize)));
        let threads: Vec<_> = (0..6)
            .map(|_| {
                let (lim, peak) = (lim.clone(), peak.clone());
                std::thread::spawn(move || {
                    let _p = lim.acquire();
                    {
                        let mut p = peak.lock().unwrap();
                        p.0 += 1;
                        p.1 = p.1.max(p.0);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                    peak.lock().unwrap().0 -= 1;
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(peak.lock().unwrap().1 <= 2);
    }

    #[test]
    fn percent_encoding() {
        assert_eq!(percent_encode(r"PCI\VEN_1&DEV_2"), "PCI%5CVEN_1%26DEV_2");
        assert_eq!(percent_encode("{\"a\":1}"), "%7B%22a%22%3A1%7D");
    }
}
