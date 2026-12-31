//! The PC side of a **depot**, the person's own driver server
//! (`docs/DEPOT.md`; wire types in `detent-depot-proto`).
//!
//! - [`Endpoint`] and [`PairLink`]: the depot's address and the
//!   `detent://pair?url=…&code=…` link `detent-depot pair` prints.
//! - [`client`]: the HTTP client (bearer token, no redirects, size caps,
//!   SHA-256 checked bundle downloads).
//! - [`inventory`]: what this PC tells the depot (devices, Windows, SMBIOS)
//!   and a stable hash of it.
//! - [`source`]: [`DepotSource`], the `Source` the app, the CLI and the
//!   helper use. The depot's answers are untrusted: titles and providers
//!   become `UntrustedText`, and what gets installed is checked on the PC
//!   exactly like a driver from a pack.
//! - [`bundle`]: unpacking a bundle zip safely and reading its manifest.
//! - [`pairing`]: pairing and unpairing (depot, helper, settings file), for
//!   the app and the CLI.
//! - [`notify`]: `detent notify` (inventory, feed, one toast, a state file).
//! - `mock` (feature `mock-depot`): a local depot for tests.
//! - [`desktop`]: the Windows bits: the toast, the per-user scheduled task
//!   and the `detent://` link handler (stubs elsewhere).

pub mod bundle;
pub mod client;
pub mod desktop;
#[cfg(test)]
mod http_tests;
pub mod inventory;
#[cfg(any(test, feature = "mock-depot"))]
pub mod mock;
pub mod notify;
pub mod pairing;
pub mod source;

use std::fmt;

use detent_core::source::{Failure, FailureKind};
pub use source::DepotSource;

/// The depot's address: `https://host[:port]`, or `http://host[:port]`
/// only for this PC or a private network address ([`plain_http_ok`]).
/// Nothing after the authority (no user, path, query or fragment), so every
/// request goes to this host and port only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    https: bool,
    host: String,
    port: u16,
}

impl Endpoint {
    /// Parses `s`. A missing port is the depot's default (8740) for
    /// `http`, 443 for `https`. A trailing `/` is allowed.
    ///
    /// # Errors
    /// Anything else than the forms above, with the reason.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let bad = |why: &str| format!("{s:?} is not a driver server address: {why}");
        let (https, rest) = if let Some(r) = strip_prefix_ci(s, "http://") {
            (false, r)
        } else if let Some(r) = strip_prefix_ci(s, "https://") {
            (true, r)
        } else {
            return Err(bad("it must start with http:// or https://"));
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty() {
            return Err(bad("no host"));
        }
        if authority.contains(['/', '?', '#', '@', '\\']) {
            return Err(bad("only a host and a port are allowed"));
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6.split_once(']').ok_or_else(|| bad("unclosed ["))?;
            if h.is_empty() || !h.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
                return Err(bad("bad IPv6 address"));
            }
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':').ok_or_else(|| bad("bad port"))?),
            };
            (format!("[{}]", h.to_ascii_lowercase()), port)
        } else {
            let (h, p) = match authority.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            };
            let ok = |label: &str| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            };
            if h.len() > 253 || !h.split('.').all(ok) {
                return Err(bad("bad host name"));
            }
            (h.to_ascii_lowercase(), p)
        };
        let port = match port {
            None => {
                if https {
                    443
                } else {
                    detent_depot_proto::DEFAULT_PORT
                }
            }
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| bad("bad port"))?,
        };
        if !https && !plain_http_ok(&host) {
            return Err(bad(
                "use https:// (plain http:// only for this PC or a private network address)",
            ));
        }
        Ok(Self { https, host, port })
    }

    /// The host name (or address), for display.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// `scheme://host:port` with no trailing slash.
    #[must_use]
    pub fn base(&self) -> String {
        format!(
            "{}://{}:{}",
            if self.https { "https" } else { "http" },
            self.host,
            self.port
        )
    }

    /// The shortest form [`PairLink::typed`] reads back as this address:
    /// `drivers.example.org`, `192.168.1.20`.
    #[must_use]
    pub fn short(&self) -> String {
        let default = if self.https {
            443
        } else {
            detent_depot_proto::DEFAULT_PORT
        };
        // Without a scheme, a private address means http.
        let scheme = if self.https && plain_http_ok(&self.host) {
            "https://"
        } else {
            ""
        };
        if self.port == default {
            format!("{scheme}{}", self.host)
        } else {
            format!("{scheme}{}:{}", self.host, self.port)
        }
    }

    /// `base` + `path` (`path` starts with `/`).
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base())
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.base())
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &s[prefix.len()..])
}

/// Whether plain `http://` may be used for `host` (as [`Endpoint`] keeps
/// it: lower case, IPv6 in brackets): `localhost` or a literal loopback,
/// private (10/8, 172.16/12, 192.168/16), CGNAT/Tailscale (100.64/10) or
/// IPv6 unique-local (fd00::/8) address. A name is never enough: anyone on
/// the path could answer for it.
#[must_use]
pub fn plain_http_ok(host: &str) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr};
    if host == "localhost" {
        return true;
    }
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6
            .parse::<Ipv6Addr>()
            .is_ok_and(|a| a.is_loopback() || a.octets()[0] == 0xfd);
    }
    host.parse::<Ipv4Addr>().is_ok_and(|a| {
        let [o0, o1, ..] = a.octets();
        a.is_loopback() || a.is_private() || (o0 == 100 && (64..128).contains(&o1))
    })
}

/// A pairing request: the depot and its one-time code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairLink {
    /// The depot.
    pub endpoint: Endpoint,
    /// The one-time code.
    pub code: String,
}

impl PairLink {
    /// The URL scheme of pairing links.
    pub const SCHEME: &'static str = "detent://";

    /// Parses a `detent://pair?url=<url>&code=<code>` link, or the
    /// address and the code separated by white space (as [`Self::typed`]).
    ///
    /// # Errors
    /// Neither form, a bad address or a bad code.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if let Some(rest) = strip_prefix_ci(s, Self::SCHEME) {
            let query = strip_prefix_ci(rest, "pair?")
                .or_else(|| strip_prefix_ci(rest, "pair/?"))
                .ok_or_else(|| "This is not a Detent pairing link.".to_owned())?;
            let (mut url, mut code) = (None, None);
            for pair in query.split('&') {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                let v = percent_decode(v).ok_or("The pairing link is garbled.")?;
                match k {
                    "url" => url = Some(v),
                    "code" => code = Some(v),
                    _ => {}
                }
            }
            let url = url.ok_or("The pairing link has no server address.")?;
            let code = code.ok_or("The pairing link has no code.")?;
            return Self::new(&url, &code);
        }
        let mut words = s.split_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some(url), Some(code), None) => Self::typed(url, code),
            _ => Err("Paste the pairing link, or the server address and the code.".into()),
        }
    }

    /// The address and the code as a person types them. The address needs
    /// no scheme (`https://`, or `http://` for this PC and private network
    /// addresses) and may be the status page's, path included.
    ///
    /// # Errors
    /// A missing or bad address or code.
    pub fn typed(address: &str, code: &str) -> Result<Self, String> {
        let address = address.trim();
        let (scheme, rest) = match address.split_once("://") {
            Some((s, r)) => (Some(s), r),
            None => (None, address),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() {
            return Err("Type your server's address.".into());
        }
        let code: String = code.split_whitespace().collect();
        if code.is_empty() {
            return Err("Type the code from your server's page.".into());
        }
        let url = match scheme {
            Some(s) => format!("{s}://{authority}"),
            None => {
                let plain = format!("http://{authority}");
                if Endpoint::parse(&plain).is_ok() {
                    plain
                } else {
                    format!("https://{authority}")
                }
            }
        };
        Self::new(&url, &code)
    }

    /// Checks an address and a code.
    ///
    /// # Errors
    /// A bad address or code.
    pub fn new(url: &str, code: &str) -> Result<Self, String> {
        let endpoint = Endpoint::parse(url)?;
        let code = code.trim();
        if code.is_empty()
            || code.len() > 64
            || !code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("That pairing code is not valid.".into());
        }
        Ok(Self {
            endpoint,
            code: code.to_owned(),
        })
    }
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Whether `t` can be a depot token: 1 to 512 visible ASCII characters
/// (it goes into an `Authorization` header and the helper's file).
#[must_use]
pub fn valid_token(t: &str) -> bool {
    (1..=512).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic())
}

/// `s` as one URL path segment: everything but unreserved characters is
/// percent-encoded (so `/` in an offer id stays inside the segment).
#[must_use]
pub fn path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// What went wrong talking to a depot.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DepotError {
    /// Couldn't reach it, or the connection broke.
    #[error("Couldn't reach the driver server: {0}")]
    Network(String),
    /// The token is unknown or revoked.
    #[error("The driver server doesn't accept this PC any more. Pair it again.")]
    Unauthorized,
    /// The thing asked for is gone (an offer withdrawn, a bundle evicted).
    #[error("The driver server no longer has {0}.")]
    NotFound(String),
    /// The depot answered something Detent can't use.
    #[error("The driver server sent a bad answer: {0}")]
    Protocol(String),
    /// The depot reported an error.
    #[error("The driver server said: {0}")]
    Server(String),
    /// A download didn't match its hash or size, or a bundle is unsafe.
    #[error("{0}")]
    Verification(String),
    /// A local file problem.
    #[error("{0}")]
    Io(String),
    /// Cancelled.
    #[error("Cancelled.")]
    Cancelled,
}

impl DepotError {
    /// As core's [`Failure`].
    #[must_use]
    pub fn into_failure(self) -> Failure {
        let (kind, retryable) = match &self {
            Self::Network(_) | Self::Server(_) => (FailureKind::Network, true),
            Self::Unauthorized | Self::NotFound(_) | Self::Protocol(_) => {
                (FailureKind::Network, false)
            }
            Self::Verification(_) => (FailureKind::Verification, false),
            Self::Io(_) => (FailureKind::Other, true),
            Self::Cancelled => (FailureKind::Cancelled, false),
        };
        Failure::new(kind, self.to_string(), retryable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_host_and_port_only() {
        let e = Endpoint::parse("https://drivers.example.org/").unwrap();
        assert_eq!(e.base(), "https://drivers.example.org:443");
        assert_eq!(e.host(), "drivers.example.org");
        assert_eq!(
            Endpoint::parse("HTTPS://Server:8443").unwrap().base(),
            "https://server:8443"
        );
        assert_eq!(
            Endpoint::parse("HTTP://192.168.1.20").unwrap().base(),
            "http://192.168.1.20:8740"
        );
        assert_eq!(
            Endpoint::parse("http://100.64.0.7:9000")
                .unwrap()
                .url("/v1/status"),
            "http://100.64.0.7:9000/v1/status"
        );
        assert_eq!(
            Endpoint::parse("http://[FD7A::1]:1").unwrap().host(),
            "[fd7a::1]"
        );
        for bad in [
            "server:8740",
            "ftp://server",
            // Plain http only for this PC or a private address.
            "http://server",
            "http://drivers.example.org:8740",
            "http://depot.tail1234.ts.net",
            "http://8.8.8.8",
            "http://172.32.0.1",
            "http://100.128.0.1",
            "http://[2001:db8::1]",
            "http://",
            "http://user@server",
            "http://server/path",
            "http://server?x=1",
            "http://server#x",
            "http://server:0",
            "http://server:99999",
            "http://-bad-.host",
            "http://ser ver",
            "http://server\\x",
            "http://[zz::1]",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn plain_http_only_for_this_pc_and_private_addresses() {
        for ok in [
            "localhost",
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.10",
            "100.64.0.1",
            "100.127.255.254",
            "[::1]",
            "[fd7a:115c:a1e0::1]",
        ] {
            assert!(plain_http_ok(ok), "{ok}");
        }
        for no in [
            "server",
            "localhost.example.org",
            "8.8.8.8",
            "172.15.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "192.169.0.1",
            "[2001:db8::1]",
            "[fe80::1]",
        ] {
            assert!(!plain_http_ok(no), "{no}");
        }
    }

    #[test]
    fn tokens_are_visible_ascii() {
        assert!(valid_token("dt_abc-123.XYZ"));
        assert!(!valid_token(""));
        assert!(!valid_token("a b"));
        assert!(!valid_token("a\r\nX-Evil: 1"));
        assert!(!valid_token("é"));
        assert!(!valid_token(&"a".repeat(513)));
    }

    #[test]
    fn pair_links_and_url_code_pairs() {
        let l = PairLink::parse("detent://pair?url=https://drivers.example.org&code=K7Q2-9XPM")
            .unwrap();
        assert_eq!(l.endpoint.base(), "https://drivers.example.org:443");
        assert_eq!(l.code, "K7Q2-9XPM");
        let l = PairLink::parse("detent://pair?url=http%3A%2F%2F10.0.0.5%3A8740&code=K7Q2-9XPM")
            .unwrap();
        assert_eq!(l.endpoint.base(), "http://10.0.0.5:8740");
        let l = PairLink::parse("  https://depot   K7Q2-9XPM ").unwrap();
        assert_eq!(l.code, "K7Q2-9XPM");
        // A public name over plain http is refused.
        assert!(PairLink::parse("detent://pair?url=http://depot&code=K7Q2").is_err());
        assert!(PairLink::parse("detent://pair?url=http%3A%2F%2Fdepot").is_err());
        assert!(PairLink::parse("detent://open").is_err());
        assert!(PairLink::parse("detent://pair?url=https://depot&code=a%20b").is_err());
        assert!(PairLink::parse("detent://pair?url=%ZZ&code=x").is_err());
        assert!(PairLink::parse("http://depot").is_err());
        assert!(PairLink::parse("http://depot a b").is_err());
    }

    #[test]
    fn typed_addresses_need_no_scheme() {
        for (typed, base, short) in [
            (
                "drivers.example.org",
                "https://drivers.example.org:443",
                "drivers.example.org",
            ),
            (
                " Drivers.Example.org:8443/ ",
                "https://drivers.example.org:8443",
                "drivers.example.org:8443",
            ),
            // The status page's address, as the browser shows it.
            (
                "https://drivers.example.org/pair?x=1#y",
                "https://drivers.example.org:443",
                "drivers.example.org",
            ),
            ("192.168.1.20", "http://192.168.1.20:8740", "192.168.1.20"),
            ("localhost:9000", "http://localhost:9000", "localhost:9000"),
            (
                "https://100.64.0.7",
                "https://100.64.0.7:443",
                "https://100.64.0.7",
            ),
            ("8.8.8.8", "https://8.8.8.8:443", "8.8.8.8"),
        ] {
            let l = PairLink::typed(typed, "k7q2 9xpm").unwrap();
            assert_eq!(l.endpoint.base(), base, "{typed}");
            assert_eq!(l.code, "k7q29xpm");
            assert_eq!(l.endpoint.short(), short, "{typed}");
            assert_eq!(PairLink::typed(short, "X").unwrap().endpoint, l.endpoint);
        }
        for bad in [
            "",
            "  ",
            "https://",
            "user@server",
            "ser ver",
            // Plain http stays refused for a name.
            "http://drivers.example.org",
            "ftp://server",
            "server:0",
        ] {
            assert!(PairLink::typed(bad, "K7Q2").is_err(), "{bad:?}");
        }
        assert!(PairLink::typed("server", " ").is_err());
        assert_eq!(
            PairLink::parse("drivers.example.org K7Q2-9XPM")
                .unwrap()
                .endpoint
                .base(),
            "https://drivers.example.org:443"
        );
    }

    #[test]
    fn path_segments_keep_slashes_inside() {
        assert_eq!(
            path_segment("sdio:DP_WLAN/intel x64/a.inf"),
            "sdio%3ADP_WLAN%2Fintel%20x64%2Fa.inf"
        );
    }
}
