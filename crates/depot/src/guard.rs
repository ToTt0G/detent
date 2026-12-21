//! What keeps a depot safe on the internet: the client's address behind a
//! reverse proxy, limits with lockouts for guessing (pairing codes, the
//! admin token), and the status page's sign-in sessions.
//!
//! Nothing a depot serves is anonymous: PCs send their device token on
//! every request but `POST /v1/pair`, and the status page needs a session
//! made by signing in with the admin token.

use std::{
    collections::HashMap,
    fmt,
    hash::Hash,
    io::Write as _,
    net::IpAddr,
    path::{Path, PathBuf},
    str::FromStr,
    sync::Mutex,
};

use axum::http::HeaderMap;

use crate::store::sha256_hex;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Equality in time independent of where the strings differ.
#[must_use]
pub fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

// ---- client address ---------------------------------------------------------

/// An address range (`10.0.0.0/8`, `fd00::/8`, or one address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Whether `ip` is in the range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        match (self.net, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (ip, prefix) = s.split_once('/').map_or((s, None), |(a, p)| (a, Some(p)));
        let net: IpAddr = ip
            .parse()
            .map_err(|_| format!("{s:?} is not an address or range"))?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("{s:?}: bad prefix length"))?,
        };
        Ok(Self {
            net: canonical(net),
            prefix,
        })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

/// An IPv4-mapped IPv6 address as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Which peers are reverse proxies, and which header carries the client's
/// address through them.
#[derive(Debug, Clone, Default)]
pub struct Proxies {
    /// Peers whose forwarding headers are believed.
    pub trusted: Vec<Cidr>,
    /// A header holding the client address (e.g. `CF-Connecting-IP`).
    /// `None`: `X-Forwarded-For`.
    pub header: Option<String>,
}

impl Proxies {
    fn trusts(&self, ip: IpAddr) -> bool {
        self.trusted.iter().any(|c| c.contains(ip))
    }

    /// The client's address: the peer's, unless the peer is a trusted
    /// proxy; then the configured header's, or the right-most address in
    /// `X-Forwarded-For` that is not a trusted proxy.
    #[must_use]
    pub fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let peer = canonical(peer);
        if !self.trusts(peer) {
            return peer;
        }
        if let Some(name) = &self.header {
            return headers
                .get(name.as_str())
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<IpAddr>().ok())
                .map_or(peer, canonical);
        }
        let forwarded: Vec<IpAddr> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .filter_map(|a| a.trim().parse::<IpAddr>().ok())
            .map(canonical)
            .collect();
        forwarded
            .into_iter()
            .rev()
            .find(|a| !self.trusts(*a))
            .unwrap_or(peer)
    }
}

// ---- limits -----------------------------------------------------------------

/// Counts attempts per key: after `allowed` in `window` seconds the key is
/// locked out, for `lockout` seconds the first time and twice as long
/// each time after, up to `max_lockout`. A quiet day forgets the doubling.
#[derive(Debug)]
pub struct Limiter<K> {
    allowed: u32,
    window: i64,
    lockout: i64,
    max_lockout: i64,
    keys: Mutex<HashMap<K, Entry>>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    window_start: i64,
    count: u32,
    locked_until: i64,
    lockouts: u32,
}

/// Most keys a limiter remembers; past that, idle ones are forgotten.
const MAX_KEYS: usize = 10_000;

impl<K: Eq + Hash + Clone> Limiter<K> {
    /// A limiter.
    #[must_use]
    pub fn new(allowed: u32, window: i64, lockout: i64, max_lockout: i64) -> Self {
        Self {
            allowed,
            window,
            lockout,
            max_lockout,
            keys: Mutex::new(HashMap::new()),
        }
    }

    /// `Err(seconds)` while `key` is locked out.
    pub fn check(&self, key: &K, now: i64) -> Result<(), i64> {
        match lock(&self.keys).get(key) {
            Some(e) if e.locked_until > now => Err(e.locked_until - now),
            _ => Ok(()),
        }
    }

    /// Counts one attempt (or failure) for `key`.
    pub fn hit(&self, key: &K, now: i64) {
        let mut keys = lock(&self.keys);
        if keys.len() >= MAX_KEYS && !keys.contains_key(key) {
            let (window, day) = (self.window, 86_400);
            keys.retain(|_, e| e.locked_until > now || now - e.window_start < window.max(day));
            if keys.len() >= MAX_KEYS {
                keys.clear();
            }
        }
        let e = keys.entry(key.clone()).or_default();
        if now - e.window_start >= self.window {
            if now - e.window_start >= 86_400 {
                e.lockouts = 0;
            }
            e.window_start = now;
            e.count = 0;
        }
        e.count += 1;
        if e.count >= self.allowed {
            let factor = 1i64 << e.lockouts.min(20);
            e.locked_until = now + self.lockout.saturating_mul(factor).min(self.max_lockout);
            e.lockouts += 1;
            e.count = 0;
            e.window_start = now;
        }
    }

    /// Forgets `key` (after a success).
    pub fn clear(&self, key: &K) {
        lock(&self.keys).remove(key);
    }
}

// ---- admin ------------------------------------------------------------------

/// The admin token's file in the data folder.
pub const ADMIN_TOKEN_FILE: &str = "admin-token";

fn is_token(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The admin token at `<data>/admin-token` (mode 0600).
#[derive(Debug, Clone)]
pub struct AdminToken {
    path: PathBuf,
}

impl AdminToken {
    /// The token file of the data folder `data_dir`.
    #[must_use]
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join(ADMIN_TOKEN_FILE),
        }
    }

    /// The current token, made if there is none. Returns it and whether it
    /// was just made.
    pub fn load_or_create(&self) -> std::io::Result<(String, bool)> {
        match self.read() {
            Ok(t) => Ok((t, false)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let t = hex::encode(rand::random::<[u8; 32]>());
                self.write(&t, false)?;
                Ok((t, true))
            }
            Err(e) => Err(e),
        }
    }

    /// Replaces the token with a new one (sessions made with the old one
    /// stop working) and returns it.
    pub fn rotate(&self) -> std::io::Result<String> {
        let t = hex::encode(rand::random::<[u8; 32]>());
        self.write(&t, true)?;
        Ok(t)
    }

    /// The current token.
    pub fn read(&self) -> std::io::Result<String> {
        let s = std::fs::read_to_string(&self.path)?;
        let t = s.trim();
        if is_token(t) {
            Ok(t.to_ascii_lowercase())
        } else {
            Err(std::io::Error::other(format!(
                "{} is not a valid admin token; run `detent-depot admin-token --rotate`",
                self.path.display()
            )))
        }
    }

    fn write(&self, token: &str, replace: bool) -> std::io::Result<()> {
        let tmp = self.path.with_extension("new");
        let _ = std::fs::remove_file(&tmp);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        writeln!(f, "{token}")?;
        f.sync_all()?;
        drop(f);
        if !replace && self.path.exists() {
            let _ = std::fs::remove_file(&tmp);
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
        }
        std::fs::rename(&tmp, &self.path)
    }
}

/// How long a sign-in lasts.
pub const SESSION_SECS: i64 = 12 * 3600;
/// Most signed-in sessions at once (the oldest goes).
const MAX_SESSIONS: usize = 64;

/// A signed-in browser.
#[derive(Debug, Clone)]
pub struct Session {
    /// Expiry (Unix seconds).
    pub expires: i64,
    /// The token forms must send back (CSRF).
    pub csrf: String,
    /// Fingerprint of the admin token it signed in with.
    token: String,
}

/// Signed-in sessions, kept in memory (a restart signs everyone out).
/// Keyed by the SHA-256 of the session id, which only the cookie holds.
#[derive(Debug, Default)]
pub struct Sessions {
    map: Mutex<HashMap<String, Session>>,
}

impl Sessions {
    /// A new session for `admin_token`: returns its id (for the cookie).
    pub fn create(&self, admin_token: &str, now: i64) -> (String, Session) {
        let id = hex::encode(rand::random::<[u8; 32]>());
        let s = Session {
            expires: now + SESSION_SECS,
            csrf: hex::encode(rand::random::<[u8; 32]>()),
            token: sha256_hex(admin_token.as_bytes()),
        };
        let mut map = lock(&self.map);
        map.retain(|_, s| s.expires > now);
        while map.len() >= MAX_SESSIONS {
            let Some(oldest) = map
                .iter()
                .min_by_key(|(_, s)| s.expires)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            map.remove(&oldest);
        }
        map.insert(sha256_hex(id.as_bytes()), s.clone());
        (id, s)
    }

    /// The live session `id` made with the current `admin_token`.
    pub fn get(&self, id: &str, admin_token: &str, now: i64) -> Option<Session> {
        if !is_token(id) {
            return None;
        }
        let key = sha256_hex(id.as_bytes());
        let mut map = lock(&self.map);
        let s = map.get(&key)?.clone();
        if s.expires <= now || !same(&s.token, &sha256_hex(admin_token.as_bytes())) {
            map.remove(&key);
            return None;
        }
        Some(s)
    }

    /// Signs `id` out.
    pub fn remove(&self, id: &str) {
        lock(&self.map).remove(&sha256_hex(id.as_bytes()));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ranges() {
        let c: Cidr = "10.0.0.0/8".parse().unwrap();
        assert!(c.contains(ip("10.1.2.3")));
        assert!(c.contains(ip("::ffff:10.1.2.3")));
        assert!(!c.contains(ip("11.0.0.1")));
        let one: Cidr = "192.168.6.189".parse().unwrap();
        assert!(one.contains(ip("192.168.6.189")));
        assert!(!one.contains(ip("192.168.6.188")));
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(ip("8.8.8.8")));
        let v6: Cidr = "fd00::/8".parse().unwrap();
        assert!(v6.contains(ip("fd12::1")) && !v6.contains(ip("fe80::1")));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("nope".parse::<Cidr>().is_err());
    }

    #[test]
    fn client_addresses() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 1.2.3.4, 10.0.1.5"),
        );
        h.insert("cf-connecting-ip", HeaderValue::from_static("5.5.5.5"));
        let none = Proxies::default();
        // Not behind a trusted proxy: headers are ignored.
        assert_eq!(none.client(ip("9.9.9.9"), &h), ip("9.9.9.9"));
        let xff = Proxies {
            trusted: vec!["10.0.0.0/8".parse().unwrap()],
            header: None,
        };
        // The right-most untrusted hop; the left one could be forged.
        assert_eq!(xff.client(ip("10.0.1.2"), &h), ip("1.2.3.4"));
        assert_eq!(xff.client(ip("9.9.9.9"), &h), ip("9.9.9.9"));
        let cf = Proxies {
            trusted: vec!["10.0.0.0/8".parse().unwrap()],
            header: Some("CF-Connecting-IP".into()),
        };
        assert_eq!(cf.client(ip("10.0.1.2"), &h), ip("5.5.5.5"));
        assert_eq!(cf.client(ip("10.0.1.2"), &HeaderMap::new()), ip("10.0.1.2"));
    }

    #[test]
    fn lockouts_grow() {
        let l: Limiter<&str> = Limiter::new(5, 60, 60, 3600);
        for _ in 0..5 {
            assert!(l.check(&"a", 0).is_ok());
            l.hit(&"a", 0);
        }
        assert_eq!(l.check(&"a", 0), Err(60));
        assert!(l.check(&"b", 0).is_ok());
        assert!(l.check(&"a", 60).is_ok());
        for _ in 0..5 {
            l.hit(&"a", 60);
        }
        assert_eq!(l.check(&"a", 60), Err(120));
        l.clear(&"a");
        assert!(l.check(&"a", 60).is_ok());
    }

    #[test]
    fn sessions_end_with_their_token() {
        let s = Sessions::default();
        let (id, sess) = s.create("tok1", 0);
        assert_eq!(s.get(&id, "tok1", 10).unwrap().csrf, sess.csrf);
        assert!(s.get(&id, "tok2", 10).is_none());
        let (id, _) = s.create("tok1", 0);
        assert!(s.get(&id, "tok1", SESSION_SECS).is_none());
        let (id, _) = s.create("tok1", 0);
        s.remove(&id);
        assert!(s.get(&id, "tok1", 1).is_none());
        assert!(s.get("short", "tok1", 1).is_none());
    }

    #[test]
    fn admin_token_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let a = AdminToken::new(dir.path());
        let (t1, made) = a.load_or_create().unwrap();
        assert!(made);
        assert_eq!(a.load_or_create().unwrap(), (t1.clone(), false));
        let t2 = a.rotate().unwrap();
        assert_ne!(t1, t2);
        assert_eq!(a.read().unwrap(), t2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(ADMIN_TOKEN_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
