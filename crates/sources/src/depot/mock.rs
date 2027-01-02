//! A small in-process depot that speaks `detent-depot-proto` over real
//! HTTP on a local port, for tests (feature `mock-depot`) and the
//! `mock-depot` example. It is not a depot: it serves what a test puts
//! into [`MockState`] and records what it was asked.

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use detent_depot_proto::{
    ApiError, DepotStatus, Inventory, InventoryAck, MatchResponse, Offer, PairRequest,
    PairResponse, Payload, UpdatesResponse,
};
use serde::Serialize;

/// What the mock serves and what it saw.
#[derive(Debug, Clone, Default)]
pub struct MockState {
    /// The one-time pairing code (taken once used).
    pub code: Option<String>,
    /// The device token it hands out and accepts.
    pub token: String,
    /// Every offer (`/v1/match` filters by the inventory's devices).
    pub offers: Vec<Offer>,
    /// Bundle bytes by SHA-256.
    pub bundles: HashMap<String, Vec<u8>>,
    /// The subscriber's generation.
    pub generation: u64,
    /// Offer ids that became ready at `generation`.
    pub new_since: Vec<String>,
    /// Inventories posted to `/v1/inventory`.
    pub inventories: Vec<Inventory>,
    /// `METHOD /path` of every request, in order.
    pub requests: Vec<String>,
    /// Answer every offer and bundle request with a redirect.
    pub redirect: bool,
    /// Pairing requests received.
    pub paired: Vec<PairRequest>,
}

/// A running mock depot; stops when dropped.
pub struct MockDepot {
    addr: SocketAddr,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for MockDepot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockDepot")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl MockDepot {
    /// Starts serving `state` on `127.0.0.1` at a free port.
    ///
    /// # Errors
    /// The port could not be bound.
    pub fn start(state: MockState) -> std::io::Result<Self> {
        Self::start_on("127.0.0.1:0", state)
    }

    /// Starts serving `state` on `addr`.
    ///
    /// # Errors
    /// The port could not be bound.
    pub fn start_on(addr: &str, state: MockState) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(state));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, st) = (state.clone(), stop.clone());
        let thread = std::thread::Builder::new()
            .name("mock-depot".into())
            .spawn(move || {
                while !st.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((conn, _)) => {
                            let s = s.clone();
                            std::thread::spawn(move || {
                                let _ = serve(conn, &s);
                            });
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
            })?;
        Ok(Self {
            addr,
            state,
            stop,
            thread: Some(thread),
        })
    }

    /// `http://127.0.0.1:<port>`.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The state, to change what it serves or read what it saw.
    ///
    /// # Panics
    /// A handler panicked while holding it.
    pub fn state(&self) -> MutexGuard<'_, MockState> {
        #[allow(clippy::unwrap_used, reason = "test helper")]
        self.state.lock().unwrap()
    }
}

impl Drop for MockDepot {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Reply {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    location: Option<String>,
}

fn json(status: u16, v: &impl Serialize) -> Reply {
    Reply {
        status,
        content_type: "application/json",
        body: serde_json::to_vec(v).unwrap_or_default(),
        location: None,
    }
}

fn error(status: u16, code: &str) -> Reply {
    json(
        status,
        &ApiError {
            code: code.into(),
            message: code.replace('_', " "),
        },
    )
}

fn decode(seg: &str) -> String {
    let b = seg.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = std::str::from_utf8(b.get(i + 1..i + 3).unwrap_or_default())
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn serve(conn: TcpStream, state: &Mutex<MockState>) -> std::io::Result<()> {
    conn.set_nonblocking(false)?;
    conn.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(conn.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, target) = (
        parts.next().unwrap_or("").to_owned(),
        parts.next().unwrap_or("").to_owned(),
    );
    let (mut len, mut auth) = (0usize, None::<String>);
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                len = v.parse().unwrap_or(0).min(16 * 1024 * 1024);
            } else if k.eq_ignore_ascii_case("authorization") {
                auth = v.strip_prefix("Bearer ").map(str::to_owned);
            }
        }
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let reply = route(&method, &target, auth.as_deref(), &body, state);
    let mut conn = conn;
    let reason = match reply.status {
        200 => "OK",
        204 => "No Content",
        302 => "Found",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        reply.status,
        reply.content_type,
        reply.body.len()
    );
    if let Some(l) = &reply.location {
        head.push_str(&format!("Location: {l}\r\n"));
    }
    head.push_str("\r\n");
    conn.write_all(head.as_bytes())?;
    conn.write_all(&reply.body)?;
    conn.flush()
}

fn route(
    method: &str,
    target: &str,
    auth: Option<&str>,
    body: &[u8],
    state: &Mutex<MockState>,
) -> Reply {
    let Ok(mut s) = state.lock() else {
        return error(500, "internal");
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    s.requests.push(format!("{method} {path}"));
    if method == "POST" && path == "/v1/pair" {
        let Ok(req) = serde_json::from_slice::<PairRequest>(body) else {
            return error(400, "bad_request");
        };
        if s.code.as_deref() != Some(req.code.as_str()) {
            return error(404, "unknown_code");
        }
        s.code = None;
        s.paired.push(req);
        return json(
            200,
            &PairResponse {
                device_id: "pc-1".into(),
                token: s.token.clone(),
                depot_name: "Mock depot".into(),
                depot_version: "0.0.0".into(),
            },
        );
    }
    if s.token.is_empty() || auth != Some(s.token.as_str()) {
        return error(401, "bad_token");
    }
    let redirect = Reply {
        status: 302,
        content_type: "text/plain",
        body: Vec::new(),
        location: Some("http://elsewhere.invalid/x".into()),
    };
    match (method, path) {
        ("POST", "/v1/inventory") => {
            let Ok(inv) = serde_json::from_slice::<Inventory>(body) else {
                return error(400, "bad_request");
            };
            s.inventories.push(inv);
            json(
                200,
                &InventoryAck {
                    generation: s.generation,
                    pending: 0,
                },
            )
        }
        ("POST", "/v1/match") => {
            let Ok(inv) = serde_json::from_slice::<Inventory>(body) else {
                return error(400, "bad_request");
            };
            let offers = s
                .offers
                .iter()
                .filter(|o| inv.devices.iter().any(|d| d.instance_id == o.device))
                .cloned()
                .collect();
            json(200, &MatchResponse { offers })
        }
        ("GET", "/v1/updates") => {
            let after: u64 = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("after="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let ready: Vec<Offer> = s
                .offers
                .iter()
                .filter(|o| matches!(o.payload, Payload::Ready { .. }))
                .cloned()
                .collect();
            let pending = s
                .offers
                .iter()
                .filter(|o| matches!(o.payload, Payload::Pending { .. }))
                .count();
            json(
                200,
                &UpdatesResponse {
                    generation: s.generation,
                    ready,
                    pending: u32::try_from(pending).unwrap_or(u32::MAX),
                    new_since: if after < s.generation {
                        s.new_since.clone()
                    } else {
                        Vec::new()
                    },
                },
            )
        }
        ("GET", p) if p.starts_with("/v1/offers/") => {
            if s.redirect {
                return redirect;
            }
            let id = decode(&p["/v1/offers/".len()..]);
            let qparam = |name: &str| {
                query.split('&').find_map(|kv| {
                    let (k, v) = kv.split_once('=')?;
                    (k == name).then(|| decode(v))
                })
            };
            let device = qparam("device");
            let hwid = qparam("hardware_id");
            match s.offers.iter().find(|o| {
                o.offer_id == id
                    && device
                        .as_deref()
                        .is_none_or(|d| o.device.as_str().eq_ignore_ascii_case(d))
                    && hwid
                        .as_deref()
                        .is_none_or(|h| o.hardware_id.as_str().eq_ignore_ascii_case(h))
            }) {
                Some(o) => json(200, o),
                None => error(404, "not_found"),
            }
        }
        ("GET", p) if p.starts_with("/v1/bundles/") => {
            if s.redirect {
                return redirect;
            }
            match s.bundles.get(&p["/v1/bundles/".len()..]) {
                Some(b) => Reply {
                    status: 200,
                    content_type: "application/zip",
                    body: b.clone(),
                    location: None,
                },
                None => error(404, "not_found"),
            }
        }
        ("GET", "/v1/status") => json(
            200,
            &DepotStatus {
                name: "Mock depot".into(),
                version: "0.0.0".into(),
                upstreams: Vec::new(),
                shelf_bytes: s.bundles.values().map(|b| b.len() as u64).sum(),
                shelf_quota_bytes: 100 << 30,
                subscribers: 1,
            },
        ),
        ("DELETE", "/v1/device") => {
            s.token.clear();
            Reply {
                status: 204,
                content_type: "text/plain",
                body: Vec::new(),
                location: None,
            }
        }
        _ => error(404, "not_found"),
    }
}
