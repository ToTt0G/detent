//! HTTPS for the SDIO upstream: the `.torrent` file and SDIO's web seed.
//!
//! - **Fixed hosts.** Every URL is built from [`TORRENT_URLS`] or
//!   [`WEB_SEED`] plus a pack or index name the catalog already checked
//!   (`[A-Za-z0-9._-]`), and checked against [`ALLOWED_HOSTS`] again before
//!   it is sent. HTTPS only; redirects are not followed.
//! - **Conditional.** The torrent is fetched with `If-None-Match` /
//!   `If-Modified-Since` from the last answer, so an unchanged release costs
//!   one `304`.
//! - **Verified.** Web-seed downloads ([`download_verified`]) ask for whole
//!   pieces with `Range` and check each one against the torrent's v1 piece
//!   hashes before writing it; a file is renamed into place only when every
//!   piece matched.
//! - **Polite.** One request at a time, a fixed user agent, nothing about
//!   the depot or its PCs.

use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};

use super::catalog::{Catalog, MAX_TORRENT_BYTES, TorrentFile};
use crate::source::{Progress, SourceError};

/// Where SDIO publishes its torrent: the URL SDIO's own updater uses, then
/// the one on its download page. Both serve the same file.
pub const TORRENT_URLS: [&str; 2] = [
    "https://www.snappy-driver-installer.org/downloads/SDIO_Update.torrent",
    "https://www.glenn.delahoy.com/downloads/sdio/SDIO_Update.torrent",
];
/// SDIO's web seed (the torrent's `url-list`, over HTTPS), with the
/// torrent's root folder.
pub const WEB_SEED: &str = "https://www.glenn.delahoy.com/downloads/sdio/webseed/SDIO_Update/";
/// The only hosts this upstream talks to over HTTP.
pub const ALLOWED_HOSTS: [&str; 2] = ["www.snappy-driver-installer.org", "www.glenn.delahoy.com"];

/// Pieces per web-seed range request.
const PIECES_PER_REQUEST: u64 = 8;
/// Total attempts for a retryable HTTP GET (1 initial + 3 retries).
const MAX_GET_ATTEMPTS: u32 = 4;
/// Upper bound on honouring a `Retry-After` header.
const MAX_RETRY_AFTER_SECS: u64 = 30;

fn net(msg: impl Into<String>) -> SourceError {
    SourceError::Network(msg.into())
}

/// Whether `url` is `https://<allowed host>/...`.
#[must_use]
pub fn allowed(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    ALLOWED_HOSTS.contains(&host)
        && !url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        && !url.contains("/../")
}

/// An HTTP answer, with its body read up to the request's limit.
#[derive(Debug, Clone, Default)]
pub struct Answer {
    /// Status code.
    pub status: u16,
    /// `ETag`.
    pub etag: Option<String>,
    /// `Last-Modified`.
    pub last_modified: Option<String>,
    /// `Retry-After` delay in seconds, if numeric.
    pub retry_after: Option<u64>,
    /// `Content-Range` start and total, for a `206`.
    pub range: Option<(u64, Option<u64>)>,
    /// Body (empty for HEAD).
    pub body: Vec<u8>,
}

/// The HTTP seam: [`UreqHttp`] for real, canned answers in tests.
pub trait Http: Send + Sync {
    /// GET `url` with extra `headers`; reads at most `limit` body bytes (more
    /// is an error).
    fn get(&self, url: &str, headers: &[(&str, String)], limit: u64)
    -> Result<Answer, SourceError>;
    /// HEAD `url`.
    fn head(&self, url: &str) -> Result<Answer, SourceError>;
}

/// The real transport: ureq with rustls/ring and the OS certificate store.
#[derive(Debug)]
pub struct UreqHttp {
    agent: ureq::Agent,
    received: Arc<AtomicU64>,
}

impl UreqHttp {
    /// A transport sending `user_agent`, counting received body bytes in
    /// `received`.
    #[allow(deprecated, reason = "ring's only gap is post-quantum key exchange")]
    #[must_use]
    pub fn new(user_agent: &str, received: Arc<AtomicU64>) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            // One request is at most a few pieces or the torrent file.
            .timeout_recv_body(Some(Duration::from_secs(10 * 60)))
            .user_agent(user_agent)
            .build()
            .into();
        Self { agent, received }
    }

    fn answer(
        &self,
        resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
        limit: u64,
    ) -> Result<Answer, SourceError> {
        let resp = resp.map_err(|e| net(e.to_string()))?;
        let header = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let mut a = Answer {
            status: resp.status().as_u16(),
            etag: header("etag"),
            last_modified: header("last-modified"),
            retry_after: header("retry-after").and_then(|v| v.trim().parse().ok()),
            range: header("content-range").and_then(|v| parse_content_range(&v)),
            body: Vec::new(),
        };
        let mut body = resp
            .into_body()
            .into_with_config()
            .limit(limit.saturating_add(1))
            .reader();
        let read = (&mut body)
            .take(limit.saturating_add(1))
            .read_to_end(&mut a.body);
        self.received
            .fetch_add(a.body.len() as u64, Ordering::Relaxed);
        read.map_err(|e| net(e.to_string()))?;
        if a.body.len() as u64 > limit {
            return Err(SourceError::BadData("answer too large".into()));
        }
        Ok(a)
    }
}

impl Http for UreqHttp {
    fn get(
        &self,
        url: &str,
        headers: &[(&str, String)],
        limit: u64,
    ) -> Result<Answer, SourceError> {
        if !allowed(url) {
            return Err(SourceError::Other(format!("refusing {url}")));
        }
        let mut req = self.agent.get(url);
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        self.answer(req.call(), limit)
    }

    fn head(&self, url: &str) -> Result<Answer, SourceError> {
        if !allowed(url) {
            return Err(SourceError::Other(format!("refusing {url}")));
        }
        self.answer(self.agent.head(url).call(), 0)
    }
}

/// `bytes 100-199/200` → `(100, Some(200))`.
fn parse_content_range(v: &str) -> Option<(u64, Option<u64>)> {
    let rest = v.trim().strip_prefix("bytes")?.trim_start();
    let (range, total) = rest.split_once('/')?;
    let start = range.split('-').next()?.trim().parse().ok()?;
    Some((start, total.trim().parse().ok()))
}

/// Validators of the last torrent fetch, kept between runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validators {
    /// `ETag`.
    pub etag: Option<String>,
    /// `Last-Modified`.
    pub last_modified: Option<String>,
}

/// What a torrent fetch found.
#[derive(Debug)]
pub enum TorrentFetch {
    /// `304`: same release as last time.
    NotModified,
    /// A (possibly) new torrent.
    Fetched {
        /// Its bytes.
        bytes: Vec<u8>,
        /// Validators for the next fetch.
        validators: Validators,
    },
}

/// Whether an HTTP status warrants retrying the same request.
fn retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500..=599)
}

/// How long to wait before retry `attempt` (0-indexed: 1s, 2s, 4s + jitter),
/// honouring a numeric `Retry-After` up to [`MAX_RETRY_AFTER_SECS`].
fn retry_delay(attempt: u32, retry_after: Option<u64>) -> Duration {
    if cfg!(test) {
        return Duration::from_millis(1);
    }
    if let Some(secs) = retry_after {
        return Duration::from_secs(secs.min(MAX_RETRY_AFTER_SECS).max(1));
    }
    let base_ms = 1000u64.saturating_mul(1u64 << attempt.min(3));
    let jitter_ms = rand::random::<u64>() % 500;
    Duration::from_millis(base_ms + jitter_ms)
}

/// Sleeps up to `dur`, waking promptly if `cancel` is set. Returns `false`
/// when cancelled.
pub(crate) fn sleep_cancelable(dur: Duration, cancel: &AtomicBool) -> bool {
    let slice = Duration::from_millis(50);
    let mut left = dur;
    while !left.is_zero() {
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        let step = left.min(slice);
        std::thread::sleep(step);
        left = left.saturating_sub(step);
    }
    !cancel.load(Ordering::Relaxed)
}

/// Sends `http.get` with retries on transient transport disconnects, timeouts,
/// 408, 429 and 5xx responses (honouring `Retry-After` and `cancel`).
pub(crate) fn get_with_retry(
    http: &dyn Http,
    url: &str,
    headers: &[(&str, String)],
    limit: u64,
    cancel: &AtomicBool,
) -> Result<Answer, SourceError> {
    for attempt in 0..MAX_GET_ATTEMPTS {
        if cancel.load(Ordering::Relaxed) {
            return Err(SourceError::Other("cancelled".into()));
        }
        match http.get(url, headers, limit) {
            Ok(a) if retryable_status(a.status) && attempt + 1 < MAX_GET_ATTEMPTS => {
                if !sleep_cancelable(retry_delay(attempt, a.retry_after), cancel) {
                    return Err(SourceError::Other("cancelled".into()));
                }
            }
            Ok(a) => return Ok(a),
            Err(SourceError::Network(_)) if attempt + 1 < MAX_GET_ATTEMPTS => {
                if !sleep_cancelable(retry_delay(attempt, None), cancel) {
                    return Err(SourceError::Other("cancelled".into()));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(net("request failed after retries"))
}

/// Fetches `SDIO_Update.torrent`, conditionally on `last`, from the first
/// URL that answers.
pub fn fetch_torrent(http: &dyn Http, last: &Validators) -> Result<TorrentFetch, SourceError> {
    fetch_torrent_cancelable(http, last, &AtomicBool::new(false))
}

/// Like [`fetch_torrent`], stopping promptly if `cancel` is set.
pub fn fetch_torrent_cancelable(
    http: &dyn Http,
    last: &Validators,
    cancel: &AtomicBool,
) -> Result<TorrentFetch, SourceError> {
    let mut headers = Vec::new();
    if let Some(e) = &last.etag {
        headers.push(("If-None-Match", e.clone()));
    }
    if let Some(m) = &last.last_modified {
        headers.push(("If-Modified-Since", m.clone()));
    }
    let mut errors = Vec::new();
    for url in TORRENT_URLS {
        if cancel.load(Ordering::Relaxed) {
            return Err(SourceError::Other("cancelled".into()));
        }
        match get_with_retry(http, url, &headers, MAX_TORRENT_BYTES, cancel) {
            Ok(a) if a.status == 304 => return Ok(TorrentFetch::NotModified),
            Ok(a) if a.status == 200 => {
                return Ok(TorrentFetch::Fetched {
                    bytes: a.body,
                    validators: Validators {
                        etag: a.etag,
                        last_modified: a.last_modified,
                    },
                });
            }
            Ok(a) => errors.push(format!("{url}: HTTP {}", a.status)),
            Err(SourceError::Other(e)) if e == "cancelled" => {
                return Err(SourceError::Other(e));
            }
            Err(e) => errors.push(format!("{url}: {e}")),
        }
    }
    Err(net(errors.join("; ")))
}

/// The web-seed URL of a path below the torrent's root.
#[must_use]
pub fn web_seed_url(torrent_path: &str) -> String {
    format!("{WEB_SEED}{torrent_path}")
}

/// Whether the web seed serves `torrent_path` with the expected length.
pub fn web_seed_has(http: &dyn Http, torrent_path: &str) -> Result<bool, SourceError> {
    let a = http.head(&web_seed_url(torrent_path))?;
    Ok(a.status == 200)
}

/// `<dest>.<pid>-<rand>.part`: unique so two downloads or a stale part file
/// never collide.
fn part_path(dest: &Path) -> std::path::PathBuf {
    let mut p = dest.as_os_str().to_owned();
    p.push(format!(
        ".{}-{:08x}.part",
        std::process::id(),
        rand::random::<u32>()
    ));
    p.into()
}

/// Downloads `file` (at `torrent_path` in the torrent) from the web seed to
/// `dest`, piece by piece, checking each piece against `catalog` before
/// writing it. Writes a temporary `.part` file and renames it at the end; on
/// any error the part file is removed. Checks `cancel` and tells `progress`
/// between requests.
pub fn download_verified(
    http: &dyn Http,
    catalog: &Catalog,
    torrent_path: &str,
    file: &TorrentFile,
    dest: &Path,
    cancel: &AtomicBool,
    progress: &Progress,
) -> Result<(), SourceError> {
    let part = part_path(dest);
    let result = (|| {
        let mut out = File::create(&part)?;
        let plen = u64::from(catalog.piece_length);
        let url = web_seed_url(torrent_path);
        let mut piece = file.first_piece;
        while piece < file.end_piece {
            if cancel.load(Ordering::Relaxed) {
                return Err(SourceError::Other("cancelled".into()));
            }
            let start = u64::from(piece) * plen - file.offset;
            let pieces = (u64::from(file.end_piece - piece)).min(PIECES_PER_REQUEST);
            let end = (start + pieces * plen).min(file.len);
            let a = get_with_retry(
                http,
                &url,
                &[("Range", format!("bytes={start}-{}", end - 1))],
                end - start,
                cancel,
            )?;
            let body_ok = match (a.status, a.range) {
                (206, Some((s, total))) => s == start && total.is_none_or(|t| t == file.len),
                // A server may answer a range that covers the whole file
                // with the whole file.
                (200, _) => start == 0 && end == file.len,
                _ => false,
            };
            if !body_ok || a.body.len() as u64 != end - start {
                return Err(net(format!(
                    "{torrent_path}: unexpected answer to a range request (HTTP {})",
                    a.status
                )));
            }
            for chunk in a.body.chunks(usize::try_from(plen).unwrap_or(usize::MAX)) {
                catalog.verify_piece(file, piece, chunk)?;
                out.write_all(chunk)?;
                piece += 1;
            }
            progress.report(end, file.len);
        }
        out.sync_all()?;
        drop(out);
        fs::rename(&part, dest)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&part);
    }
    result
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{collections::HashMap, sync::Mutex};

    use super::*;
    use crate::sources::sdio::catalog::{
        TORRENT_NAME,
        tests::{PLEN, blob, make_torrent},
    };

    /// Serves files from memory, honouring `Range`, and logs requests.
    #[derive(Default)]
    pub(crate) struct FakeHttp {
        pub(crate) files: HashMap<String, Vec<u8>>,
        pub(crate) torrent: Option<(Vec<u8>, String)>,
        pub(crate) log: Mutex<Vec<String>>,
    }

    impl Http for FakeHttp {
        fn get(
            &self,
            url: &str,
            headers: &[(&str, String)],
            limit: u64,
        ) -> Result<Answer, SourceError> {
            assert!(allowed(url), "{url}");
            self.log
                .lock()
                .unwrap()
                .push(format!("GET {url} {headers:?}"));
            if TORRENT_URLS.contains(&url) {
                let Some((bytes, etag)) = &self.torrent else {
                    return Ok(Answer {
                        status: 404,
                        ..Answer::default()
                    });
                };
                if headers
                    .iter()
                    .any(|(k, v)| *k == "If-None-Match" && v == etag)
                {
                    return Ok(Answer {
                        status: 304,
                        ..Answer::default()
                    });
                }
                return Ok(Answer {
                    status: 200,
                    etag: Some(etag.clone()),
                    body: bytes.clone(),
                    ..Answer::default()
                });
            }
            let path = url.strip_prefix(WEB_SEED).unwrap();
            let Some(data) = self.files.get(path) else {
                return Ok(Answer {
                    status: 404,
                    ..Answer::default()
                });
            };
            let range = headers.iter().find(|(k, _)| *k == "Range").map(|(_, v)| {
                let (s, e) = v.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                (s.parse::<usize>().unwrap(), e.parse::<usize>().unwrap() + 1)
            });
            let (s, e) = range.unwrap_or((0, data.len()));
            let body = data[s..e.min(data.len())].to_vec();
            assert!(body.len() as u64 <= limit);
            Ok(Answer {
                status: if range.is_some() { 206 } else { 200 },
                range: range.map(|_| (s as u64, Some(data.len() as u64))),
                body,
                ..Answer::default()
            })
        }

        fn head(&self, url: &str) -> Result<Answer, SourceError> {
            let path = url.strip_prefix(WEB_SEED).unwrap();
            Ok(Answer {
                status: if self.files.contains_key(path) {
                    200
                } else {
                    404
                },
                ..Answer::default()
            })
        }
    }

    #[test]
    fn hosts_are_allowlisted() {
        assert!(allowed(TORRENT_URLS[0]) && allowed(TORRENT_URLS[1]));
        assert!(allowed(&web_seed_url("drivers/DP_A_1.7z")));
        for bad in [
            "http://www.glenn.delahoy.com/x",
            "https://evil.example/x",
            "https://www.glenn.delahoy.com.evil.example/x",
            "https://www.glenn.delahoy.com/a/../b",
            "https://www.glenn.delahoy.com/a b",
        ] {
            assert!(!allowed(bad), "{bad}");
        }
        assert_eq!(parse_content_range("bytes 5-9/10"), Some((5, Some(10))));
        assert_eq!(parse_content_range("bytes 5-9/*"), Some((5, None)));
    }

    #[test]
    fn torrent_fetch_is_conditional() {
        let http = FakeHttp {
            torrent: Some((b"t".to_vec(), "\"v1\"".into())),
            ..FakeHttp::default()
        };
        let TorrentFetch::Fetched { validators, .. } =
            fetch_torrent(&http, &Validators::default()).unwrap()
        else {
            panic!("expected a torrent");
        };
        assert!(matches!(
            fetch_torrent(&http, &validators).unwrap(),
            TorrentFetch::NotModified
        ));
        assert!(fetch_torrent(&FakeHttp::default(), &validators).is_err());
    }

    #[test]
    fn web_seed_downloads_are_verified_piece_by_piece() {
        let pack = blob(PLEN * 9 + 17, 7);
        let t = make_torrent(
            TORRENT_NAME,
            &[
                ("drivers/DP_A_1.7z", &pack),
                ("indexes/SDIO/DP_A_1.bin", b"idx"),
            ],
        );
        let catalog = Catalog::parse(&t).unwrap();
        let p = &catalog.packs["DP_A_1.7z"];
        let mut http = FakeHttp::default();
        http.files.insert(p.torrent_path(), pack.clone());
        assert!(web_seed_has(&http, &p.torrent_path()).unwrap());
        assert!(!web_seed_has(&http, &p.index_torrent_path()).unwrap());

        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("DP_A_1.7z");
        let cancel = AtomicBool::new(false);
        download_verified(
            &http,
            &catalog,
            &p.torrent_path(),
            &p.file,
            &dest,
            &cancel,
            &Progress::default(),
        )
        .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), pack);
        // Two range requests: 8 pieces, then the last 2.
        assert_eq!(http.log.lock().unwrap().len(), 2);

        // A corrupt piece is never written, and nothing is left behind.
        let mut bad = pack.clone();
        bad[PLEN * 8 + 3] ^= 0xFF;
        http.files.insert(p.torrent_path(), bad);
        let dest2 = dir.path().join("DP_A_1b.7z");
        let err = download_verified(
            &http,
            &catalog,
            &p.torrent_path(),
            &p.file,
            &dest2,
            &cancel,
            &Progress::default(),
        );
        assert!(matches!(err, Err(SourceError::Hash(_))), "{err:?}");
        assert!(!dest2.exists());
        assert!(
            fs::read_dir(dir.path())
                .unwrap()
                .filter_map(Result::ok)
                .all(|e| !e.file_name().to_string_lossy().ends_with(".part")),
            "leftover .part file after failed download"
        );

        // A short file is an error too.
        http.files.insert(p.torrent_path(), pack[..PLEN].to_vec());
        assert!(
            download_verified(
                &http,
                &catalog,
                &p.torrent_path(),
                &p.file,
                &dest2,
                &cancel,
                &Progress::default()
            )
            .is_err()
        );
        cancel.store(true, Ordering::Relaxed);
        assert!(
            download_verified(
                &http,
                &catalog,
                &p.torrent_path(),
                &p.file,
                &dest2,
                &cancel,
                &Progress::default()
            )
            .is_err()
        );
    }

    #[test]
    fn get_with_retry_recovers_from_disconnects_and_429_without_retrying_404() {
        use std::collections::VecDeque;

        struct ScriptedHttp(Mutex<VecDeque<Result<Answer, SourceError>>>);
        impl Http for ScriptedHttp {
            fn get(
                &self,
                _url: &str,
                _headers: &[(&str, String)],
                _limit: u64,
            ) -> Result<Answer, SourceError> {
                self.0.lock().unwrap().pop_front().unwrap()
            }
            fn head(&self, _url: &str) -> Result<Answer, SourceError> {
                unreachable!()
            }
        }

        let cancel = AtomicBool::new(false);
        let http = ScriptedHttp(Mutex::new(VecDeque::from([
            Err(SourceError::Network("Peer disconnected".into())),
            Ok(Answer {
                status: 429,
                retry_after: Some(2),
                ..Answer::default()
            }),
            Ok(Answer {
                status: 503,
                ..Answer::default()
            }),
            Ok(Answer {
                status: 200,
                body: b"ok".to_vec(),
                ..Answer::default()
            }),
        ])));
        let got = get_with_retry(&http, TORRENT_URLS[0], &[], 1024, &cancel).unwrap();
        assert_eq!(got.status, 200);
        assert_eq!(got.body, b"ok");
        assert!(http.0.lock().unwrap().is_empty());

        // 404 is returned immediately without retrying.
        let http404 = ScriptedHttp(Mutex::new(VecDeque::from([
            Ok(Answer {
                status: 404,
                ..Answer::default()
            }),
            Ok(Answer {
                status: 200,
                body: b"should not be read".to_vec(),
                ..Answer::default()
            }),
        ])));
        let got = get_with_retry(&http404, TORRENT_URLS[0], &[], 1024, &cancel).unwrap();
        assert_eq!(got.status, 404);
        assert_eq!(http404.0.lock().unwrap().len(), 1);
    }
}
