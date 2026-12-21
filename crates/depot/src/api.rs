//! The HTTP API (`detent_depot_proto`'s table) and the status page.
//!
//! **PCs** authenticate every request but `POST /v1/pair` with
//! `Authorization: Bearer <token>`. Errors are [`ApiError`] JSON.
//!
//! **The status page** (`GET /`, and `POST /pair`, which makes a pairing
//! code) is for the person who runs the depot. It is served only on the
//! depot's own listener, which binds the Tailscale or loopback address
//! (see [`crate::net`]), and it needs the **admin token**: a random token
//! made at first start and kept in `<data>/admin-token` (mode 0600). Open
//! `/?admin=<token>` once (`detent-depot status` prints that link): the
//! depot sets it as an `HttpOnly`, `SameSite=Strict` cookie and redirects
//! to `/`, so the token leaves the address bar. `POST /pair` also requires
//! a same-origin request (the `Origin` header, when sent, must match
//! `Host`), so another site cannot make codes through the browser. PC
//! tokens never open the page and the admin token never works as a PC
//! token.

use std::{io::Write as _, path::Path, sync::Arc};

use axum::{
    Json, Router,
    body::Body,
    extract::{
        DefaultBodyLimit, FromRequestParts, Path as UrlPath, Query, Request, State,
        rejection::JsonRejection,
    },
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use detent_depot_proto::{
    ApiError, DepotStatus, Inventory, InventoryAck, MatchResponse, Offer, PairRequest,
    PairResponse, UpdatesResponse,
};
use serde::Deserialize;
use tower::ServiceExt as _;
use tower_http::services::ServeFile;

use crate::{
    depot::{Depot, DepotError},
    page::{self, ShownCode},
};

/// The admin token's file in the data folder.
pub const ADMIN_TOKEN_FILE: &str = "admin-token";
/// The admin cookie's name.
pub const ADMIN_COOKIE: &str = "detent_depot_admin";
/// Largest inventory body.
pub const MAX_INVENTORY_BODY: usize = 8 * 1024 * 1024;

/// Reads `<data>/admin-token`, making it (mode 0600) if it does not exist.
/// Returns the token and whether it was just made.
pub fn load_or_create_admin_token(data_dir: &Path) -> std::io::Result<(String, bool)> {
    let path = data_dir.join(ADMIN_TOKEN_FILE);
    match std::fs::read_to_string(&path) {
        Ok(s) if is_token(s.trim()) => return Ok((s.trim().to_owned(), false)),
        Ok(_) => {
            return Err(std::io::Error::other(format!(
                "{} is not a valid admin token; delete it to make a new one",
                path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let token = hex::encode(rand::random::<[u8; 32]>());
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path)?;
    writeln!(f, "{token}")?;
    f.sync_all()?;
    Ok((token, true))
}

fn is_token(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Equality in time independent of where the strings differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// Shared state of the HTTP handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    /// The depot.
    pub depot: Depot,
    /// The admin token.
    pub admin_token: Arc<String>,
    /// The URL PCs reach the depot at (for pairing links).
    pub base_url: Arc<String>,
}

/// An error reply.
#[derive(Debug)]
pub struct ApiFail(StatusCode, ApiError);

impl ApiFail {
    fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self(
            status,
            ApiError {
                code: code.into(),
                message: message.into(),
            },
        )
    }
}

impl From<DepotError> for ApiFail {
    fn from(e: DepotError) -> Self {
        match e {
            DepotError::BadRequest(m) => Self::new(StatusCode::BAD_REQUEST, "bad_request", m),
            DepotError::Unauthorized(m) => Self::new(StatusCode::UNAUTHORIZED, "bad_token", m),
            DepotError::NotFound(m) => Self::new(StatusCode::NOT_FOUND, "not_found", m),
            DepotError::TooMany(m) => Self::new(StatusCode::TOO_MANY_REQUESTS, "too_many", m),
            DepotError::Internal(m) => Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", m),
        }
    }
}

impl From<JsonRejection> for ApiFail {
    fn from(e: JsonRejection) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", e.body_text())
    }
}

impl IntoResponse for ApiFail {
    fn into_response(self) -> Response {
        let mut r = (self.0, Json(self.1)).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            r.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        r
    }
}

type ApiResult<T> = Result<T, ApiFail>;

/// The authenticated PC (its subscriber id).
#[derive(Debug)]
pub struct Subscriber(pub String);

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
}

impl FromRequestParts<AppState> for Subscriber {
    type Rejection = ApiFail;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiFail> {
        let token = bearer(&parts.headers).ok_or_else(|| {
            ApiFail::new(
                StatusCode::UNAUTHORIZED,
                "bad_token",
                "missing bearer token",
            )
        })?;
        Ok(Self(state.depot.authenticate(token).await?))
    }
}

/// The routes.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/pair", post(pair))
        .route(
            "/v1/inventory",
            post(inventory).layer(DefaultBodyLimit::max(MAX_INVENTORY_BODY)),
        )
        .route(
            "/v1/match",
            post(match_).layer(DefaultBodyLimit::max(MAX_INVENTORY_BODY)),
        )
        .route("/v1/updates", get(updates))
        .route("/v1/offers/{offer_id}", get(offer))
        .route("/v1/bundles/{sha256}", get(bundle))
        .route("/v1/status", get(status))
        .route("/v1/device", delete(unsubscribe))
        .route("/", get(index))
        .route("/pair", post(admin_pair))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}

async fn pair(
    State(st): State<AppState>,
    body: Result<Json<PairRequest>, JsonRejection>,
) -> ApiResult<Json<PairResponse>> {
    Ok(Json(st.depot.pair(body?.0).await?))
}

async fn inventory(
    State(st): State<AppState>,
    Subscriber(id): Subscriber,
    body: Result<Json<Inventory>, JsonRejection>,
) -> ApiResult<Json<InventoryAck>> {
    Ok(Json(st.depot.post_inventory(&id, body?.0).await?))
}

async fn match_(
    State(st): State<AppState>,
    Subscriber(_): Subscriber,
    body: Result<Json<Inventory>, JsonRejection>,
) -> ApiResult<Json<MatchResponse>> {
    Ok(Json(st.depot.match_inventory(body?.0).await?))
}

#[derive(Debug, Deserialize)]
struct UpdatesQuery {
    after: Option<u64>,
    wait: Option<u32>,
}

async fn updates(
    State(st): State<AppState>,
    Subscriber(id): Subscriber,
    q: Result<Query<UpdatesQuery>, axum::extract::rejection::QueryRejection>,
) -> ApiResult<Json<UpdatesResponse>> {
    let q = q
        .map_err(|e| ApiFail::new(StatusCode::BAD_REQUEST, "bad_request", e.body_text()))?
        .0;
    Ok(Json(
        st.depot
            .updates(&id, q.after.unwrap_or(0), q.wait.unwrap_or(0))
            .await?,
    ))
}

async fn offer(
    State(st): State<AppState>,
    Subscriber(id): Subscriber,
    UrlPath(offer_id): UrlPath<String>,
) -> ApiResult<Json<Offer>> {
    Ok(Json(st.depot.offer(&id, &offer_id).await?))
}

async fn bundle(
    State(st): State<AppState>,
    Subscriber(_): Subscriber,
    UrlPath(sha): UrlPath<String>,
    req: Request,
) -> ApiResult<Response> {
    let path = st.depot.bundle_file(&sha).await?;
    // ServeFile streams the file and answers Range requests.
    let mut r = match ServeFile::new(path).oneshot(req).await {
        Ok(r) => r.map(Body::new),
        Err(never) => match never {},
    };
    if r.status() == StatusCode::NOT_FOUND {
        return Err(ApiFail::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such bundle",
        ));
    }
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=31536000, immutable"),
    );
    Ok(r)
}

async fn status(
    State(st): State<AppState>,
    Subscriber(_): Subscriber,
) -> ApiResult<Json<DepotStatus>> {
    Ok(Json(st.depot.status().await?))
}

async fn unsubscribe(
    State(st): State<AppState>,
    Subscriber(id): Subscriber,
) -> ApiResult<StatusCode> {
    st.depot.remove_subscriber(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- status page ----------------------------------------------------------

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim().to_owned())
}

fn is_admin(headers: &HeaderMap, st: &AppState) -> bool {
    cookie(headers, ADMIN_COOKIE)
        .as_deref()
        .or_else(|| bearer(headers))
        .is_some_and(|t| same(t, &st.admin_token))
}

/// When the browser says where a request comes from, it must be this site.
fn same_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .is_some_and(|o| o.eq_ignore_ascii_case(host))
}

fn html(status: StatusCode, body: String) -> Response {
    let mut r = (status, Html(body)).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:; \
             form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}

#[derive(Debug, Deserialize)]
struct IndexQuery {
    admin: Option<String>,
}

async fn index(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<IndexQuery>,
) -> Response {
    if let Some(t) = q.admin {
        if !same(t.trim(), &st.admin_token) {
            return html(StatusCode::UNAUTHORIZED, page::locked());
        }
        let mut r = Redirect::to("/").into_response();
        let c = format!(
            "{ADMIN_COOKIE}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000",
            st.admin_token
        );
        if let Ok(v) = HeaderValue::from_str(&c) {
            r.headers_mut().insert(header::SET_COOKIE, v);
        }
        r.headers_mut().insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        return r;
    }
    if !is_admin(&headers, &st) {
        return html(StatusCode::UNAUTHORIZED, page::locked());
    }
    match st.depot.page_status().await {
        Ok(s) => html(StatusCode::OK, page::render(&s, None)),
        Err(e) => ApiFail::from(e).into_response(),
    }
}

async fn admin_pair(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_admin(&headers, &st) || !same_origin(&headers) {
        return html(StatusCode::UNAUTHORIZED, page::locked());
    }
    let shown = match st.depot.create_pair_code().await {
        Ok(code) => ShownCode {
            link: page::pair_link(&st.base_url, &code.code),
            code,
        },
        Err(e) => return ApiFail::from(e).into_response(),
    };
    match st.depot.page_status().await {
        Ok(s) => html(StatusCode::OK, page::render(&s, Some(&shown))),
        Err(e) => ApiFail::from(e).into_response(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::testing::{FakeUpstream, inventory, test_depot};
    use detent_depot_proto::{Payload, UpstreamKind};
    use sha2::Digest;

    struct Server {
        base: String,
        admin: String,
        _dir: tempfile::TempDir,
        fake: FakeUpstream,
    }

    async fn server() -> Server {
        let fake = FakeUpstream::new();
        let (depot, dir) = test_depot(fake.clone()).await;
        depot.refresh_upstream(UpstreamKind::Sdio).await.unwrap();
        depot.start();
        let (admin, created) = load_or_create_admin_token(&depot.config().data_dir).unwrap();
        assert!(created);
        assert_eq!(
            load_or_create_admin_token(&depot.config().data_dir).unwrap(),
            (admin.clone(), false)
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = AppState {
            depot,
            admin_token: Arc::new(admin.clone()),
            base_url: Arc::new(base.clone()),
        };
        tokio::spawn(async move { axum::serve(listener, router(state)).await });
        Server {
            base,
            admin,
            _dir: dir,
            fake,
        }
    }

    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .into()
    }

    /// Runs blocking HTTP calls off the runtime.
    async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        tokio::task::spawn_blocking(f).await.unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn end_to_end_pair_inventory_updates_download() {
        let s = server().await;
        let (base, admin) = (s.base.clone(), s.admin.clone());
        // The admin makes a pairing code through the page.
        let page = blocking({
            let (base, admin) = (base.clone(), admin.clone());
            move || {
                let a = agent();
                let r = a.get(format!("{base}/?admin={admin}")).call().unwrap();
                assert_eq!(r.status(), 303);
                let cookie = r.headers()["set-cookie"].to_str().unwrap().to_owned();
                assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
                let c = cookie.split(';').next().unwrap().to_owned();
                // Cross-site POSTs are refused.
                let r = a
                    .post(format!("{base}/pair"))
                    .header("Cookie", &c)
                    .header("Origin", "http://evil.example")
                    .send_empty()
                    .unwrap();
                assert_eq!(r.status(), 401);
                let mut r = a
                    .post(format!("{base}/pair"))
                    .header("Cookie", &c)
                    .send_empty()
                    .unwrap();
                assert_eq!(r.status(), 200);
                r.body_mut().read_to_string().unwrap()
            }
        })
        .await;
        let code = page
            .split("<div class=code>")
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap()
            .to_owned();
        assert!(page.contains("detent://pair?url="));

        let fetched = s.fake.clone();
        let base2 = base.clone();
        let (token, sha) = blocking(move || {
            let a = agent();
            let mut r = a
                .post(format!("{base2}/v1/pair"))
                .send_json(PairRequest {
                    code,
                    device_name: "Desktop".into(),
                    client_version: "0.1.0".into(),
                })
                .unwrap();
            assert_eq!(r.status(), 200);
            let p: PairResponse = r.body_mut().read_json().unwrap();
            let auth = format!("Bearer {}", p.token);
            let mut r = a
                .post(format!("{base2}/v1/inventory"))
                .header("Authorization", &auth)
                .send_json(inventory())
                .unwrap();
            assert_eq!(r.status(), 200);
            let ack: InventoryAck = r.body_mut().read_json().unwrap();
            assert_eq!(ack.pending, 1);
            // Long poll until the bundle is ready.
            let mut r = a
                .get(format!("{base2}/v1/updates?after=0&wait=30"))
                .header("Authorization", &auth)
                .call()
                .unwrap();
            assert_eq!(r.status(), 200);
            let u: UpdatesResponse = r.body_mut().read_json().unwrap();
            assert_eq!(u.generation, 1);
            assert_eq!(u.new_since, ["sdio:wifi-2"]);
            let Payload::Ready { sha256, size_bytes } = u.ready[0].payload.clone() else {
                panic!("not ready");
            };
            // Whole download, then a range.
            let mut r = a
                .get(format!("{base2}/v1/bundles/{sha256}"))
                .header("Authorization", &auth)
                .call()
                .unwrap();
            assert_eq!(r.status(), 200);
            assert_eq!(r.headers()["content-type"], "application/zip");
            let body = r.body_mut().read_to_vec().unwrap();
            assert_eq!(body.len() as u64, size_bytes);
            assert_eq!(hex::encode(sha2::Sha256::digest(&body)), sha256);
            let mut r = a
                .get(format!("{base2}/v1/bundles/{sha256}"))
                .header("Authorization", &auth)
                .header("Range", "bytes=10-19")
                .call()
                .unwrap();
            assert_eq!(r.status(), 206);
            assert_eq!(r.body_mut().read_to_vec().unwrap(), body[10..20]);
            // The offer re-resolves.
            let mut r = a
                .get(format!("{base2}/v1/offers/sdio%3Awifi-2"))
                .header("Authorization", &auth)
                .call()
                .unwrap();
            assert_eq!(r.status(), 200);
            let o: Offer = r.body_mut().read_json().unwrap();
            assert_eq!(o.offer_id, "sdio:wifi-2");
            (p.token, sha256)
        })
        .await;
        fetched.wait_fetches(1).await;

        // Auth: no token, a wrong token, the admin token: all refused.
        let base3 = base.clone();
        blocking(move || {
            let a = agent();
            for auth in [None, Some("0".repeat(64)), Some(admin.clone())] {
                let mut req = a.get(format!("{base3}/v1/bundles/{sha}"));
                if let Some(t) = &auth {
                    req = req.header("Authorization", format!("Bearer {t}"));
                }
                let mut r = req.call().unwrap();
                assert_eq!(r.status(), 401, "{auth:?}");
                let e: ApiError = r.body_mut().read_json().unwrap();
                assert_eq!(e.code, "bad_token");
            }
            // The page without the admin cookie is locked; a PC token does not open it.
            let r = a
                .get(format!("{base3}/"))
                .header("Authorization", format!("Bearer {token}"))
                .call()
                .unwrap();
            assert_eq!(r.status(), 401);
            let r = a
                .get(format!("{base3}/"))
                .header("Cookie", format!("{ADMIN_COOKIE}={admin}"))
                .call()
                .unwrap();
            assert_eq!(r.status(), 200);
            // Bad JSON is a 400 with an ApiError.
            let mut r = a
                .post(format!("{base3}/v1/inventory"))
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .send("{\"devices\":")
                .unwrap();
            assert_eq!(r.status(), 400);
            assert_eq!(
                r.body_mut().read_json::<ApiError>().unwrap().code,
                "bad_request"
            );
            // Unsubscribing revokes the token.
            let r = a
                .delete(format!("{base3}/v1/device"))
                .header("Authorization", format!("Bearer {token}"))
                .call()
                .unwrap();
            assert_eq!(r.status(), 204);
            let r = a
                .get(format!("{base3}/v1/status"))
                .header("Authorization", format!("Bearer {token}"))
                .call()
                .unwrap();
            assert_eq!(r.status(), 401);
        })
        .await;
    }

    #[test]
    fn cookies_and_origins() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; detent_depot_admin=xyz"),
        );
        assert_eq!(cookie(&h, ADMIN_COOKIE).as_deref(), Some("xyz"));
        h.insert(header::HOST, HeaderValue::from_static("100.64.0.1:8740"));
        assert!(same_origin(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://100.64.0.1:8740"),
        );
        assert!(same_origin(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://100.64.0.1:8740.evil"),
        );
        assert!(!same_origin(&h));
        assert!(same("abc", "abc") && !same("abc", "abd") && !same("abc", "ab"));
    }
}
