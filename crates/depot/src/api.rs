//! The HTTP API (`detent_depot_proto`'s table) and the status page.
//!
//! Nothing is anonymous, so a depot can face the internet behind HTTPS
//! without becoming a public mirror:
//!
//! - **PCs** send `Authorization: Bearer <device token>` on every request
//!   but `POST /v1/pair`, bundles included. Errors are [`ApiError`] JSON.
//!   Pairing takes a one-time code (10 minutes); each client address gets
//!   [`PAIR_TRIES`] tries a minute, then a lockout that doubles, and all
//!   clients together get [`crate::depot::PAIR_FAILURES_ALLOWED`] wrong
//!   codes per ten minutes.
//! - **The status page** (`GET /`) and its actions (pair a PC, reindex,
//!   revoke a PC, sign out) need a sign-in with the **admin token**
//!   (`<data>/admin-token`, printed once at first start, shown again or
//!   replaced by `detent-depot admin-token [--rotate]`). Signing in sets an
//!   `HttpOnly`, `SameSite=Strict` session cookie (`Secure` when the
//!   depot's URL is HTTPS) for [`crate::guard::SESSION_SECS`]; rotating the
//!   token ends every session. Sign-in has the same per-address and global
//!   limits as pairing. Every form carries the session's CSRF token, and a
//!   browser's `Origin` must be this site. The token never goes in a URL.
//!
//! Client addresses (for limits and logs) come from the peer, or from a
//! trusted reverse proxy's header ([`crate::guard::Proxies`]). Every
//! request has [`REQUEST_TIMEOUT`] to produce its response (a long-poll
//! waits at most `MAX_WAIT_SECS`); bundle bodies then stream for as long as
//! they take. Bodies are capped ([`MAX_INVENTORY_BODY`], else 64 KiB) and
//! each device may hold [`crate::depot::MAX_POLLS_PER_DEVICE`] long-polls.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router,
    body::Body,
    extract::{
        ConnectInfo, DefaultBodyLimit, Form, FromRequestParts, Path as UrlPath, Query, Request,
        State,
        rejection::{FormRejection, JsonRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use detent_depot_proto::{
    ApiError, DepotStatus, Inventory, InventoryAck, MAX_WAIT_SECS, MatchResponse, Offer,
    PairRequest, PairResponse, UpdatesResponse,
};
use serde::Deserialize;
use tower::ServiceExt as _;
use tower_http::services::ServeFile;

use crate::{
    config::parse_upstream,
    depot::{Depot, DepotError, now},
    guard::{AdminToken, Limiter, Proxies, Session, Sessions, same},
    page::{self, ShownCode},
};

/// The session cookie's name.
pub const SESSION_COOKIE: &str = "detent_depot_session";
/// Largest inventory body.
pub const MAX_INVENTORY_BODY: usize = 8 * 1024 * 1024;
/// Pairing tries (and wrong admin tokens) per client address per minute.
pub const PAIR_TRIES: u32 = 5;
/// Time a request has to produce its response.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(MAX_WAIT_SECS as u64 + 30);

/// The status page's sign-in state.
#[derive(Debug)]
pub struct Admin {
    token: AdminToken,
    sessions: Sessions,
    /// Wrong admin tokens per client address.
    login_ip: Limiter<IpAddr>,
    /// Wrong admin tokens from everyone.
    login_all: Limiter<()>,
    /// Pairing tries per client address.
    pair_ip: Limiter<IpAddr>,
    /// Session cookies are `Secure` (the depot's URL is HTTPS).
    secure: bool,
}

/// Shared state of the HTTP handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    /// The depot.
    pub depot: Depot,
    /// Sign-in state.
    pub admin: Arc<Admin>,
    /// The URL PCs reach the depot at (for pairing links).
    pub base_url: Arc<String>,
    /// Which peers are reverse proxies.
    pub proxies: Arc<Proxies>,
}

impl AppState {
    /// State for `depot`, reached at `base_url`.
    #[must_use]
    pub fn new(depot: Depot, base_url: String, proxies: Proxies) -> Self {
        let token = AdminToken::new(&depot.config().data_dir);
        Self {
            admin: Arc::new(Admin {
                token,
                sessions: Sessions::default(),
                login_ip: Limiter::new(PAIR_TRIES, 60, 60, 3600),
                login_all: Limiter::new(20, 600, 600, 3600),
                pair_ip: Limiter::new(PAIR_TRIES, 60, 60, 3600),
                secure: base_url.starts_with("https://"),
            }),
            depot,
            base_url: Arc::new(base_url),
            proxies: Arc::new(proxies),
        }
    }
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

/// The client's address (see [`Proxies::client`]).
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, std::convert::Infallible> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
        Ok(Self(state.proxies.client(peer, &parts.headers)))
    }
}

/// Serves `state` on `listener` until `shutdown` finishes.
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: AppState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

/// A timeout for every request, and `nosniff` on every response.
async fn every_request(req: Request, next: Next) -> Response {
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(mut r) => {
            r.headers_mut().insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            r
        }
        Err(_) => ApiFail::new(
            StatusCode::REQUEST_TIMEOUT,
            "timeout",
            "the request took too long",
        )
        .into_response(),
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
        // Offer ids may hold `/` (SDIO): clients percent-encode the id as
        // one segment; a raw `/` works too.
        .route("/v1/offers/{*offer_id}", get(offer))
        .route("/v1/bundles/{sha256}", get(bundle))
        .route("/v1/status", get(status))
        .route("/v1/device", delete(unsubscribe))
        .route("/", get(index))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/pair", post(admin_pair))
        .route("/reindex", post(admin_reindex))
        .route("/devices/revoke", post(admin_revoke))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(every_request))
        .with_state(state)
}

async fn pair(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    body: Result<Json<PairRequest>, JsonRejection>,
) -> ApiResult<Json<PairResponse>> {
    let t = now();
    if let Err(wait) = st.admin.pair_ip.check(&ip, t) {
        return Err(ApiFail::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many",
            format!("too many pairing tries; wait {} min", (wait + 59) / 60),
        ));
    }
    st.admin.pair_ip.hit(&ip, t);
    match st.depot.pair(body?.0).await {
        Ok(r) => {
            st.admin.pair_ip.clear(&ip);
            Ok(Json(r))
        }
        Err(e) => {
            tracing::warn!("pairing from {ip} failed: {e}");
            Err(e.into())
        }
    }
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

#[derive(Debug, Default, Deserialize)]
struct OfferQuery {
    device: Option<String>,
    hardware_id: Option<String>,
}

async fn offer(
    State(st): State<AppState>,
    Subscriber(id): Subscriber,
    UrlPath(offer_id): UrlPath<String>,
    q: Result<Query<OfferQuery>, axum::extract::rejection::QueryRejection>,
) -> ApiResult<Json<Offer>> {
    let q = q
        .map_err(|e| ApiFail::new(StatusCode::BAD_REQUEST, "bad_request", e.body_text()))?
        .0;
    Ok(Json(
        st.depot
            .offer_for(
                &id,
                &offer_id,
                q.device.as_deref(),
                q.hardware_id.as_deref(),
            )
            .await?,
    ))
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

/// The signed-in session the request's cookie names: (its id, it).
fn session(headers: &HeaderMap, st: &AppState) -> Option<(String, Session)> {
    let id = cookie(headers, SESSION_COOKIE)?;
    let token = st.admin.token.read().ok()?;
    let s = st.admin.sessions.get(&id, &token, now())?;
    Some((id, s))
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
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    // `no-transform` asks proxies (and CDN features that rewrite HTML, such
    // as script injection) to pass the admin pages through unchanged.
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-transform"),
    );
    // Not `no-referrer`: browsers then send `Origin: null` with the page's own
    // forms, which `same_origin` refuses. Other sites still get no referrer.
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    r
}

fn see_other(to: &'static str) -> Response {
    let mut r = Redirect::to(to).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn session_cookie(st: &AppState, value: &str, max_age: i64) -> HeaderValue {
    let secure = if st.admin.secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("invalid=1"))
}

async fn index(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some((_, s)) = session(&headers, &st) else {
        return html(StatusCode::OK, page::login(None));
    };
    match st.depot.page_status().await {
        Ok(p) => html(StatusCode::OK, page::render(&p, None, &s.csrf)),
        Err(e) => ApiFail::from(e).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct LoginForm {
    token: String,
}

async fn login(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    form: Result<Form<LoginForm>, FormRejection>,
) -> Response {
    if !same_origin(&headers) {
        return html(
            StatusCode::FORBIDDEN,
            page::login(Some("Sign in from this page.")),
        );
    }
    let t = now();
    if let Err(wait) = st
        .admin
        .login_ip
        .check(&ip, t)
        .and(st.admin.login_all.check(&(), t))
    {
        let m = format!(
            "Too many wrong tokens. Try again in {} min.",
            (wait + 59) / 60
        );
        return html(StatusCode::TOO_MANY_REQUESTS, page::login(Some(&m)));
    }
    let Ok(Form(form)) = form else {
        return html(
            StatusCode::BAD_REQUEST,
            page::login(Some("Enter the admin token.")),
        );
    };
    let current = match st.admin.token.read() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("admin token: {e}");
            return html(
                StatusCode::INTERNAL_SERVER_ERROR,
                page::login(Some("The depot cannot read its admin token; see its log.")),
            );
        }
    };
    if !same(&form.token.trim().to_ascii_lowercase(), &current) {
        st.admin.login_ip.hit(&ip, t);
        st.admin.login_all.hit(&(), t);
        tracing::warn!("wrong admin token from {ip}");
        return html(
            StatusCode::UNAUTHORIZED,
            page::login(Some("That is not this depot's admin token.")),
        );
    }
    st.admin.login_ip.clear(&ip);
    let (id, _) = st.admin.sessions.create(&current, t);
    tracing::info!("signed in from {ip}");
    let mut r = see_other("/");
    r.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie(&st, &id, crate::guard::SESSION_SECS),
    );
    r
}

#[derive(Debug, Deserialize)]
struct CsrfForm {
    csrf: String,
}

#[derive(Debug, Deserialize)]
struct ReindexForm {
    csrf: String,
    upstream: String,
}

#[derive(Debug, Deserialize)]
struct RevokeForm {
    csrf: String,
    id: String,
}

/// A signed-in, same-site form post with the session's CSRF token.
fn authorize(
    st: &AppState,
    headers: &HeaderMap,
    csrf: &str,
) -> Result<(String, Session), Response> {
    let forbidden = || html(StatusCode::FORBIDDEN, page::login(Some("Sign in again.")));
    if !same_origin(headers) {
        return Err(forbidden());
    }
    let (id, s) = session(headers, st).ok_or_else(forbidden)?;
    if !same(csrf, &s.csrf) {
        return Err(forbidden());
    }
    Ok((id, s))
}

fn bad_form() -> Response {
    html(
        StatusCode::BAD_REQUEST,
        page::login(Some("That form was incomplete.")),
    )
}

async fn logout(
    State(st): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<CsrfForm>, FormRejection>,
) -> Response {
    let Ok(Form(f)) = form else { return bad_form() };
    let (id, _) = match authorize(&st, &headers, &f.csrf) {
        Ok(x) => x,
        Err(r) => return r,
    };
    st.admin.sessions.remove(&id);
    let mut r = see_other("/");
    r.headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&st, "", 0));
    r
}

async fn admin_pair(
    State(st): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<CsrfForm>, FormRejection>,
) -> Response {
    let Ok(Form(f)) = form else { return bad_form() };
    let (_, s) = match authorize(&st, &headers, &f.csrf) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let shown = match st.depot.create_pair_code().await {
        Ok(code) => ShownCode {
            address: page::typed_address(&st.base_url).to_owned(),
            link: page::pair_link(&st.base_url, &code.code),
            code,
        },
        Err(e) => return ApiFail::from(e).into_response(),
    };
    match st.depot.page_status().await {
        Ok(p) => html(StatusCode::OK, page::render(&p, Some(&shown), &s.csrf)),
        Err(e) => ApiFail::from(e).into_response(),
    }
}

async fn admin_reindex(
    State(st): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<ReindexForm>, FormRejection>,
) -> Response {
    let Ok(Form(f)) = form else { return bad_form() };
    if let Err(r) = authorize(&st, &headers, &f.csrf) {
        return r;
    }
    match parse_upstream(&f.upstream) {
        Some(k) if st.depot.reindex_now(k) => see_other("/"),
        _ => bad_form(),
    }
}

async fn admin_revoke(
    State(st): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<RevokeForm>, FormRejection>,
) -> Response {
    let Ok(Form(f)) = form else { return bad_form() };
    if let Err(r) = authorize(&st, &headers, &f.csrf) {
        return r;
    }
    match st.depot.remove_subscriber(&f.id).await {
        Ok(_) => see_other("/"),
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
        depot: Depot,
        _dir: tempfile::TempDir,
        fake: FakeUpstream,
    }

    async fn server() -> Server {
        server_with(FakeUpstream::new()).await
    }

    async fn server_with(fake: FakeUpstream) -> Server {
        let (depot, dir) = test_depot(fake.clone()).await;
        depot.refresh_upstream(UpstreamKind::Sdio).await.unwrap();
        depot.start();
        let (admin, created) = AdminToken::new(&depot.config().data_dir)
            .load_or_create()
            .unwrap();
        assert!(created);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = AppState::new(depot.clone(), base.clone(), Proxies::default());
        tokio::spawn(serve(listener, state, std::future::pending()));
        Server {
            base,
            admin,
            depot,
            _dir: dir,
            fake,
        }
    }

    /// Signs in: returns the session cookie (`name=value`) and the page's
    /// CSRF token.
    fn sign_in(a: &ureq::Agent, base: &str, token: &str) -> (String, String) {
        let r = a
            .post(format!("{base}/login"))
            .send_form([("token", token)])
            .unwrap();
        assert_eq!(r.status(), 303);
        let set = r.headers()["set-cookie"].to_str().unwrap().to_owned();
        assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict"));
        assert!(!set.contains("Secure"), "http:// depot");
        let c = set.split(';').next().unwrap().to_owned();
        let mut r = a
            .get(format!("{base}/"))
            .header("Cookie", &c)
            .call()
            .unwrap();
        assert_eq!(r.status(), 200);
        let page = r.body_mut().read_to_string().unwrap();
        let csrf = page
            .split("name=csrf value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned();
        (c, csrf)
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

    #[test]
    fn the_sign_in_page_keeps_its_origin_for_its_own_form() {
        // `no-referrer` makes browsers post the form with `Origin: null`,
        // which the CSRF check refuses: nobody could sign in.
        let r = html(StatusCode::OK, page::login(None));
        assert_eq!(r.headers()[header::REFERRER_POLICY], "same-origin");
        let body = page::login(None);
        assert!(body.contains("<meta name=referrer content=same-origin>"));
        assert!(!body.contains("no-referrer"));
    }

    #[test]
    fn the_csrf_check_still_refuses_a_null_or_foreign_origin() {
        let h = |origin: Option<&str>| {
            let mut h = HeaderMap::new();
            h.insert(header::HOST, HeaderValue::from_static("depot.lan:8080"));
            if let Some(o) = origin {
                h.insert(header::ORIGIN, HeaderValue::from_str(o).unwrap());
            }
            h
        };
        assert!(same_origin(&h(None)));
        assert!(same_origin(&h(Some("http://depot.lan:8080"))));
        assert!(same_origin(&h(Some("https://DEPOT.lan:8080"))));
        assert!(!same_origin(&h(Some("null"))));
        assert!(!same_origin(&h(Some("http://evil.example"))));
        assert!(!same_origin(&h(Some("http://depot.lan:8081"))));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn end_to_end_pair_inventory_updates_download() {
        let s = server().await;
        let (base, admin) = (s.base.clone(), s.admin.clone());
        // The admin signs in and makes a pairing code on the page.
        let page = blocking({
            let (base, admin) = (base.clone(), admin.clone());
            move || {
                let a = agent();
                // Signed out: the sign-in page; a token in the URL does nothing.
                let mut r = a.get(format!("{base}/?admin={admin}")).call().unwrap();
                assert_eq!(r.status(), 200);
                assert!(r.headers().get("set-cookie").is_none());
                assert_eq!(r.headers()["x-frame-options"], "DENY");
                assert!(
                    r.body_mut()
                        .read_to_string()
                        .unwrap()
                        .contains("action=/login")
                );
                // A wrong token.
                let r = a
                    .post(format!("{base}/login"))
                    .send_form([("token", "0".repeat(64).as_str())])
                    .unwrap();
                assert_eq!(r.status(), 401);
                let (c, csrf) = sign_in(&a, &base, &admin);
                // Cross-site posts and posts without the CSRF token are refused.
                let r = a
                    .post(format!("{base}/pair"))
                    .header("Cookie", &c)
                    .header("Origin", "http://evil.example")
                    .send_form([("csrf", csrf.as_str())])
                    .unwrap();
                assert_eq!(r.status(), 403);
                let r = a
                    .post(format!("{base}/pair"))
                    .header("Cookie", &c)
                    .send_form([("csrf", "nope")])
                    .unwrap();
                assert_eq!(r.status(), 403);
                let mut r = a
                    .post(format!("{base}/pair"))
                    .header("Cookie", &c)
                    .send_form([("csrf", csrf.as_str())])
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

        // Auth: no token, a wrong token, the admin token: all refused (also
        // for bundles: nothing is served anonymously).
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
            // A PC token does not open the page.
            let mut r = a
                .get(format!("{base3}/"))
                .header("Authorization", format!("Bearer {token}"))
                .call()
                .unwrap();
            assert!(
                r.body_mut()
                    .read_to_string()
                    .unwrap()
                    .contains("action=/login")
            );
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_end_on_sign_out_and_rotation() {
        let s = server().await;
        let (base, admin, dir) = (
            s.base.clone(),
            s.admin.clone(),
            s.depot.config().data_dir.clone(),
        );
        blocking(move || {
            let a = agent();
            let (c, csrf) = sign_in(&a, &base, &admin);
            let r = a
                .post(format!("{base}/logout"))
                .header("Cookie", &c)
                .send_form([("csrf", csrf.as_str())])
                .unwrap();
            assert_eq!(r.status(), 303);
            let mut r = a
                .get(format!("{base}/"))
                .header("Cookie", &c)
                .call()
                .unwrap();
            assert!(
                r.body_mut()
                    .read_to_string()
                    .unwrap()
                    .contains("action=/login")
            );
            let (c, csrf) = sign_in(&a, &base, &admin);
            let new = AdminToken::new(&dir).rotate().unwrap();
            let r = a
                .post(format!("{base}/pair"))
                .header("Cookie", &c)
                .send_form([("csrf", csrf.as_str())])
                .unwrap();
            assert_eq!(r.status(), 403);
            sign_in(&a, &base, &new);
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guessing_locks_out() {
        let s = server().await;
        let base = s.base.clone();
        blocking(move || {
            let a = agent();
            for i in 0..=PAIR_TRIES {
                let r = a
                    .post(format!("{base}/v1/pair"))
                    .send_json(PairRequest {
                        code: "WRONGWRO".into(),
                        device_name: "x".into(),
                        client_version: "1".into(),
                    })
                    .unwrap();
                let want = if i < PAIR_TRIES { 401 } else { 429 };
                assert_eq!(r.status(), want, "try {i}");
            }
            for i in 0..=PAIR_TRIES {
                let r = a
                    .post(format!("{base}/login"))
                    .send_form([("token", "0".repeat(64).as_str())])
                    .unwrap();
                let want = if i < PAIR_TRIES { 401 } else { 429 };
                assert_eq!(r.status(), want, "login {i}");
            }
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn offer_ids_with_slashes() {
        let fake = FakeUpstream::new();
        let mut o = crate::testing::fixture_offer(2, "2026-01-01");
        o.offer_id = "sdio:DP_WLAN_26123/x64/wifi.inf".into();
        fake.set_offers(vec![o]);
        let s = server_with(fake).await;
        let code = s.depot.create_pair_code().await.unwrap().code;
        let base = s.base.clone();
        blocking(move || {
            let a = agent();
            let mut r = a
                .post(format!("{base}/v1/pair"))
                .send_json(PairRequest {
                    code,
                    device_name: "pc".into(),
                    client_version: "1".into(),
                })
                .unwrap();
            let auth = format!(
                "Bearer {}",
                r.body_mut().read_json::<PairResponse>().unwrap().token
            );
            let r = a
                .post(format!("{base}/v1/inventory"))
                .header("Authorization", &auth)
                .send_json(inventory())
                .unwrap();
            assert_eq!(r.status(), 200);
            for path in [
                "sdio%3ADP_WLAN_26123%2Fx64%2Fwifi.inf",
                "sdio:DP_WLAN_26123/x64/wifi.inf",
            ] {
                let mut r = a
                    .get(format!("{base}/v1/offers/{path}"))
                    .header("Authorization", &auth)
                    .call()
                    .unwrap();
                assert_eq!(r.status(), 200, "{path}");
                let o: Offer = r.body_mut().read_json().unwrap();
                assert_eq!(o.offer_id, "sdio:DP_WLAN_26123/x64/wifi.inf");
            }
        })
        .await;
    }

    #[test]
    fn cookies_and_origins() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; detent_depot_session=xyz"),
        );
        assert_eq!(cookie(&h, SESSION_COOKIE).as_deref(), Some("xyz"));
        h.insert(header::HOST, HeaderValue::from_static("depot.example"));
        assert!(same_origin(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://depot.example"),
        );
        assert!(same_origin(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://depot.example.evil"),
        );
        assert!(!same_origin(&h));
        assert!(same("abc", "abc") && !same("abc", "abd") && !same("abc", "ab"));
    }
}
