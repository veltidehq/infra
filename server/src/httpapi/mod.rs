//! The HTTP routes: health, readiness, the API and the web interface.

mod connections;
mod list_of_machines;
mod operations;
mod refused;

use std::path::Path;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, HeaderName, ORIGIN, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{self, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use riverqueue::Client;
use serde_json::{Value, json};
use sqlx::{ConnectOptions, PgPool};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_util::task::TaskTracker;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::{SetResponseHeader, SetResponseHeaderLayer};

use crate::access::{self, Session};
use crate::actions;
use crate::findings;
use crate::history::{self, Person, Reason, Refusal};
use crate::inventory;
use crate::machines;
use crate::vulndata::{self, VulnerabilityData};
pub use connections::Connections;
use operations::{OPERATIONS, Operation, close};
use refused::record_refusals;

// Together well below 3 s, the longest time that a readiness request may take.
const READY_LIMIT: Duration = Duration::from_secs(1);
const CAUSE_LIMIT: Duration = Duration::from_millis(500);

const BODY_LIMIT: usize = 16 * 1024;

/// On each answer. The page itself has a stricter policy, which cannot say who may put it in a frame.
const PROTECTION: [(HeaderName, &str); 3] = [
    (CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
    (X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (REFERRER_POLICY, "same-origin"),
];

#[derive(Debug)]
enum Error {
    NoDatabase,
    NoLock,
    WrongOrigin,
    NotFound,
    MethodNotAllowed,
    /// No session, or no answer about it.
    Session(access::Error),
    Forbidden(Person),
    SignInTooOld(Person),
}

impl From<access::Error> for Error {
    fn from(error: access::Error) -> Self {
        Self::Session(error)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let person = match &self {
            Self::Forbidden(person) | Self::SignInTooOld(person) => Some(*person),
            _ => None,
        };
        let (status, code, message) = match self {
            Self::NoDatabase => (
                StatusCode::SERVICE_UNAVAILABLE,
                "not_ready",
                "The database does not answer.",
            ),
            Self::NoLock => (
                StatusCode::SERVICE_UNAVAILABLE,
                "not_ready",
                "This Server does not have the database lock.",
            ),
            Self::WrongOrigin => (
                StatusCode::FORBIDDEN,
                "wrong_origin",
                "This request does not come from the address in INFRA_URL.",
            ),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "not_found",
                "This address does not exist.",
            ),
            Self::MethodNotAllowed => (
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "This address does not permit this method.",
            ),
            Self::Session(error) => return error.into_response(),
            Self::Forbidden(_) => (
                StatusCode::FORBIDDEN,
                "forbidden",
                "Your Roles do not permit this.",
            ),
            Self::SignInTooOld(_) => (
                StatusCode::FORBIDDEN,
                "sign_in_too_old",
                "This needs a sign-in from the last 15 minutes.",
            ),
        };
        let body = json!({"error": {"code": code, "message": message, "details": {}}});
        let mut response = (status, Json(body)).into_response();
        response.extensions_mut().insert(Reason {
            code,
            is_counted_attempt: false,
        });
        if let Some(person) = person {
            response.extensions_mut().insert(person);
        }
        response
    }
}

pub struct Addresses {
    /// The `Origin` that a browser sends for a request from a page of Infra.
    pub origin: HeaderValue,
    /// The host and the port in the command that joins a Machine.
    pub of_agents: String,
}

#[derive(Clone)]
struct Database {
    pool: PgPool,
    has_lock: watch::Receiver<bool>,
}

/// `jobs` only starts a job in the transaction of a change.
/// `changes` gets each change that still runs, also when its browser left. Wait for them before the program ends.
pub fn router(
    pool: PgPool,
    has_lock: watch::Receiver<bool>,
    addresses: Addresses,
    web: &Path,
    changes: TaskTracker,
    data: VulnerabilityData,
    jobs: Client,
) -> Router {
    let files = |folder| ServeDir::new(web.join(folder)).append_index_html_on_directories(false);
    let immutable = files("_app/immutable");
    let immutable = SetResponseHeader::overriding(immutable, CACHE_CONTROL, cache_of_asset);
    let page = ServeDir::new(web).fallback(ServeFile::new(web.join("index.html")));
    // The browser asks each time, so that it does not show an old page after an upgrade.
    let no_cache = HeaderValue::from_static("no-cache");
    let page = SetResponseHeader::overriding(page, CACHE_CONTROL, no_cache);

    let session_pool = pool.clone();
    let find_session = move |headers| access::find_session(session_pool.clone(), headers);
    let (history_pool, limit) = (pool.clone(), history::Limit::default());
    let record_refusal =
        move |refusal| history::record_refusal(history_pool.clone(), limit.clone(), refusal);
    let api = api(
        access::api_routes()
            .merge(history::api_routes())
            .merge(machines::api_routes(addresses.of_agents))
            .merge(list_of_machines::api_routes())
            .merge(inventory::api_routes())
            .merge(findings::api_routes())
            .merge(actions::api_routes(jobs))
            .merge(vulndata::api_routes(data)),
        &OPERATIONS,
        find_session,
        record_refusal,
        pool.clone(),
        addresses.origin,
        changes,
    );
    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        // A page from before an upgrade asks for old assets: it needs a 404, not HTML in place of a script.
        .nest_service("/_app", files("_app"))
        .nest_service("/_app/immutable", immutable)
        .fallback_service(page)
        .with_state(Database { pool, has_lock })
        .merge(api);
    PROTECTION
        .into_iter()
        .fold(router, |router, (name, value)| {
            let value = HeaderValue::from_static(value);
            router.layer(SetResponseHeaderLayer::overriding(name, value))
        })
}

/// The name of such a file changes with its content. Only a file that exists stays in the cache of the browser.
fn cache_of_asset<B>(answer: &http::Response<B>) -> Option<HeaderValue> {
    let exists = answer.status().is_success() || answer.status() == StatusCode::NOT_MODIFIED;
    Some(HeaderValue::from_static(if exists {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    }))
}

/// All of `/api`, closed to other sites. Each route of `v1` is closed here, so that no caller can forget it.
fn api<F, S, W, E>(
    v1: Router<PgPool>,
    operations: &'static [Operation],
    find_session: F,
    record_refusal: W,
    pool: PgPool,
    origin: HeaderValue,
    changes: TaskTracker,
) -> Router
where
    F: Fn(HeaderMap) -> S + Clone + Send + Sync + 'static,
    S: Future<Output = Result<Session, access::Error>> + Send,
    W: Fn(Refusal) -> E + Clone + Send + Sync + 'static,
    E: Future<Output = ()> + Send,
{
    // NOTE: the 405 comes after `close`, so that it goes around the check for a session.
    let v1 = close(v1, operations, find_session)
        .method_not_allowed_fallback(async || Error::MethodNotAllowed);
    let no_store = HeaderValue::from_static("no-store");
    let api = Router::new()
        .nest("/v1", v1)
        .fallback(async || Error::NotFound)
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(middleware::from_fn_with_state(origin, require_own_origin));
    // Outside each check, so that it sees each refusal.
    let api = record_refusals(api, operations, record_refusal, changes)
        .layer(SetResponseHeaderLayer::overriding(CACHE_CONTROL, no_store))
        .with_state(pool);
    Router::new()
        // `nest` leaves this one path to the web interface.
        .route_service("/api/", api.clone().into_service())
        .nest("/api", api)
}

/// A browser always says from which site a change comes, so a missing `Origin` is refused too.
async fn require_own_origin(
    State(own): State<HeaderValue>,
    request: Request,
    next: Next,
) -> Result<Response, Error> {
    let is_read = [Method::GET, Method::HEAD].contains(request.method());
    let mut origins = request.headers().get_all(ORIGIN).iter();
    let is_own = origins.next().is_some_and(|origin| *origin == own) && origins.next().is_none();
    if is_read || is_own {
        return Ok(next.run(request).await);
    }
    Err(Error::WrongOrigin)
}

async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn readyz(State(database): State<Database>) -> Result<Json<Value>, Error> {
    let answer = timeout(READY_LIMIT, sqlx::query("SELECT 1").execute(&database.pool)).await;
    if let Ok(Ok(_)) = answer {
        // Another Server can work with the database now, so this one must not get requests.
        return if *database.has_lock.borrow() {
            Ok(Json(json!({"status": "ready"})))
        } else {
            Err(Error::NoLock)
        };
    }
    let cause = cause(&database.pool).await;
    tracing::warn!(cause, "the database does not answer");
    Err(Error::NoDatabase)
}

/// Asks with a direct connection, because the pool reports each failed connection as a timeout.
async fn cause(pool: &PgPool) -> String {
    match timeout(CAUSE_LIMIT, pool.connect_options().connect()).await {
        Ok(Ok(_)) => "the connection pool gave no answer, but a new connection works".to_owned(),
        Ok(Err(error)) => error.to_string(),
        Err(_) => "no answer to a new connection".to_owned(),
    }
}

#[cfg(test)]
mod tests;
