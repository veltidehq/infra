//! Who a person is and what this person may do: the local account, its sessions and the permissions.

mod cookies;
mod local_account;
mod password;
mod permissions;
mod sessions;

use std::fmt;
use std::time::Duration;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::http::header::{RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use tokio::time::timeout;

pub use local_account::set_password;
pub use permissions::Permission;
#[cfg(test)]
pub use permissions::Role;
pub use sessions::Session;

/// The name that the sign-in page and the command show. The API does not ask for it.
pub const LOCAL_ACCOUNT: &str = "administrator";

// The web interface waits 5 s for an answer, and a request asks two times.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);
const UNDEFINED_TABLE: &str = "42P01";

#[derive(Debug)]
pub enum Error {
    InvalidRequest,
    SignedOut,
    /// Always the same answer, so that nobody learns what was wrong.
    SignInRefused,
    TooManyAttempts {
        seconds: i64,
    },
    NoTables,
    /// The cause for the log, without data of a person.
    Database(String),
    Random,
    Hashing,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest => formatter.write_str("the request is not readable"),
            Self::SignedOut => formatter.write_str("no valid session"),
            Self::SignInRefused => formatter.write_str("the sign-in is refused"),
            Self::TooManyAttempts { seconds } => {
                write!(formatter, "no attempt is possible for {seconds} s")
            }
            Self::NoTables => formatter
                .write_str("the database has no tables of Infra yet, start the Server first"),
            Self::Database(cause) => write!(formatter, "the database failed: {cause}"),
            Self::Random => formatter.write_str("the system gave no random numbers"),
            Self::Hashing => formatter.write_str("the hash of the password did not end"),
        }
    }
}

impl std::error::Error for Error {}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code, message) = match &self {
            Self::InvalidRequest => (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Infra cannot read this request.",
            ),
            Self::SignedOut => (
                StatusCode::UNAUTHORIZED,
                "signed_out",
                "Sign in to use Infra.",
            ),
            Self::SignInRefused => (
                StatusCode::UNAUTHORIZED,
                "sign_in_refused",
                "Infra did not accept this sign-in.",
            ),
            Self::TooManyAttempts { .. } => (
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_attempts",
                "There were too many attempts. Wait before the next one.",
            ),
            // No catch-all here, so that a new error cannot answer as a database that is away.
            error @ (Self::NoTables | Self::Database(_) | Self::Random | Self::Hashing) => {
                tracing::warn!(cause = %error, "a request to the API failed");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "not_ready",
                    "The database does not answer.",
                )
            }
        };
        let body = json!({"error": {"code": code, "message": message, "details": {}}});
        let mut response = (status, Json(body)).into_response();
        if let Self::TooManyAttempts { seconds } = self {
            response.headers_mut().insert(RETRY_AFTER, seconds.into());
        }
        response
    }
}

/// Keeps the SQLSTATE and not the text of an error, because that text can have data of a person.
async fn in_time<T>(answer: impl Future<Output = sqlx::Result<T>>) -> Result<T, Error> {
    match timeout(ANSWER_LIMIT, answer).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(sqlx::Error::Database(error))) => {
            let state = error.code().unwrap_or_default();
            if state == UNDEFINED_TABLE {
                return Err(Error::NoTables);
            }
            Err(Error::Database(format!("SQLSTATE {state}")))
        }
        Ok(Err(_)) => Err(Error::Database("the connection failed".to_owned())),
        Err(_) => Err(Error::Database("no answer in time".to_owned())),
    }
}

/// The operations of this module below `/api/v1`. `httpapi` closes each one that its list does not open.
pub fn api_routes() -> Router<PgPool> {
    Router::new()
        .route("/sign-in-methods", get(sign_in_methods))
        .route("/sessions", post(sign_in))
        .route("/sessions/current", get(current_session).delete(sign_out))
}

/// The session of the request, read again from the database each time.
pub async fn find_session(pool: PgPool, headers: HeaderMap) -> Result<Session, Error> {
    let secret = cookies::session_value(&headers).ok_or(Error::SignedOut)?;
    sessions::find(&pool, secret).await?.ok_or(Error::SignedOut)
}

#[derive(Serialize)]
struct SignInMethods {
    local_account: LocalAccount,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum LocalAccount {
    On,
    NoPassword,
}

async fn sign_in_methods(State(pool): State<PgPool>) -> Result<Json<SignInMethods>, Error> {
    let local_account = if local_account::has_password(&pool).await? {
        LocalAccount::On
    } else {
        LocalAccount::NoPassword
    };
    Ok(Json(SignInMethods { local_account }))
}

/// NOTE: an enum, because a struct with this one field also accepts the body `["a-password"]`.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SignIn {
    Password(String),
}

async fn sign_in(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    body: Result<Json<SignIn>, JsonRejection>,
) -> Result<Response, Error> {
    let Json(SignIn::Password(password)) = body.map_err(|_| Error::InvalidRequest)?;
    let session_before = cookies::session_value(&headers);
    let (secret, session) = local_account::sign_in(&pool, password, session_before).await?;
    let cookie = [(SET_COOKIE, cookies::session(&secret))];
    Ok((StatusCode::CREATED, cookie, Json(session)).into_response())
}

async fn current_session(Extension(session): Extension<Session>) -> Json<Session> {
    Json(session)
}

async fn sign_out(
    State(pool): State<PgPool>,
    Extension(session): Extension<Session>,
) -> Result<Response, Error> {
    sessions::end(&pool, &session).await?;
    let cookie = [(SET_COOKIE, cookies::clear_session())];
    Ok((StatusCode::NO_CONTENT, cookie).into_response())
}

/// Each value of each answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let methods = |local_account| json!(SignInMethods { local_account });
    let session = |is_recent| json!(Session::planted(vec![Role::Administrator], is_recent));
    vec![
        ("SignInMethods", methods(LocalAccount::On)),
        ("SignInMethods", methods(LocalAccount::NoPassword)),
        ("Session", session(true)),
        ("Session", session(false)),
    ]
}

#[cfg(test)]
mod tests;
