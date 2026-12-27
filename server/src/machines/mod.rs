//! The Machines: the identity of the Server that each Agent trusts, the proofs to join, the join itself and the list.

mod certificates;
mod identity;
mod join;
mod list;
mod proofs;

use std::fmt;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Extension, Json, Router};
use serde_json::json;
use sqlx::PgPool;
use tokio::time::timeout;

use crate::history::{self, Reason};
use crate::secrets;
use proofs::AgentAddress;

pub use certificates::OpenAuthority;
pub use identity::ensure_identity;
pub use join::join;

/// For the tests of the Agent port, which need a join too.
#[cfg(test)]
pub use {
    certificates::tests::authority,
    join::tests::{assert_no_secret, join_request, log_of},
};

// The web interface waits 5 s for an answer, and the check of the session can need 2 s before this.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub enum Error {
    InvalidRequest,
    /// The end date is not in the future, or it is too far away.
    EndNotPermitted,
    NoProof,
    /// Three reasons why nobody can join with a proof.
    ProofEnded,
    ProofWithdrawn,
    ProofUnknown,
    /// Another master key, or somebody changed the row of the authority.
    MasterKeyDoesNotFit,
    /// Somebody removed the authority while the Server runs.
    NoIdentity,
    /// The database has Machines, and each one trusts only the authority that is gone.
    LostAuthority,
    /// The cause for the log, without data of a request.
    Database(String),
    Random,
    Certificate,
    Encryption(secrets::Error),
    /// The entry of a change failed, so the change is not saved.
    History(history::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest => formatter.write_str("the request is not readable"),
            Self::EndNotPermitted => formatter.write_str("the end date is not permitted"),
            Self::NoProof => formatter.write_str("no proof has this ID"),
            Self::ProofEnded => formatter.write_str("the proof ended"),
            Self::ProofWithdrawn => formatter.write_str("somebody withdrew the proof"),
            Self::ProofUnknown => formatter.write_str("nobody made this proof"),
            Self::MasterKeyDoesNotFit => write!(
                formatter,
                "the master key does not fit this database; {} or {} must give the key of the first start",
                secrets::KEY,
                secrets::KEY_FILE
            ),
            Self::NoIdentity => formatter.write_str("the database has no certificate authority"),
            Self::LostAuthority => formatter.write_str(
                "the database has Machines and no certificate authority, and each Machine trusts only the lost one; \
                 restore the table machines.certificate_authorities from a backup",
            ),
            Self::Database(cause) => write!(formatter, "the database failed: {cause}"),
            Self::Random => formatter.write_str("the system gave no random numbers"),
            Self::Certificate => formatter.write_str("cannot make a certificate"),
            Self::Encryption(error) => error.fmt(formatter),
            Self::History(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {}

/// Keeps the SQLSTATE and not the text of an error, because that text can have the values of a row.
impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        let sqlx::Error::Database(error) = error else {
            return Self::Database("the connection failed".to_owned());
        };
        Self::Database(format!("SQLSTATE {}", error.code().unwrap_or_default()))
    }
}

impl From<history::Error> for Error {
    fn from(error: history::Error) -> Self {
        Self::History(error)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code, message) = match &self {
            Self::InvalidRequest => (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Infra cannot read this request.",
            ),
            Self::EndNotPermitted => (
                StatusCode::BAD_REQUEST,
                "end_not_permitted",
                "The end date must be in the future and at most 365 days from now.",
            ),
            Self::NoProof => (
                StatusCode::NOT_FOUND,
                "not_found",
                "Infra has no proof with this ID.",
            ),
            Self::ProofEnded => (
                StatusCode::FORBIDDEN,
                "proof_ended",
                "This proof to join ended.",
            ),
            Self::ProofWithdrawn => (
                StatusCode::FORBIDDEN,
                "proof_withdrawn",
                "Somebody withdrew this proof to join.",
            ),
            Self::ProofUnknown => (
                StatusCode::FORBIDDEN,
                "proof_unknown",
                "Infra does not know this proof to join.",
            ),
            // No catch-all here, so that a new error cannot answer as a database that is away.
            error @ (Self::MasterKeyDoesNotFit
            | Self::NoIdentity
            | Self::LostAuthority
            | Self::Database(_)
            | Self::Random
            | Self::Certificate
            | Self::Encryption(_)
            | Self::History(_)) => {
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
        response.extensions_mut().insert(Reason {
            code,
            is_counted_attempt: false,
        });
        response
    }
}

async fn in_time<T>(answer: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    timeout(ANSWER_LIMIT, answer)
        .await
        .unwrap_or_else(|_| Err(Error::Database("no answer in time".to_owned())))
}

/// The operations of this module below `/api/v1`. `httpapi` closes each one that its list does not open.
/// `agent_address` is the host and the port in the command that joins a Machine.
pub fn api_routes(agent_address: String) -> Router<PgPool> {
    Router::new()
        .route("/machines", get(list::list))
        .route("/join-proofs", get(proofs::list).post(proofs::create))
        .route("/join-proofs/{id}", delete(proofs::withdraw))
        .layer(Extension(AgentAddress(agent_address)))
}

/// Each value of each answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    [proofs::answer_examples(), list::answer_examples()].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn each_error_has_its_status_and_code() {
        for (error, status, code) in [
            (Error::InvalidRequest, 400, "invalid_request"),
            (Error::EndNotPermitted, 400, "end_not_permitted"),
            (Error::NoProof, 404, "not_found"),
            (Error::ProofEnded, 403, "proof_ended"),
            (Error::ProofWithdrawn, 403, "proof_withdrawn"),
            (Error::ProofUnknown, 403, "proof_unknown"),
            (Error::LostAuthority, 503, "not_ready"),
            (Error::MasterKeyDoesNotFit, 503, "not_ready"),
            (Error::NoIdentity, 503, "not_ready"),
            (Error::Database("a cause".to_owned()), 503, "not_ready"),
            (Error::Random, 503, "not_ready"),
            (Error::Certificate, 503, "not_ready"),
            (
                Error::Encryption(secrets::Error::Encryption),
                503,
                "not_ready",
            ),
            (Error::History(history::Error::NotWritten), 503, "not_ready"),
        ] {
            let name = error.to_string();
            let answer = error.into_response();
            assert_eq!(answer.status().as_u16(), status, "{name}");
            let body = to_bytes(answer.into_body(), usize::MAX).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["code"], code, "{name}");
        }
    }
}
