//! Who changed what: one entry for each change, in its transaction, and one for each refused request.

mod entries;
mod refusals;
mod scope;

use std::fmt;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};
use tokio::time::timeout;
use uuid::Uuid;

#[cfg(test)]
pub use entries::answer_examples;
pub use refusals::{Limit, Reason, Refusal, UNKNOWN, record_refusal};
pub use scope::Scope;

// The web interface waits 5 s for an answer, and the check of the session or of a password can need 2 s before this.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);
const UNDEFINED_TABLE: &str = "42P01";

/// What somebody did. The contract has the same words in `HistoryAction`, and the table permits only these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    SignIn,
    SignOut,
    PasswordSet,
    JoinProofCreated,
    JoinProofWithdrawn,
    /// The certificate authority, which only a start without one makes.
    ServerIdentityCreated,
    MachineJoined,
    AgentRevoked,
    MachineRemoved,
    /// Infra found a second Agent with the identity of this Machine.
    IdentityConflict,
    /// The record of this Machine has the Agent of a new one now, which is gone.
    RecordContinued,
    /// This Machine is no new installation of an older one.
    ReplacementDeclined,
}

impl Action {
    #[cfg(test)]
    pub const ALL: [Self; 12] = [
        Self::SignIn,
        Self::SignOut,
        Self::PasswordSet,
        Self::JoinProofCreated,
        Self::JoinProofWithdrawn,
        Self::ServerIdentityCreated,
        Self::MachineJoined,
        Self::AgentRevoked,
        Self::MachineRemoved,
        Self::IdentityConflict,
        Self::RecordContinued,
        Self::ReplacementDeclined,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::SignOut => "sign_out",
            Self::PasswordSet => "password_set",
            Self::JoinProofCreated => "join_proof_created",
            Self::JoinProofWithdrawn => "join_proof_withdrawn",
            Self::ServerIdentityCreated => "server_identity_created",
            Self::MachineJoined => "machine_joined",
            Self::AgentRevoked => "agent_revoked",
            Self::MachineRemoved => "machine_removed",
            Self::IdentityConflict => "identity_conflict",
            Self::RecordContinued => "record_continued",
            Self::ReplacementDeclined => "replacement_declined",
        }
    }
}

/// Who did it. Never a text of the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Person {
    LocalAccount,
    /// A command of `infra-server` on the host.
    HostCommand,
    NotSignedIn,
    /// The Server itself, with nobody there.
    Infra,
    /// The Agent of a Machine.
    Agent,
}

impl Person {
    #[cfg(test)]
    pub const ALL: [Self; 5] = [
        Self::LocalAccount,
        Self::HostCommand,
        Self::NotSignedIn,
        Self::Infra,
        Self::Agent,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalAccount => "local_account",
            Self::HostCommand => "host_command",
            Self::NotSignedIn => "not_signed_in",
            Self::Infra => "infra",
            Self::Agent => "agent",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Outcome {
    Done,
    /// A change of the Machine with this ID. Nobody can add the ID to an entry later.
    DoneToMachine(Uuid),
    Refused {
        code: &'static str,
        /// More refusals with this code can follow without an entry.
        is_limit_reached: bool,
    },
}

#[derive(Debug)]
pub enum Error {
    InvalidRequest,
    NoTables,
    /// PostgreSQL gave no error and wrote no entry.
    NotWritten,
    /// The cause for the log, without data of a person.
    Database(String),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest => formatter.write_str("the request is not readable"),
            Self::NoTables => {
                formatter.write_str("the database has no History yet, start the Server first")
            }
            Self::NotWritten => formatter.write_str("the database did not write the History entry"),
            Self::Database(cause) => {
                write!(formatter, "the database failed for the History: {cause}")
            }
        }
    }
}

impl std::error::Error for Error {}

/// Keeps the SQLSTATE and not the text of an error, because that text can have data of a person.
impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        let sqlx::Error::Database(error) = error else {
            return Self::Database("the connection failed".to_owned());
        };
        match error.code().unwrap_or_default() {
            state if state == UNDEFINED_TABLE => Self::NoTables,
            state => Self::Database(format!("SQLSTATE {state}")),
        }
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
            error @ (Self::NoTables | Self::NotWritten | Self::Database(_)) => {
                tracing::warn!(cause = %error, "a request to the API failed");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "not_ready",
                    "The database does not answer.",
                )
            }
        };
        let body = json!({"error": {"code": code, "message": message, "details": {}}});
        (status, Json(body)).into_response()
    }
}

async fn in_time<T>(answer: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    timeout(ANSWER_LIMIT, answer)
        .await
        .unwrap_or_else(|_| Err(Error::Database("no answer in time".to_owned())))
}

/// The only function that writes an entry. It gets the open transaction of the change, never the pool.
/// NOTE: call it after the change, so that the entry has the time after each wait, and save nothing when it fails.
pub async fn record(
    transaction: &mut Transaction<'_, Postgres>,
    action: Action,
    person: Person,
    outcome: Outcome,
) -> Result<(), Error> {
    let (result, machine, refusal, is_limit_reached) = match outcome {
        Outcome::Done => ("done", None, None, false),
        Outcome::DoneToMachine(machine) => ("done", Some(machine), None, false),
        Outcome::Refused {
            code,
            is_limit_reached,
        } => ("refused", None, Some(code), is_limit_reached),
    };
    let written = sqlx::query(
        "INSERT INTO history.entries (id, action, person, result, machine_id, refusal, is_limit_reached)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::now_v7())
    .bind(action.name())
    .bind(person.name())
    .bind(result)
    .bind(machine)
    .bind(refusal)
    .bind(is_limit_reached)
    .execute(&mut **transaction)
    .await?;
    if written.rows_affected() == 1 {
        Ok(())
    } else {
        Err(Error::NotWritten)
    }
}

/// The operations of this module below `/api/v1`. `httpapi` closes each one that its list does not open.
pub fn api_routes() -> Router<PgPool> {
    Router::new().route("/history-entries", get(entries::list))
}
