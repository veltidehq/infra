//! The Findings of each Machine: the two jobs that match and evaluate one Machine or all of them, and the answers for the
//! pages of a Machine and for the page Findings.

mod accept;
mod acceptance_ends;
mod accepted;
mod affected;
mod answer;
mod assessments;
mod browse;
mod browse_answer;
mod browse_forms;
mod changed;
mod closing;
mod confirmation;
mod ended;
mod evaluate;
mod filter;
mod finding;
mod fix;
mod forms;
mod groups;
mod jobs;
mod kernels;
mod lists;
mod longest_acceptance;
mod machine_set;
mod moment;
mod overview;
mod recorded;
mod restarts;
mod returned;
mod rows;
mod saved;
mod short_lists;
mod silent;
mod state;
mod steps;
mod summary;
mod turns;
mod update_forms;
mod vulnerability;
mod written;

use std::fmt;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use serde_json::json;
use sqlx::PgPool;
use tokio::time::timeout;

use crate::history::{self, Reason};
use crate::inventory;
use crate::machines;
use crate::vulndata;
use short_lists::ShortLists;

pub use acceptance_ends::end_for_new_agent;
pub use assessments::{MachineAssessment, assessments};
pub use closing::close;
pub use jobs::workers;

// The web interface waits 5 s for an answer. The check of the session and the one of the Machine need time before this.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);

/// Why a job or an answer failed. River keeps the text, so it has no part of a report.
#[derive(Debug)]
pub enum Error {
    /// A parameter that is not readable.
    InvalidRequest,
    /// The end date is before tomorrow, or after the longest time.
    EndNotPermitted,
    NoMachine,
    /// No Machine has this vulnerability.
    NoVulnerability,
    /// The vulnerability has no such decision.
    NoAcceptance,
    Machines(machines::Error),
    /// The cause for the log, without data of a report.
    Database(String),
    Inventory(inventory::Error),
    Data(vulndata::Error),
    Jobs(riverqueue::Error),
    /// The entry of a change failed, so the change is not saved.
    History(history::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest => formatter.write_str("the request is not readable"),
            Self::EndNotPermitted => formatter.write_str("the end date is not permitted"),
            Self::NoMachine => formatter.write_str("no Machine has this ID"),
            Self::NoVulnerability => formatter.write_str("no Machine has this vulnerability"),
            Self::NoAcceptance => formatter.write_str("the vulnerability has no such decision"),
            Self::Machines(error) => error.fmt(formatter),
            Self::Database(cause) => write!(formatter, "the database failed: {cause}"),
            Self::Inventory(error) => error.fmt(formatter),
            Self::Data(error) => error.fmt(formatter),
            Self::Jobs(error) => write!(formatter, "River failed: {error}"),
            Self::History(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {}

/// Keeps the SQLSTATE and not the text of an error, because that text can have a part of a report.
impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(match error {
            sqlx::Error::Database(error) => {
                format!("SQLSTATE {}", error.code().unwrap_or_default())
            }
            sqlx::Error::ColumnDecode { .. } => "a saved row is not readable".to_owned(),
            _ => "the connection failed".to_owned(),
        })
    }
}

impl From<machines::Error> for Error {
    fn from(error: machines::Error) -> Self {
        Self::Machines(error)
    }
}

impl From<inventory::Error> for Error {
    fn from(error: inventory::Error) -> Self {
        Self::Inventory(error)
    }
}

impl From<vulndata::Error> for Error {
    fn from(error: vulndata::Error) -> Self {
        Self::Data(error)
    }
}

impl From<riverqueue::Error> for Error {
    fn from(error: riverqueue::Error) -> Self {
        Self::Jobs(error)
    }
}

impl From<history::Error> for Error {
    fn from(error: history::Error) -> Self {
        Self::History(error)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::InvalidRequest => (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Infra cannot read this request.",
            ),
            Self::EndNotPermitted => (
                StatusCode::BAD_REQUEST,
                "end_not_permitted",
                "The end date must be a day from tomorrow to the last day that the longest time permits.",
            ),
            Self::NoMachine => (
                StatusCode::NOT_FOUND,
                "not_found",
                "Infra has no Machine with this ID.",
            ),
            Self::NoVulnerability => (
                StatusCode::NOT_FOUND,
                "not_found",
                "Infra found this vulnerability on no Machine.",
            ),
            Self::NoAcceptance => (
                StatusCode::NOT_FOUND,
                "not_found",
                "This vulnerability has no such acceptance.",
            ),
            Self::Machines(error) => return error.into_response(),
            Self::Inventory(error) => return error.into_response(),
            Self::Data(_) | Self::Jobs(_) | Self::Database(_) | Self::History(_) => {
                tracing::warn!(cause = %self, "a request about Findings failed");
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
    let answer = timeout(ANSWER_LIMIT, answer).await;
    answer.map_err(|_| Error::Database("no answer in time".to_owned()))?
}

/// The operations of this module below `/api/v1`. `httpapi` closes each one that its list does not open.
pub fn api_routes() -> Router<PgPool> {
    Router::new()
        .route("/machines/{id}/findings", get(answer::findings))
        .route("/machines/{id}/findings/page", get(answer::findings_page))
        .route("/machines/{id}/updates", get(answer::updates))
        .route("/machines/{id}/updates/findings", get(answer::update_page))
        .route("/findings/summary", get(summary::summary))
        .route(
            "/findings/by-vulnerability",
            get(browse_answer::by_vulnerability),
        )
        .route("/findings/by-machine", get(browse_answer::by_machine))
        .route("/vulnerabilities/{id}", get(vulnerability::vulnerability))
        .route(
            "/vulnerabilities/{id}/machines",
            get(affected::machines_of_one),
        )
        .route("/vulnerabilities/{id}/changes", get(recorded::changes))
        .route(
            "/vulnerabilities/{id}/acceptances",
            post(accept::accept).layer(DefaultBodyLimit::max(accept::BODY_LIMIT)),
        )
        .route(
            "/vulnerabilities/{id}/acceptances/{acceptance}",
            delete(acceptance_ends::end_now),
        )
        .route(
            "/settings/accepted-risks",
            get(longest_acceptance::settings).put(longest_acceptance::change),
        )
        .layer(Extension(ShortLists::default()))
}

#[cfg(test)]
pub use assessments::examples as assessment_examples;

/// Each value of each answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let examples = forms::tests::answer_examples().into_iter();
    examples
        .chain(browse_answer::tests::answer_examples())
        .chain(summary::tests::answer_examples())
        .chain(affected::tests::answer_examples())
        .chain(recorded::tests::answer_examples())
        .chain(accept::answer_examples())
        .chain(longest_acceptance::answer_examples())
        .collect()
}
