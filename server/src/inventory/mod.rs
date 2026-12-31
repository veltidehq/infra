//! The Inventory of each Machine: when a report is due, the last good report, the last evaluated one, its software of the
//! vendor, and the answer for the page of the Machine.

mod answer;
mod assessed;
mod evaluated;
mod kernels;
mod old_versions;
mod package_lists;
mod reports;
mod restart;
mod software;
mod systems;

use std::fmt;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use sqlx::PgPool;
use tokio::time::timeout;

use crate::history::Reason;
use crate::machines;

pub use assessed::Gap;
pub use evaluated::{
    Evaluated, Reported, evaluated_software, forget_evaluated, last_report, save_evaluated,
};
pub use kernels::{Kernel, was_kernel};
pub use old_versions::OldInUse;
pub use package_lists::{PackageLists, package_lists};
pub use reports::{ReportSaved, is_report_due, move_report, save};
pub use restart::{Needs, Restart};
pub use software::{Installed, Software, machines_with_report};
pub use systems::{SystemRelease, release_of};

// The web interface waits 5 s for an answer. The check of the session and the one of the Machine need time before this.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);
/// A report can have 4 MiB, and no page waits for this.
const SAVE_LIMIT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum Error {
    NoMachine,
    /// The question about the Machine failed, or the time of its report.
    Machines(machines::Error),
    /// The cause for the log, without data of a report.
    Database(String),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoMachine => formatter.write_str("no Machine has this ID"),
            Self::Machines(error) => error.fmt(formatter),
            Self::Database(cause) => write!(formatter, "the database failed: {cause}"),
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
            sqlx::Error::ColumnDecode { .. } => "a saved report is not readable".to_owned(),
            _ => "the connection failed".to_owned(),
        })
    }
}

/// The next step of a report is a job in the same transaction.
impl From<riverqueue::Error> for Error {
    fn from(_: riverqueue::Error) -> Self {
        Self::Database("the job for a report is not saved".to_owned())
    }
}

impl From<machines::Error> for Error {
    fn from(error: machines::Error) -> Self {
        Self::Machines(error)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::NoMachine => (
                StatusCode::NOT_FOUND,
                "not_found",
                "Infra has no Machine with this ID.",
            ),
            Self::Machines(error) => return error.into_response(),
            Self::Database(_) => {
                tracing::warn!(cause = %self, "a request about an Inventory failed");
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

async fn in_time<T, E: Into<Error>>(
    limit: Duration,
    answer: impl Future<Output = Result<T, E>>,
) -> Result<T, Error> {
    let answer = timeout(limit, answer).await;
    let answer = answer.map_err(|_| Error::Database("no answer in time".to_owned()))?;
    answer.map_err(Into::into)
}

/// The operations of this module below `/api/v1`. `httpapi` closes each one that its list does not open.
pub fn api_routes() -> Router<PgPool> {
    Router::new().route("/machines/{id}/inventory", get(answer::inventory))
}

/// Each value of each answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub use answer::answer_examples;

/// For the tests of the Findings, which plant the software of a Machine.
#[cfg(test)]
pub use software::Offer;

/// For the test that each supported system has a vendor and a filter.
#[cfg(test)]
pub use systems::RELEASES;
