//! The Vulnerability Data: a check of its source each hour, the one activation, the program Grype, the vulnerabilities of each
//! distinct package, the description of one, and the answer for Settings.

mod answer;
mod assessment;
mod check;
mod description;
mod found;
mod grype;
mod listing;
mod matching;
mod package;
mod program;
mod results;
mod vendor;
mod versions;

use std::fmt;
use std::io::{self, ErrorKind};
use std::path::PathBuf;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use riverqueue::Client;
use serde_json::json;
use sqlx::PgPool;
use url::Url;

use crate::history::Reason;
use crate::outbound::{self, Outbound};
use description::Descriptions;
use matching::Matching;

pub use assessment::{Assessment, PackageAnswer, source_in_data};
pub use description::is_id;
pub use found::{FixState, Severity, Vulnerability};
pub use package::SourceInData;
pub use program::{RUN_LIMITED, become_program};
pub use vendor::Vendor;
pub use versions::{DataActivated, publication_times};

/// The settings of this module, which `main` checked.
#[derive(Clone)]
pub struct Settings {
    /// The address of the listing.
    pub source: Url,
    pub folder: PathBuf,
    /// The full path of the program.
    pub grype: PathBuf,
}

/// Everything that a check and a match need. Each way to new data ends in `activate`.
#[derive(Clone)]
pub struct VulnerabilityData {
    pool: PgPool,
    /// Only for the job after an activation.
    jobs: Client,
    outbound: Outbound,
    settings: Settings,
    /// This program, which starts Grype with a limit for its memory.
    server: PathBuf,
    matching: Arc<Matching>,
    descriptions: Arc<Descriptions>,
}

impl VulnerabilityData {
    pub fn new(
        pool: PgPool,
        jobs: Client,
        settings: Settings,
        server: PathBuf,
    ) -> Result<Self, outbound::Error> {
        Ok(Self {
            pool,
            jobs,
            outbound: Outbound::new()?,
            settings,
            server,
            matching: Arc::default(),
            descriptions: Arc::default(),
        })
    }
}

/// Why a check did not give new data, or why there is no answer. A text is only for the log.
#[derive(Debug, PartialEq)]
pub enum Error {
    WrongChecksum,
    /// The source does not have all parts, or a part that nobody can use.
    Incomplete(&'static str),
    FromTheFuture,
    Older,
    /// Grype cannot use the data, or finds nothing with it.
    Unusable(String),
    NoSpace,
    Unreachable,
    AddressRefused,
    /// Something else on this Server.
    Failed(String),
    Database(String),
    /// A question about an ID that no vulnerability can have.
    NoId,
}

impl Error {
    /// The word in the database and in the contract.
    fn word(&self) -> &'static str {
        match self {
            Self::WrongChecksum => "wrong_checksum",
            Self::Incomplete(_) => "incomplete",
            Self::FromTheFuture => "from_the_future",
            Self::Older => "older",
            Self::Unusable(_) => "unusable",
            Self::NoSpace => "no_space",
            Self::Unreachable => "unreachable",
            Self::AddressRefused => "address_refused",
            Self::Failed(_) | Self::Database(_) | Self::NoId => "failed",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongChecksum => formatter.write_str("the file has another checksum"),
            Self::Incomplete(part) => write!(formatter, "the source is not complete: {part}"),
            Self::FromTheFuture => formatter.write_str("the data is from the future"),
            Self::Older => formatter.write_str("the data is older than the active one"),
            Self::Unusable(cause) => write!(formatter, "Grype cannot use the data: {cause}"),
            Self::NoSpace => formatter.write_str("INFRA_DATA_DIR has not enough space"),
            Self::Unreachable => formatter.write_str("the source did not answer"),
            Self::AddressRefused => outbound::Error::AddressRefused.fmt(formatter),
            Self::Failed(cause) => formatter.write_str(cause),
            Self::Database(cause) => write!(formatter, "the database failed: {cause}"),
            Self::NoId => formatter.write_str("no vulnerability can have this ID"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Self::NoSpace,
            _ => Self::Failed(format!("INFRA_DATA_DIR is not usable: {error}")),
        }
    }
}

impl From<outbound::Error> for Error {
    fn from(error: outbound::Error) -> Self {
        match error {
            outbound::Error::AddressRefused => Self::AddressRefused,
            outbound::Error::Unreachable => Self::Unreachable,
            outbound::Error::NotReady => Self::Failed(error.to_string()),
        }
    }
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(match error {
            sqlx::Error::Database(error) => {
                format!("SQLSTATE {}", error.code().unwrap_or_default())
            }
            _ => "the connection failed".to_owned(),
        })
    }
}

/// The next step of an activation is a job in the same transaction.
impl From<riverqueue::Error> for Error {
    fn from(_: riverqueue::Error) -> Self {
        Self::Database("the job for new data is not saved".to_owned())
    }
}

/// Only for the questions of a browser: the one of Settings, and the one for a description.
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::NoId => (
                StatusCode::NOT_FOUND,
                "not_found",
                "No vulnerability can have this ID.",
            ),
            _ => {
                tracing::warn!(cause = %self, "a request about the Vulnerability Data failed");
                let message = if matches!(self, Self::Database(_)) {
                    "The database does not answer."
                } else {
                    "The Vulnerability Data gives no answer now."
                };
                (StatusCode::SERVICE_UNAVAILABLE, "not_ready", message)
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

/// The operations of this module below `/api/v1`. `httpapi` closes each one that its list does not open.
pub fn api_routes(data: VulnerabilityData) -> Router<PgPool> {
    // NOTE: not an `Extension`, which CodeQL takes for a value of the browser, and then each path of the folder too.
    let of_settings = data.clone();
    let read = async move || answer::vulnerability_data(&of_settings).await;
    let describe = async move |id| description::description(&data, id).await;
    Router::new()
        .route("/vulnerability-data", get(read))
        .route("/vulnerabilities/{id}/description", get(describe))
}

/// Each value of each answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let of_settings = answer::answer_examples().into_iter();
    of_settings.chain(description::answer_examples()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The download is the first large write, before Grype can say anything about the disk.
    #[test]
    fn a_full_disk_has_its_own_word() {
        let word = |kind: ErrorKind| Error::from(io::Error::from(kind)).word();
        assert_eq!(word(ErrorKind::StorageFull), "no_space");
        assert_eq!(word(ErrorKind::QuotaExceeded), "no_space");
        assert_eq!(word(ErrorKind::PermissionDenied), "failed");
    }
}
