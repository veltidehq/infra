//! The answer for Settings and for the page Machines: the source, the active data with its age, and the last check.

use std::time::Duration;

use axum::Json;
use axum::extract::Extension;
use serde::Serialize;
use sqlx::FromRow;
use tokio::time::timeout;

use super::{Error, VulnerabilityData};

// The web interface waits 5 s for an answer, and the check of the session can need 2 s before this.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);

// NOTE: the age counts from the publication, because a download today can bring old data.
const ACTIVE: &str = "SELECT checksum,
        to_char(published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS published_at,
        greatest(floor(extract(epoch FROM now() - published_at)), 0)::bigint AS seconds_since_publication,
        now() - published_at > interval '7 days' AS is_old
    FROM vulndata.data_versions WHERE is_active";
const LAST_CHECK: &str = "SELECT
        to_char(ended_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS ended_at, result
    FROM vulndata.last_check";

#[derive(FromRow)]
struct ActiveRow {
    checksum: String,
    published_at: String,
    seconds_since_publication: i64,
    is_old: bool,
}

#[derive(Serialize)]
struct Active {
    published_at: String,
    seconds_since_publication: i64,
    /// More than 7 days. A warning, and never a reason to stop.
    is_old: bool,
    /// False after a loss of the folder, until the Server got the data again.
    has_files: bool,
}

#[derive(FromRow, Serialize)]
struct LastCheck {
    ended_at: String,
    result: String,
}

#[derive(Serialize)]
pub struct Answer {
    source: String,
    /// `None` when Infra has no data yet.
    active: Option<Active>,
    /// `None` until the first check ended.
    last_check: Option<LastCheck>,
}

pub async fn vulnerability_data(
    Extension(data): Extension<VulnerabilityData>,
) -> Result<Json<Answer>, Error> {
    let answer = timeout(ANSWER_LIMIT, read(&data)).await;
    let answer = answer.map_err(|_| Error::Database("no answer in time".to_owned()))?;
    Ok(Json(answer?))
}

async fn read(data: &VulnerabilityData) -> Result<Answer, Error> {
    let active: Option<ActiveRow> = sqlx::query_as(ACTIVE).fetch_optional(&data.pool).await?;
    let active = match active {
        Some(row) => Some(Active {
            has_files: data.has_files(&row.checksum).await,
            published_at: row.published_at,
            seconds_since_publication: row.seconds_since_publication,
            is_old: row.is_old,
        }),
        None => None,
    };
    let last_check = sqlx::query_as(LAST_CHECK).fetch_optional(&data.pool);
    Ok(Answer {
        source: data.settings.source.to_string(),
        active,
        last_check: last_check.await?,
    })
}

/// The answer without data, and one with each field.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let time = || "2026-12-30T06:20:26.000000Z".to_owned();
    let source = "https://data.example/latest.json";
    let answer = |active, last_check| Answer {
        source: source.to_owned(),
        active,
        last_check,
    };
    let active = Active {
        published_at: time(),
        seconds_since_publication: 777_600,
        is_old: true,
        has_files: true,
    };
    let last_check = LastCheck {
        ended_at: time(),
        result: "current".to_owned(),
    };
    [answer(None, None), answer(Some(active), Some(last_check))]
        .into_iter()
        .map(|answer| ("VulnerabilityData", serde_json::json!(answer)))
        .collect()
}
