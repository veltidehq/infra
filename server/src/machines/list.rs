//! Which Machines Infra knows: the question for one, and the list, the first that joined first, with those that do not report. Version 1 is for 1,000 Machines, so it has no pages.

use axum::Json;
use axum::extract::{Extension, State};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

use super::{Error, in_time};
use crate::history::Scope;

// A Machine misses three reports in 3 hours, because its Agent reports about every 56 minutes. The absences of the Server do
// not count. The last one can be without a row yet: `presence.rs` records it some seconds after the database is back.
// NOTE: a clock that somebody corrected can give times in the future, and none of them makes a negative time.
const MACHINES: &str = "WITH absences AS (
        SELECT began_at, ended_at FROM machines.server_absences
        UNION ALL
        SELECT seen_at, now() FROM machines.server_presence WHERE seen_at < now() - interval '90 seconds')
    SELECT machine.id::text AS id, machine.name,
        to_char(machine.joined_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS joined_at,
        to_char(machine.last_reported_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS last_reported_at,
        CASE WHEN machine.last_reported_at IS NOT NULL
            THEN greatest(floor(extract(epoch FROM now() - machine.last_reported_at)), 0)::bigint
        END AS seconds_since_report,
        now() - heard.since - coalesce((
            SELECT sum(least(absence.ended_at, now()) - greatest(absence.began_at, heard.since))
            FROM absences AS absence
            WHERE absence.ended_at > heard.since AND greatest(absence.began_at, heard.since) < now()
        ), interval '0') < interval '3 hours' AS is_reporting
    FROM machines.machines AS machine
    CROSS JOIN LATERAL (SELECT coalesce(machine.last_reported_at, machine.joined_at) AS since) AS heard
    ORDER BY machine.joined_at, machine.id";

const IS_KNOWN: &str = "SELECT EXISTS (SELECT FROM machines.machines WHERE id = $1)";

const RECORD_REPORT: &str =
    "UPDATE machines.machines SET last_reported_at = $2::timestamptz WHERE id = $1";

#[derive(FromRow, Serialize)]
struct Machine {
    id: String,
    /// Text of an Agent, so the page shows it only as text.
    name: String,
    joined_at: String,
    /// `None` before the first report.
    last_reported_at: Option<String>,
    seconds_since_report: Option<i64>,
    is_reporting: bool,
}

#[derive(Serialize)]
pub struct MachineList {
    machines: Vec<Machine>,
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn list(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
) -> Result<Json<MachineList>, Error> {
    let read = async { Ok(sqlx::query_as(MACHINES).fetch_all(&pool).await?) };
    let machines = in_time(read).await?;
    Ok(Json(MachineList { machines }))
}

pub async fn is_known(pool: &PgPool, id: Uuid) -> Result<bool, Error> {
    let known = sqlx::query_scalar(IS_KNOWN).bind(id);
    in_time(async { Ok(known.fetch_one(pool).await?) }).await
}

/// `reported_at` is a time as PostgreSQL writes it. NOTE: only `inventory::save` calls this, in the transaction of the report.
pub async fn record_report(
    connection: &mut PgConnection,
    machine: Uuid,
    reported_at: &str,
) -> Result<(), Error> {
    let record = sqlx::query(RECORD_REPORT).bind(machine).bind(reported_at);
    record.execute(connection).await?;
    Ok(())
}

/// Each value of the answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let new = Machine {
        id: Uuid::now_v7().to_string(),
        name: "web-01".to_owned(),
        joined_at: "2026-03-10T09:12:00.000000Z".to_owned(),
        last_reported_at: None,
        seconds_since_report: None,
        is_reporting: true,
    };
    let silent = Machine {
        id: Uuid::now_v7().to_string(),
        name: "web-02".to_owned(),
        joined_at: "2026-03-10T09:12:00.000000Z".to_owned(),
        last_reported_at: Some("2026-03-10T09:12:01.000000Z".to_owned()),
        seconds_since_report: Some(18_000),
        is_reporting: false,
    };
    let machines = vec![new, silent];
    vec![("MachineList", serde_json::json!(MachineList { machines }))]
}
