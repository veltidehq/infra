//! Which Machines Infra knows: the question for one, and the list, the first that joined first, with those that do not report, whose Agent is revoked, whose identity two Agents use, or that are possibly a new installation of an older one. Version 1 is for 1,000 Machines, so it has no pages.

use std::collections::HashMap;

use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

use super::{Error, in_time};

// A Machine misses three reports in 3 hours, because its Agent reports about every 56 minutes. The absences of the Server do
// not count. The last one can be without a row yet: `presence.rs` records it some seconds after the database is back.
// A revoked Agent cannot report, so its Machine does not wait for the 3 hours. A Machine without an open identity is revoked since
// its last one ended.
// The question about an older Machine is there only while an answer is possible, as in `replacement.rs`.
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
        to_char(ended.revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS revoked_at,
        to_char(ended.conflict_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS conflict_since,
        ended.revoked_at IS NULL AND now() - heard.since - coalesce((
            SELECT sum(least(absence.ended_at, now()) - greatest(absence.began_at, heard.since))
            FROM absences AS absence
            WHERE absence.ended_at > heard.since AND greatest(absence.began_at, heard.since) < now()
        ), interval '0') < interval '3 hours' AS is_reporting,
        CASE WHEN ended.has_open_identity THEN older.id::text END AS possible_replacement_of
    FROM machines.machines AS machine
    LEFT JOIN machines.machines AS older ON older.id = machine.possible_replacement_of AND older.removed_at IS NULL
    CROSS JOIN LATERAL (SELECT coalesce(machine.last_reported_at, machine.joined_at) AS since) AS heard
    CROSS JOIN LATERAL (SELECT CASE WHEN bool_and(identity.revoked_at IS NOT NULL) THEN max(identity.revoked_at) END AS revoked_at,
            min(identity.conflict_at) FILTER (WHERE identity.revoked_at IS NULL) AS conflict_at,
            coalesce(bool_or(identity.revoked_at IS NULL AND identity.conflict_at IS NULL), false) AS has_open_identity
        FROM machines.identities AS identity WHERE identity.machine_id = machine.id) AS ended
    WHERE machine.removed_at IS NULL
    ORDER BY machine.joined_at, machine.id";

const IS_KNOWN: &str =
    "SELECT EXISTS (SELECT FROM machines.machines WHERE id = $1 AND removed_at IS NULL)";

const NAMES: &str = "SELECT id, name FROM machines.machines WHERE removed_at IS NULL ORDER BY id";

const NAMES_OF_ANY: &str =
    "SELECT id, name, removed_at IS NOT NULL FROM machines.machines WHERE id = ANY ($1)";

const RECORD_REPORT: &str =
    "UPDATE machines.machines SET last_reported_at = $2::timestamptz WHERE id = $1";

#[derive(FromRow, Serialize)]
pub struct Machine {
    pub id: String,
    /// Text of an Agent, so the page shows it only as text.
    name: String,
    joined_at: String,
    /// `None` before the first report.
    last_reported_at: Option<String>,
    seconds_since_report: Option<i64>,
    is_reporting: bool,
    /// `None` while nobody revoked the Agent.
    revoked_at: Option<String>,
    /// `None` also after a revocation, which ends the conflict.
    conflict_since: Option<String>,
    /// The ID of the older Machine on the same hardware, while a person must say if this is the same one.
    possible_replacement_of: Option<String>,
}

/// NOTE: the caller has the scope of the person. Now the only one is all Machines.
pub async fn list(pool: &PgPool) -> Result<Vec<Machine>, Error> {
    in_time(async { Ok(sqlx::query_as(MACHINES).fetch_all(pool).await?) }).await
}

/// False also for a Machine that somebody removed.
pub async fn is_known(database: impl PgExecutor<'_>, id: Uuid) -> Result<bool, Error> {
    let known = sqlx::query_scalar(IS_KNOWN).bind(id);
    in_time(async { Ok(known.fetch_one(database).await?) }).await
}

/// The ID and the name of each Machine that Infra knows, without the times of `list`.
/// NOTE: the caller has the scope of the person. Now the only one is all Machines.
pub async fn names(database: impl PgExecutor<'_>) -> Result<Vec<(Uuid, String)>, Error> {
    let names = sqlx::query_as(NAMES);
    in_time(async { Ok(names.fetch_all(database).await?) }).await
}

/// A Machine that Infra has or had.
pub struct NameOfAny {
    pub name: String,
    pub is_removed: bool,
}

/// The names of these Machines, also of the ones that somebody removed, for what Infra recorded about them.
/// NOTE: the caller has the scope of the person. Now the only one is all Machines.
pub async fn names_of_any(
    database: impl PgExecutor<'_>,
    ids: &[Uuid],
) -> Result<HashMap<Uuid, NameOfAny>, Error> {
    let names = sqlx::query_as(NAMES_OF_ANY).bind(ids);
    let names: Vec<(Uuid, String, bool)> =
        in_time(async { Ok(names.fetch_all(database).await?) }).await?;
    let names = names
        .into_iter()
        .map(|(id, name, is_removed)| (id, NameOfAny { name, is_removed }));
    Ok(names.collect())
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

/// Each value of a Machine, for the test that compares the contract.
#[cfg(test)]
pub fn examples() -> Vec<Machine> {
    let new = Machine {
        id: Uuid::now_v7().to_string(),
        name: "web-01".to_owned(),
        joined_at: "2026-03-10T09:12:00.000000Z".to_owned(),
        last_reported_at: None,
        seconds_since_report: None,
        is_reporting: true,
        revoked_at: None,
        conflict_since: None,
        possible_replacement_of: None,
    };
    let silent = Machine {
        id: Uuid::now_v7().to_string(),
        name: "web-02".to_owned(),
        joined_at: "2026-03-10T09:12:00.000000Z".to_owned(),
        last_reported_at: Some("2026-03-10T09:12:01.000000Z".to_owned()),
        seconds_since_report: Some(18_000),
        is_reporting: false,
        revoked_at: None,
        conflict_since: None,
        possible_replacement_of: None,
    };
    let revoked = Machine {
        id: Uuid::now_v7().to_string(),
        name: "web-03".to_owned(),
        joined_at: "2026-03-10T09:12:00.000000Z".to_owned(),
        last_reported_at: Some("2026-03-10T09:12:01.000000Z".to_owned()),
        seconds_since_report: Some(60),
        is_reporting: false,
        revoked_at: Some("2026-03-10T09:13:00.000000Z".to_owned()),
        conflict_since: None,
        possible_replacement_of: None,
    };
    let in_conflict = Machine {
        id: Uuid::now_v7().to_string(),
        name: "web-04".to_owned(),
        joined_at: "2026-03-10T09:12:00.000000Z".to_owned(),
        last_reported_at: Some("2026-03-10T09:12:01.000000Z".to_owned()),
        seconds_since_report: Some(60),
        is_reporting: true,
        revoked_at: None,
        conflict_since: Some("2026-03-10T09:13:00.000000Z".to_owned()),
        possible_replacement_of: None,
    };
    let reinstalled = Machine {
        id: Uuid::now_v7().to_string(),
        name: "web-04".to_owned(),
        joined_at: "2026-03-10T09:14:00.000000Z".to_owned(),
        last_reported_at: None,
        seconds_since_report: None,
        is_reporting: true,
        revoked_at: None,
        conflict_since: None,
        possible_replacement_of: Some(in_conflict.id.clone()),
    };
    vec![new, silent, revoked, in_conflict, reinstalled]
}
