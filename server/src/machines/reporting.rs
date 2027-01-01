//! Since when a Machine reports without a gap: the time of each report, what a report proves, and why a wait stopped.

use std::collections::{BTreeSet, HashMap};

use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use super::{Error, in_time};

// After 3 hours, the Machine was "Not reporting", as in `list.rs`. A time in the future is from a wrong clock.
const RECORD_REPORT: &str = "UPDATE machines.machines SET last_reported_at = $2::timestamptz,
        reporting_since = CASE WHEN reporting_since <= $2::timestamptz
                AND machines.time_with_server(last_reported_at, $2::timestamptz) < interval '3 hours'
            THEN reporting_since ELSE $2::timestamptz END
    WHERE id = $1";

// NOTE: not `FOR KEY SHARE`, which does not wait for the end of the Machine.
const HOLD: &str = "SELECT removed_at IS NULL FROM machines.machines WHERE id = $1 FOR SHARE";

// NOTE: `FOR NO KEY UPDATE` waits for `HOLD`. A takeover takes two Machines, the older one first, which has the lower ID.
const HOLD_ALL: &str = "SELECT id FROM machines.machines WHERE id = ANY ($1) AND removed_at IS NULL
    ORDER BY id FOR NO KEY UPDATE";

// A report from before the end of a conflict proves nothing either, also when somebody revoked the identity since then.
const PROOF: &str = "SELECT
        EXISTS (SELECT FROM machines.identities WHERE machine_id = machine.id AND conflict_at IS NOT NULL
            AND (revoked_at IS NULL OR conflict_at >= $2::timestamptz)),
        ARRAY(SELECT began FROM unnest($3::text[]) AS began WHERE machines.time_with_server(
            greatest(began::timestamptz, machine.reporting_since), $2::timestamptz) >= interval '24 hours')
    FROM machines.machines AS machine WHERE machine.id = $1";

// NOTE: the same conditions as in `list.rs`, so that both pages say the same.
const WAITS: &str = "SELECT machine.id,
        to_char(machine.reporting_since AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS reporting_since,
        CASE WHEN identity.is_revoked THEN 'agent_revoked'
            WHEN identity.is_in_conflict THEN 'identity_conflict'
            WHEN machines.time_with_server(coalesce(machine.last_reported_at, machine.joined_at), now()) >= interval '3 hours'
                THEN 'not_reporting'
        END AS stopped_by
    FROM machines.machines AS machine
    CROSS JOIN LATERAL (SELECT bool_and(revoked_at IS NOT NULL) AS is_revoked,
            bool_or(revoked_at IS NULL AND conflict_at IS NOT NULL) AS is_in_conflict
        FROM machines.identities WHERE machine_id = machine.id) AS identity
    WHERE machine.id = ANY ($1)";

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

/// Says whether Infra knows the Machine. Until the end of the transaction, nobody can remove it and no report changes it.
pub async fn hold(connection: &mut PgConnection, machine: Uuid) -> Result<bool, Error> {
    let is_known = sqlx::query_scalar(HOLD).bind(machine);
    let is_known: Option<bool> = is_known.fetch_optional(connection).await?;
    Ok(is_known.unwrap_or(false))
}

/// The ones of these Machines that Infra knows. Until the end of the transaction, nobody evaluates or removes one of them.
/// NOTE: the caller has the scope of the person. Now the only one is all Machines.
pub async fn hold_all(
    connection: &mut PgConnection,
    machines: &[Uuid],
) -> Result<Vec<Uuid>, Error> {
    let known = sqlx::query_scalar(HOLD_ALL).bind(machines);
    Ok(known.fetch_all(connection).await?)
}

/// What a report says about Findings that somebody fixed.
#[derive(Default)]
pub struct Proof {
    /// Nobody knows which one of two Agents sent the report, so it proves no fix.
    pub is_in_conflict: bool,
    /// The dates of a fix after which the Machine reported for 24 hours.
    pub confirmed: BTreeSet<String>,
}

/// `reported_at` is the time of the report, and `fixed` has the dates to check. The time without the Server does not count.
pub async fn proof_of(
    connection: &mut PgConnection,
    machine: Uuid,
    reported_at: &str,
    fixed: &[&str],
) -> Result<Proof, Error> {
    let proof = sqlx::query_as(PROOF).bind(machine).bind(reported_at);
    let proof: (bool, Vec<String>) = proof.bind(fixed).fetch_one(connection).await?;
    let (is_in_conflict, confirmed) = proof;
    Ok(Proof {
        is_in_conflict,
        confirmed: confirmed.into_iter().collect(),
    })
}

/// How far a Machine is with the 24 hours.
#[derive(Clone, Debug, Default)]
pub struct Wait {
    /// `None` before the first report.
    pub reporting_since: Option<String>,
    /// Why no report can confirm a fix now, in the word of the contract. `None` while the Machine reports.
    pub stopped_by: Option<String>,
}

/// NOTE: the caller has the scope of the person. Now the only one is all Machines.
pub async fn waits(
    database: impl PgExecutor<'_>,
    machines: &[Uuid],
) -> Result<HashMap<Uuid, Wait>, Error> {
    let waits = sqlx::query_as(WAITS).bind(machines);
    let waits: Vec<(Uuid, Option<String>, Option<String>)> =
        in_time(async { Ok(waits.fetch_all(database).await?) }).await?;
    let waits = waits.into_iter().map(|(id, reporting_since, stopped_by)| {
        let wait = Wait {
            reporting_since,
            stopped_by,
        };
        (id, wait)
    });
    Ok(waits.collect())
}
