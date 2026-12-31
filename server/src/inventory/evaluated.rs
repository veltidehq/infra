//! The last evaluated Inventory of each Machine, beside its last report. New Vulnerability Data comes first with this one.

use infra_protocol::Facts;
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::{Error, SAVE_LIMIT, Software, in_time};

// PostgreSQL compares the facts, so a quiet Machine costs no second copy of them here.
const REPORT: &str = "SELECT report.facts::text, report.reported_at::text, last.machine_id IS NOT NULL,
        last.reported_at IS NOT DISTINCT FROM report.reported_at, last.facts IS NOT DISTINCT FROM report.facts
    FROM inventory.inventories AS report LEFT JOIN inventory.evaluated AS last ON last.machine_id = report.machine_id
    WHERE report.machine_id = $1";
const EVALUATED: &str = "SELECT facts FROM inventory.evaluated WHERE machine_id = $1";
const SAVE: &str = "INSERT INTO inventory.evaluated (machine_id, reported_at, facts)
    VALUES ($1, $2::timestamptz, $3::text::jsonb)
    ON CONFLICT (machine_id) DO UPDATE SET reported_at = excluded.reported_at, facts = excluded.facts";
const SAVE_TIME: &str =
    "UPDATE inventory.evaluated SET reported_at = $2::timestamptz WHERE machine_id = $1";
const FORGET: &str = "DELETE FROM inventory.evaluated WHERE machine_id = $1";

/// The last report of a Machine, and how it differs from the last evaluated Inventory.
pub struct Reported {
    pub software: Software,
    /// The time of the report, as PostgreSQL writes it.
    pub at: String,
    /// `None` when Infra keeps no evaluated Inventory of the Machine.
    pub evaluated: Option<Evaluated>,
    facts: String,
}

/// How the last evaluated Inventory differs from the last report.
#[derive(Clone, Copy)]
pub struct Evaluated {
    /// No other report came since then.
    pub is_this_report: bool,
    pub has_these_facts: bool,
}

/// `None` for a Machine without a report.
pub async fn last_report(pool: &PgPool, machine: Uuid) -> Result<Option<Reported>, Error> {
    let report = sqlx::query_as(REPORT).bind(machine).fetch_optional(pool);
    let report: Option<(String, String, bool, bool, bool)> = in_time(SAVE_LIMIT, report).await?;
    let read = |(facts, at, is_there, is_this_report, has_these_facts): (String, _, bool, _, _)| {
        let known: Facts = serde_json::from_str(&facts)
            .map_err(|_| Error::Database("a saved report is not readable".to_owned()))?;
        let evaluated = Evaluated {
            is_this_report,
            has_these_facts,
        };
        Ok(Reported {
            software: Software::from(known),
            at,
            evaluated: is_there.then_some(evaluated),
            facts,
        })
    };
    report.map(read).transpose()
}

/// The software of the last evaluated Inventory.
pub async fn evaluated_software(pool: &PgPool, machine: Uuid) -> Result<Option<Software>, Error> {
    let facts = sqlx::query_scalar(EVALUATED).bind(machine);
    let facts: Option<Json<Facts>> = in_time(SAVE_LIMIT, facts.fetch_optional(pool)).await?;
    Ok(facts.map(|Json(facts)| Software::from(facts)))
}

/// Keeps the facts of `report`, because a newer report can have their place already.
/// NOTE: only in the transaction of the evaluation, after it took the Machine. An evaluation never takes the row of the report.
pub async fn save_evaluated(
    connection: &mut PgConnection,
    machine: Uuid,
    report: &Reported,
) -> Result<(), Error> {
    let save = match report.evaluated {
        // Without its packages, it has nothing to evaluate, so the Inventory from before stays for the next data.
        _ if report.software.installed.is_none() => return Ok(()),
        Some(last) if last.is_this_report => return Ok(()),
        Some(last) if last.has_these_facts => sqlx::query(SAVE_TIME).bind(machine).bind(&report.at),
        _ => sqlx::query(SAVE)
            .bind(machine)
            .bind(&report.at)
            .bind(&report.facts),
    };
    save.execute(connection).await?;
    Ok(())
}

/// After the end of the Machine, nothing evaluates it any more.
pub async fn forget_evaluated(connection: &mut PgConnection, machine: Uuid) -> Result<(), Error> {
    let forget = sqlx::query(FORGET).bind(machine);
    forget.execute(connection).await?;
    Ok(())
}
