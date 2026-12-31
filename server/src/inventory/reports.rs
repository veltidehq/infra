//! The last good report of each Machine: when the next one is due, which one stays, and its move to the record that goes on.

use infra_protocol::Report;
use riverqueue::{Client, JobArgs};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::{ANSWER_LIMIT, Error, SAVE_LIMIT, in_time};
use crate::machines::{self, ClientCertificate, Numbered};

/// The job after each report that Infra saved, and after its move to another record.
#[derive(Clone, Debug, Deserialize, JobArgs, Serialize)]
#[river(kind = "report_saved")]
pub struct ReportSaved {
    pub machine: Uuid,
}

// NOTE: 55 minutes and not 60, because the Server can hold a request for 1 minute before the Agent asks again.
const IS_DUE: &str = "SELECT NOT EXISTS (SELECT FROM inventory.inventories
    WHERE machine_id = $1 AND reported_at > now() - interval '55 minutes' AND reported_at <= now())";

// The session and the number say which report is the newer one, because each clock can be wrong. An older one can come last, and then it
// changes nothing. One of an older session gets this far too, and `confirm` refuses it.
const SAVE: &str =
    "INSERT INTO inventory.inventories AS kept (machine_id, reported_at, agent_version, facts, session_id, request_number)
    VALUES ($1, clock_timestamp() - $2, $3, $4, $5, $6)
    ON CONFLICT (machine_id) DO UPDATE SET reported_at = excluded.reported_at,
        agent_version = excluded.agent_version, facts = excluded.facts,
        session_id = excluded.session_id, request_number = excluded.request_number
    WHERE kept.session_id IS DISTINCT FROM excluded.session_id OR kept.request_number < excluded.request_number
    RETURNING reported_at::text";

const DELETE: &str = "DELETE FROM inventory.inventories WHERE machine_id = $1";
// Both statements wait for a report that is almost saved. PostgreSQL does not show its row to an UPDATE or a DELETE before.
const HOLD: &str =
    "INSERT INTO inventory.inventories AS kept (machine_id, reported_at, agent_version, facts)
    VALUES ($1, '-infinity', '', 'null')
    ON CONFLICT (machine_id) DO UPDATE SET reported_at = kept.reported_at";
const COPY: &str =
    "INSERT INTO inventory.inventories (machine_id, reported_at, agent_version, facts, session_id, request_number)
    SELECT $2, reported_at, agent_version, facts, session_id, request_number FROM inventory.inventories WHERE machine_id = $1
    ON CONFLICT (machine_id) DO UPDATE SET reported_at = excluded.reported_at,
        agent_version = excluded.agent_version, facts = excluded.facts,
        session_id = excluded.session_id, request_number = excluded.request_number";
const DELETE_HELD: &str =
    "DELETE FROM inventory.inventories WHERE machine_id = $1 AND reported_at = '-infinity'";

/// By the clock of the database, so a new start of the Agent or of the Server asks for no report.
pub async fn is_report_due(pool: &PgPool, machine: Uuid) -> Result<bool, Error> {
    let is_due = sqlx::query_scalar(IS_DUE).bind(machine);
    in_time(ANSWER_LIMIT, is_due.fetch_one(pool)).await
}

/// Also tells `machines` the time and starts the next step of the report with `jobs`, in the same transaction. `machine` is
/// the one of the certificate `shown`, and `request` says when it came, in which session and with which number.
pub async fn save(
    pool: &PgPool,
    jobs: &Client,
    machine: Uuid,
    shown: &ClientCertificate,
    request: &Numbered,
    report: &Report,
) -> Result<(), Error> {
    let age = request.age();
    let save = async {
        let mut transaction = pool.begin().await?;
        let kept: Option<String> = sqlx::query_scalar(SAVE)
            .bind(machine)
            .bind(age)
            .bind(&report.agent_version)
            .bind(Json(&report.facts))
            .bind(request.session)
            .bind(request.number)
            .fetch_optional(&mut *transaction)
            .await?;
        // Without a row, a newer report is there already.
        if let Some(reported_at) = kept {
            machines::record_report(&mut transaction, machine, &reported_at).await?;
            let next = ReportSaved { machine };
            jobs.insert(next).tx(&mut transaction).await?;
        }
        // Last, so that a revocation or a newer session waits only for the commit, and no report is saved after it.
        machines::confirm(&mut transaction, machine, shown, request.session).await?;
        transaction.commit().await?;
        Ok::<_, Error>(())
    };
    in_time(SAVE_LIMIT, save).await
}

/// The last report of `new` takes the place of the one of `old`, and `jobs` starts its next step for `old` in the same
/// transaction. When `new` has none, both have none after this.
/// NOTE: call it before the change of the two Machines, because a report also takes its row here first.
pub async fn move_report(
    transaction: &mut Transaction<'_, Postgres>,
    jobs: &Client,
    new: Uuid,
    old: Uuid,
) -> Result<(), Error> {
    let connection = &mut **transaction;
    // First the one of the old Machine, so that a report of its Agent already waits during the rest.
    sqlx::query(DELETE)
        .bind(old)
        .execute(&mut *connection)
        .await?;
    sqlx::query(HOLD)
        .bind(new)
        .execute(&mut *connection)
        .await?;
    let copy = sqlx::query(COPY).bind(new).bind(old);
    copy.execute(&mut *connection).await?;
    sqlx::query(DELETE)
        .bind(new)
        .execute(&mut *connection)
        .await?;
    sqlx::query(DELETE_HELD)
        .bind(old)
        .execute(connection)
        .await?;
    let next = ReportSaved { machine: old };
    jobs.insert(next).tx(transaction).await?;
    Ok(())
}
