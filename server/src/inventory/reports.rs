//! The last good report of each Machine: when the next one is due, and which one stays.

use std::time::{Duration, Instant};

use infra_protocol::Report;
use sqlx::PgPool;
use sqlx::postgres::types::PgInterval;
use sqlx::types::Json;
use uuid::Uuid;

use super::{ANSWER_LIMIT, Error, in_time};
use crate::machines::{self, ClientCertificate};

/// A report can have 4 MiB, and no page waits for this.
const SAVE_LIMIT: Duration = Duration::from_secs(10);

// NOTE: 55 minutes and not 60, because the Server can hold a request for 1 minute before the Agent asks again.
const IS_DUE: &str = "SELECT NOT EXISTS (SELECT FROM inventory.inventories
    WHERE machine_id = $1 AND reported_at > now() - interval '55 minutes' AND reported_at <= now())";

// The report whose request arrived first can be complete last, and then it changes nothing. A time in the future is from
// before somebody corrected the clock of the database, and it must not keep each new report out.
const SAVE: &str =
    "INSERT INTO inventory.inventories AS kept (machine_id, reported_at, agent_version, facts)
    VALUES ($1, clock_timestamp() - $2, $3, $4)
    ON CONFLICT (machine_id) DO UPDATE SET reported_at = excluded.reported_at,
        agent_version = excluded.agent_version, facts = excluded.facts
    WHERE kept.reported_at < excluded.reported_at OR kept.reported_at > clock_timestamp()
    RETURNING reported_at::text";

/// By the clock of the database, so a new start of the Agent or of the Server asks for no report.
pub async fn is_report_due(pool: &PgPool, machine: Uuid) -> Result<bool, Error> {
    let is_due = sqlx::query_scalar(IS_DUE).bind(machine);
    in_time(ANSWER_LIMIT, is_due.fetch_one(pool)).await
}

/// Also tells `machines` the time, in the same transaction. `machine` is the one of the certificate `shown`, and `arrived` is
/// when the request came.
pub async fn save(
    pool: &PgPool,
    machine: Uuid,
    shown: &ClientCertificate,
    arrived: Instant,
    report: &Report,
) -> Result<(), Error> {
    // NOTE: the time since then and not a time of day, because only the clock of the database counts.
    let age = i64::try_from(arrived.elapsed().as_micros()).unwrap_or(i64::MAX);
    let age = PgInterval {
        months: 0,
        days: 0,
        microseconds: age,
    };
    let save = async {
        let mut transaction = pool.begin().await?;
        let kept: Option<String> = sqlx::query_scalar(SAVE)
            .bind(machine)
            .bind(age)
            .bind(&report.agent_version)
            .bind(Json(&report.facts))
            .fetch_optional(&mut *transaction)
            .await?;
        // Without a row, a newer report is there already.
        if let Some(reported_at) = kept {
            machines::record_report(&mut transaction, machine, &reported_at).await?;
        }
        // Last, so that a revocation waits only for the commit, and no report is saved after it.
        machines::confirm(&mut transaction, shown).await?;
        transaction.commit().await?;
        Ok::<_, Error>(())
    };
    in_time(SAVE_LIMIT, save).await
}
