//! When the Server ran with its database. Only in this time can a Machine miss a report.

use std::convert::Infallible;
use std::time::Duration;

use sqlx::{PgExecutor, PgPool};
use tokio::time::sleep;

use super::{Error, in_time};

const RECORD_INTERVAL: Duration = Duration::from_secs(30);

// NOTE: `list.rs` has the same 90 s, for an absence that is not recorded yet. One statement, so that no absence gets lost.
// A clock that was ahead and that somebody corrected leaves absences in the future, and they would hide a silent Machine.
const RECORD: &str = "WITH shortened AS (
        UPDATE machines.server_absences SET ended_at = now() WHERE began_at < now() AND ended_at > now()
    ), impossible AS (
        DELETE FROM machines.server_absences WHERE began_at >= now()
    ), absence AS (
        INSERT INTO machines.server_absences (began_at, ended_at)
        SELECT seen_at, now() FROM machines.server_presence WHERE seen_at < now() - interval '90 seconds'
        ON CONFLICT (began_at) DO NOTHING)
    INSERT INTO machines.server_presence (seen_at) VALUES (now())
    ON CONFLICT ((true)) DO UPDATE SET seen_at = excluded.seen_at";

/// Writes that the Server is there, and the absence before this, if there was one.
pub async fn record(database: impl PgExecutor<'_>) -> Result<(), Error> {
    sqlx::query(RECORD).execute(database).await?;
    Ok(())
}

/// Records the presence until the program ends.
pub async fn keep(pool: &PgPool) -> Infallible {
    let mut is_failing = false;
    loop {
        sleep(RECORD_INTERVAL).await;
        let recorded = in_time(record(pool)).await;
        match &recorded {
            Ok(()) if is_failing => tracing::info!("the Server records its presence again"),
            Err(error) if !is_failing => {
                tracing::warn!(cause = %error, "the Server cannot record its presence");
            }
            _ => {}
        }
        is_failing = recorded.is_err();
    }
}

#[cfg(test)]
mod tests;
