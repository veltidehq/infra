//! The database lock that only one Server can hold, the migrations below it, and the way back after a loss.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{ConnectOptions, Connection};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

use crate::DATABASE_LIMIT;

/// The key of the advisory lock that only one Server can hold. A changed key lets two versions run together.
const LOCK_KEY: i64 = 0x494E_4652;
const LOCK_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const LOCK_ANSWER_LIMIT: Duration = Duration::from_secs(2);
/// PostgreSQL ends the session about 25 s after the host of the Server disappears, and the lock with it.
const LOCK_KEEPALIVE: &str = "SET tcp_keepalives_idle = 10; \
    SET tcp_keepalives_interval = 5; SET tcp_keepalives_count = 3";
const LOCK_HELD_BY_SESSION: &str = "SELECT EXISTS (SELECT 1 FROM pg_locks \
    JOIN pg_stat_activity USING (pid) WHERE locktype = 'advisory' AND granted AND application_name = $1)";

enum LockAttempt {
    Taken(PgConnection),
    /// PostgreSQL has not yet ended the lost session of this process, so no other Server can have the lock.
    HeldByLostSession,
    HeldByAnotherServer,
}

/// The migrations use the connection of the lock, so they can never run without it.
pub async fn lock_and_migrate(options: &PgConnectOptions) -> Result<PgConnection> {
    let LockAttempt::Taken(mut connection) = try_lock(options).await? else {
        return Err(another_server());
    };
    tracing::info!("the Server has the database lock");
    // Without a time limit, because a migration of much data can take long.
    tracing::info!("database migrations start");
    sqlx::migrate!()
        .run(&mut connection)
        .await
        .context("cannot apply the database migrations")?;
    tracing::info!("database migrations are applied");
    Ok(connection)
}

async fn try_lock(options: &PgConnectOptions) -> Result<LockAttempt> {
    connect_in_time(connect_and_lock(options)).await
}

pub async fn connect_in_time<T>(connecting: impl Future<Output = sqlx::Result<T>>) -> Result<T> {
    timeout(DATABASE_LIMIT, connecting)
        .await
        .map_err(|_| anyhow!("no answer in {} s", DATABASE_LIMIT.as_secs()))
        .and_then(|answer| answer.map_err(|error| anyhow!("{error}")))
        .context("cannot connect to the database")
}

/// Uses a direct connection: a pool reports a refused connection or a wrong password only as a timeout.
async fn connect_and_lock(options: &PgConnectOptions) -> sqlx::Result<LockAttempt> {
    let mut connection = options.connect().await?;
    sqlx::raw_sql(LOCK_KEEPALIVE)
        .execute(&mut connection)
        .await?;
    // Asked before the lock, because the lost session can end between the two questions.
    let lost_session_holds: bool = sqlx::query_scalar(LOCK_HELD_BY_SESSION)
        .bind(options.get_application_name())
        .fetch_one(&mut connection)
        .await?;
    let taken: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(LOCK_KEY)
        .fetch_one(&mut connection)
        .await?;
    Ok(match (taken, lost_session_holds) {
        (true, _) => LockAttempt::Taken(connection),
        (false, true) => LockAttempt::HeldByLostSession,
        (false, false) => LockAttempt::HeldByAnotherServer,
    })
}

fn another_server() -> anyhow::Error {
    anyhow!("another Infra Server holds the database lock")
}

/// Takes the lock again after each loss. It ends only when another Server has the lock.
pub async fn keep_lock(
    mut connection: PgConnection,
    options: &PgConnectOptions,
    state: &watch::Sender<bool>,
) -> anyhow::Error {
    loop {
        sleep(LOCK_CHECK_INTERVAL).await;
        let cause = match timeout(LOCK_ANSWER_LIMIT, connection.ping()).await {
            Ok(Ok(())) => continue,
            Ok(Err(error)) => error.to_string(),
            Err(_) => "no answer".to_owned(),
        };
        state.send_replace(false);
        tracing::warn!(cause, "the Server lost the database lock");
        // NOTE: an open socket would keep the lost session, and its lock, alive.
        drop(connection);
        connection = match take_lock_again(options).await {
            Ok(connection) => connection,
            Err(error) => return error,
        };
        state.send_replace(true);
        tracing::info!("the Server has the database lock again");
    }
}

async fn take_lock_again(options: &PgConnectOptions) -> Result<PgConnection> {
    let mut last_cause = String::new();
    loop {
        let cause = match try_lock(options).await {
            Ok(LockAttempt::Taken(connection)) => return Ok(connection),
            Ok(LockAttempt::HeldByAnotherServer) => return Err(another_server()),
            Ok(LockAttempt::HeldByLostSession) => "the lost session still holds it".to_owned(),
            Err(error) => format!("{error:#}"),
        };
        if cause != last_cause {
            tracing::warn!(cause, "the Server cannot take the database lock yet");
            last_cause = cause;
        }
        sleep(LOCK_CHECK_INTERVAL).await;
    }
}
