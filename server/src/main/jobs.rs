//! River, which runs the jobs of the modules: its own schema, the client that only inserts, and the one that works.

use std::time::Duration;

use anyhow::{Context, Result};
use riverqueue::database::{PostgresDatabase, SchemaName};
use riverqueue::migrate::PostgresMigrator;
use riverqueue::{Client, QUEUE_DEFAULT, QueueConfig, RunHandle, Workers};
use sqlx::PgPool;

use crate::vulndata::DataActivated;

const SCHEMA: &str = "river";
const IS_THERE: &str = "SELECT to_regnamespace('river') IS NOT NULL";
const CREATE: &str = "CREATE SCHEMA IF NOT EXISTS river";
/// So many Machines take turns at the runs of Grype.
const JOBS_AT_ONCE: usize = 8;
/// The first match of many Machines takes long, and River would end a job after a minute.
const JOB_LIMIT: Duration = Duration::from_secs(6 * 60 * 60);

/// Also starts the job that looks for packages without a result. NOTE: only below the lock of this Server, as the other migrations.
pub async fn prepare(pool: &PgPool) -> Result<()> {
    // Without the question, PostgreSQL gives a notice at each start.
    let is_there: bool = sqlx::query_scalar(IS_THERE).fetch_one(pool).await?;
    if !is_there {
        sqlx::query(CREATE).execute(pool).await?;
    }
    PostgresMigrator::new(pool.clone())
        .with_schema(SchemaName::new(SCHEMA)?)
        .migrate_up()
        .await
        .context("cannot apply the migrations of River")?;
    // River needs 7 hours to see that a job ended with a crash. And an older Infra had data, but matched nothing.
    inserting(pool)?.insert(DataActivated {}).await?;
    Ok(())
}

fn database(pool: &PgPool) -> Result<PostgresDatabase> {
    Ok(PostgresDatabase::new(pool.clone()).with_schema(SchemaName::new(SCHEMA)?))
}

/// The client for the modules that start a job. It never runs one.
pub fn inserting(pool: &PgPool) -> Result<Client> {
    Ok(Client::builder(database(pool)?).build()?)
}

/// Runs the jobs until somebody stops the handle.
pub fn start(pool: &PgPool, workers: Workers) -> Result<RunHandle> {
    let client = Client::builder(database(pool)?)
        .workers(workers)
        .queue(QUEUE_DEFAULT, QueueConfig::new(JOBS_AT_ONCE))
        .job_timeout(JOB_LIMIT)
        .build()?;
    Ok(client.start()?)
}
