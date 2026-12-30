//! The two jobs between a report, the Vulnerability Data and later the Findings: match one Machine, and all of them.

mod turns;

use std::fmt;

use riverqueue::{
    BoxError, InsertOpts, Job, WorkCancelled, WorkContext, WorkOutcome, Worker, Workers,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::inventory::{self, ReportSaved};
use crate::vulndata::{self, DataActivated, VulnerabilityData};
use turns::Turns;

/// Why a job did not end. River keeps the text, so it has no part of a report.
#[derive(Debug)]
pub enum Error {
    Inventory(inventory::Error),
    Data(vulndata::Error),
    Jobs(riverqueue::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inventory(error) => error.fmt(formatter),
            Self::Data(error) => error.fmt(formatter),
            Self::Jobs(error) => write!(formatter, "River failed: {error}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<inventory::Error> for Error {
    fn from(error: inventory::Error) -> Self {
        Self::Inventory(error)
    }
}

impl From<vulndata::Error> for Error {
    fn from(error: vulndata::Error) -> Self {
        Self::Data(error)
    }
}

impl From<riverqueue::Error> for Error {
    fn from(error: riverqueue::Error) -> Self {
        Self::Jobs(error)
    }
}

#[derive(Clone)]
struct Findings {
    pool: PgPool,
    data: VulnerabilityData,
    turns: Turns,
}

/// All jobs of this module, for the one client that works.
pub fn workers(pool: PgPool, data: VulnerabilityData) -> Result<Workers, riverqueue::Error> {
    let turns = Turns::default();
    let findings = Findings { pool, data, turns };
    let mut workers = Workers::new();
    workers.add::<ReportSaved, _>(findings.clone())?;
    workers.add::<DataActivated, _>(findings)?;
    Ok(workers)
}

impl Worker<ReportSaved> for Findings {
    type Error = BoxError;

    async fn work(
        &self,
        context: WorkContext,
        job: Job<ReportSaved>,
    ) -> Result<WorkOutcome, BoxError> {
        let machine = job.args.machine;
        let ended = until_a_stop(&context, self.match_machine(machine)).await;
        if let Some(Err(cause)) = &ended {
            tracing::warn!(%machine, %cause, "a match did not end, and Infra tries again");
        }
        outcome_of(ended)
    }
}

impl Worker<DataActivated> for Findings {
    type Error = BoxError;

    async fn work(
        &self,
        context: WorkContext,
        _: Job<DataActivated>,
    ) -> Result<WorkOutcome, BoxError> {
        let ended = until_a_stop(&context, self.match_each_machine(&context)).await;
        if let Some(Err(cause)) = &ended {
            tracing::warn!(%cause, "the matches for new data did not start, and Infra tries again");
        }
        outcome_of(ended)
    }
}

impl Findings {
    async fn match_machine(&self, machine: Uuid) -> Result<(), Error> {
        let Some(mut turn) = self.turns.begin(machine) else {
            return Ok(());
        };
        loop {
            // The report can have moved to another record since then.
            if let Some(software) = inventory::software(&self.pool, machine).await? {
                let (system, packages) = (&software.system, &software.packages);
                self.data.match_packages(system, packages).await?;
            }
            if !turn.has_news() {
                return Ok(());
            }
        }
    }

    async fn match_each_machine(&self, context: &WorkContext) -> Result<(), Error> {
        self.data.remove_old_results().await?;
        let machines = inventory::machines_with_report(&self.pool).await?;
        // River refuses an empty list, and each job of River has its client.
        let (false, Some(client)) = (machines.is_empty(), context.client()) else {
            return Ok(());
        };
        let jobs = machines.into_iter();
        let jobs = jobs.map(|machine| (ReportSaved { machine }, InsertOpts::default()));
        client.insert_many(jobs).await?;
        Ok(())
    }
}

/// `None` when the Server stops first. The end of the work also ends Grype.
async fn until_a_stop<T>(context: &WorkContext, work: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        () = context.cancellation_token().cancelled() => None,
        ended = work => Some(ended),
    }
}

/// After a stop, the job is there for the next start, as if it did not run.
fn outcome_of(ended: Option<Result<(), Error>>) -> Result<WorkOutcome, BoxError> {
    ended.ok_or(WorkCancelled)??;
    Ok(WorkOutcome::Complete)
}
