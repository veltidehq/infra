//! The two jobs between a report, the Vulnerability Data and later the Findings: match one Machine, and all of them.

use std::error::Error;

use riverqueue::{Job, WorkCancelled, WorkContext, WorkOutcome, Worker, Workers};
use sqlx::PgPool;
use uuid::Uuid;

use crate::inventory::{self, ReportSaved};
use crate::vulndata::{DataActivated, VulnerabilityData};

type JobError = Box<dyn Error + Send + Sync>;

#[derive(Clone)]
struct Findings {
    pool: PgPool,
    data: VulnerabilityData,
}

/// All jobs of this module, for the one client that works.
pub fn workers(pool: PgPool, data: VulnerabilityData) -> Result<Workers, riverqueue::Error> {
    let findings = Findings { pool, data };
    let mut workers = Workers::new();
    workers.add::<ReportSaved, _>(findings.clone())?;
    workers.add::<DataActivated, _>(findings)?;
    Ok(workers)
}

impl Worker<ReportSaved> for Findings {
    type Error = JobError;

    async fn work(
        &self,
        context: WorkContext,
        job: Job<ReportSaved>,
    ) -> Result<WorkOutcome, JobError> {
        let machine = job.args.machine;
        let ended = until_a_stop(&context, self.match_machine(machine)).await;
        if let Some(Err(cause)) = &ended {
            tracing::warn!(%machine, %cause, "a match did not end, and Infra tries again");
        }
        outcome_of(ended)
    }
}

impl Worker<DataActivated> for Findings {
    type Error = JobError;

    async fn work(
        &self,
        context: WorkContext,
        _: Job<DataActivated>,
    ) -> Result<WorkOutcome, JobError> {
        let ended = until_a_stop(&context, self.match_each_machine(&context)).await;
        if let Some(Err(cause)) = &ended {
            tracing::warn!(%cause, "the matches for new data did not start, and Infra tries again");
        }
        outcome_of(ended)
    }
}

impl Findings {
    async fn match_machine(&self, machine: Uuid) -> Result<(), JobError> {
        // The report can have moved to another record since then.
        let Some(software) = inventory::software(&self.pool, machine).await? else {
            return Ok(());
        };
        let matched = self
            .data
            .match_packages(&software.system, &software.packages);
        Ok(matched.await?)
    }

    async fn match_each_machine(&self, context: &WorkContext) -> Result<(), JobError> {
        self.data.remove_old_results().await?;
        let client = context.client().ok_or("the job has no client")?;
        let machines = inventory::machines_with_report(&self.pool).await?;
        let mut transaction = self.pool.begin().await?;
        for machine in machines {
            let insert = client.insert(ReportSaved { machine });
            insert.tx(&mut transaction).await?;
        }
        Ok(transaction.commit().await?)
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
fn outcome_of(ended: Option<Result<(), JobError>>) -> Result<WorkOutcome, JobError> {
    ended.unwrap_or_else(|| Err(WorkCancelled.into()))?;
    Ok(WorkOutcome::Complete)
}
