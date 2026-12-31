//! The two jobs between a report, the Vulnerability Data and the Findings: match and evaluate one Machine, and all of them.

use riverqueue::{
    BoxError, InsertOpts, Job, WorkCancelled, WorkContext, WorkOutcome, Worker, Workers,
};
use sqlx::PgPool;
use uuid::Uuid;

use super::saved::{Assessed, Steps};
use super::turns::Turns;
use super::{Error, lists, saved};
use crate::inventory::{self, ReportSaved, Reported, Software};
use crate::machines;
use crate::vulndata::{DataActivated, VulnerabilityData};

#[derive(Clone)]
struct Jobs {
    pool: PgPool,
    data: VulnerabilityData,
    turns: Turns,
}

/// All jobs of this module, for the one client that works.
pub fn workers(pool: PgPool, data: VulnerabilityData) -> Result<Workers, riverqueue::Error> {
    let turns = Turns::default();
    let jobs = Jobs { pool, data, turns };
    let mut workers = Workers::new();
    workers.add::<ReportSaved, _>(jobs.clone())?;
    workers.add::<DataActivated, _>(jobs)?;
    Ok(workers)
}

impl Worker<ReportSaved> for Jobs {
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

impl Worker<DataActivated> for Jobs {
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

impl Jobs {
    async fn match_machine(&self, machine: Uuid) -> Result<(), Error> {
        let Some(mut turn) = self.turns.begin(machine) else {
            return Ok(());
        };
        loop {
            // Somebody can remove a Machine, and its report stays.
            if !machines::is_known(&self.pool, machine).await? {
                return Ok(());
            }
            // The report can have moved to another record since then.
            if let Some(report) = inventory::last_report(&self.pool, machine).await? {
                self.match_and_evaluate(machine, &report).await?;
            } else {
                saved::forget_evaluation(&self.pool, machine).await?;
            }
            if !turn.has_news() {
                return Ok(());
            }
        }
    }

    /// New data and a new report are two steps, and the data comes first with the last evaluated Inventory.
    async fn match_and_evaluate(&self, machine: Uuid, report: &Reported) -> Result<(), Error> {
        // Only the turn of this Machine changes it, so it is still the last one at the end.
        let last_data = saved::last_data(&self.pool, machine).await?;
        let Some(current) = self.assess(&report.software).await? else {
            return Ok(());
        };
        let data = current.assessment.data_version;
        // Without an evaluation, nobody knows which data the evaluated Inventory had.
        let is_data_new =
            last_data.map_or_else(|| report.evaluated.is_some(), |last_data| last_data != data);
        let is_report_new = report.evaluated.is_none_or(|last| !last.is_this_report);
        let has_older = report.evaluated.is_some_and(|last| !last.has_these_facts);
        let older = if is_data_new && is_report_new && has_older {
            inventory::evaluated_software(&self.pool, machine).await?
        } else {
            None
        };
        let older = match &older {
            Some(software) => match self.assess(software).await? {
                Some(older) if older.assessment.data_version == data => Some(older),
                // Newer data came between the two matches, and its own job does both steps.
                _ => return Ok(()),
            },
            None => None,
        };
        let steps = Steps {
            data: is_data_new.then(|| older.as_ref().unwrap_or(&current)),
            report: (is_report_new || !is_data_new).then_some(&current),
        };
        saved::save_evaluation(&self.pool, machine, report, &steps).await
    }

    /// `None` without each result. Then the last evaluation stays, and the activation of the data starts this again.
    async fn assess<'a>(&self, software: &'a Software) -> Result<Option<Assessed<'a>>, Error> {
        let packages: Vec<_> = software.of_vendor().cloned().collect();
        let system = &software.system;
        self.data.match_packages(system, &packages).await?;
        let assessment = self.data.assessment(system, &packages).await?;
        Ok(assessment.map(|assessment| Assessed {
            software,
            assessment,
        }))
    }

    async fn match_each_machine(&self, context: &WorkContext) -> Result<(), Error> {
        self.data.remove_old_results().await?;
        lists::remove_old_lists(&self.pool).await?;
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
