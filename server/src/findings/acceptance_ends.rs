//! Each end of an acceptance before its end date: in an evaluation, by a person, and when the record of a Machine gets a new Agent.

use std::collections::BTreeSet;

use axum::extract::rejection::PathRejection;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::finding::{Finding, Findings};
use super::returned::Cause;
use super::{Error, in_time};
use crate::history::{self, Action, Outcome, Person, Risk, Scope};
use crate::machines;
use crate::vulndata::is_id;

/// Each row whose Finding did not end, and whether its acceptance counts.
const LIVE: &str = "SELECT acceptance_id, source_package, vulnerability_id, true FROM findings.accepted_now WHERE machine_id = $1
    UNION ALL SELECT acceptance_id, source_package, vulnerability_id, false FROM findings.returned_now WHERE machine_id = $1";
const END: &str = "UPDATE findings.accepted_findings AS one SET ended_at = now()
    FROM unnest($2::uuid[], $3::text[]) AS gone (acceptance_id, source_package)
    WHERE one.machine_id = $1 AND one.acceptance_id = gone.acceptance_id AND one.source_package = gone.source_package";
const RETURN: &str = "UPDATE findings.accepted_findings AS one SET returned_at = now(), returned_by = worse.cause
    FROM unnest($2::uuid[], $3::text[], $4::text[]) AS worse (acceptance_id, source_package, cause)
    WHERE one.machine_id = $1 AND one.acceptance_id = worse.acceptance_id AND one.source_package = worse.source_package";
/// Each one that counts of one Machine.
const RETURN_ALL: &str =
    "UPDATE findings.accepted_findings AS one SET returned_at = now(), returned_by = $2
    FROM findings.accepted_now AS current WHERE current.machine_id = $1 AND one.machine_id = current.machine_id
        AND one.acceptance_id = current.acceptance_id AND one.source_package = current.source_package";
const DECISION: &str = "SELECT reason, to_char(until, 'YYYY-MM-DD') FROM findings.acceptances
    WHERE id = $1 AND vulnerability_id = $2";
/// NOTE: a scope that is smaller than all Machines must also choose here.
const COVERED: &str =
    "SELECT DISTINCT machine_id FROM findings.accepted_now WHERE acceptance_id = $1";
const RETURN_DECISION: &str =
    "UPDATE findings.accepted_findings AS one SET returned_at = now(), returned_by = $3
    FROM findings.accepted_now AS current WHERE current.acceptance_id = $1 AND current.machine_id = ANY ($2)
        AND one.acceptance_id = current.acceptance_id AND one.machine_id = current.machine_id
        AND one.source_package = current.source_package
    RETURNING one.machine_id";

/// What an evaluation does with a row.
#[derive(Debug, Eq, PartialEq)]
enum End {
    /// The Finding ended, so the row says nothing any more.
    WithFinding,
    /// The Finding is in the Main List again.
    Returned(Cause),
}

/// The Finding that the Machine has after this step.
fn now_in<'a>(findings: &'a Findings, source: &str, id: &str) -> Option<&'a Finding> {
    let finding = findings.get(source)?.findings.get(id)?;
    (!finding.state.has_ended()).then_some(finding)
}

/// NOTE: a higher CVSS score alone is no reason, and "unknown" is the lowest severity.
fn worse(old: &Finding, new: &Finding) -> Option<Cause> {
    if new.is_exploited && !old.is_exploited {
        return Some(Cause::Exploited);
    }
    (new.severity > old.severity).then_some(Cause::Severity)
}

/// A Finding that ended in one step and is there again after the next one came back, so its row ends too.
fn end_of(steps: &[&Findings], source: &str, id: &str, is_accepted: bool) -> Option<End> {
    let findings = steps.iter().map(|step| now_in(step, source, id));
    let Some(findings) = findings.collect::<Option<Vec<_>>>() else {
        return Some(End::WithFinding);
    };
    let pairs = findings.iter().zip(findings.iter().skip(1));
    let causes = pairs.filter_map(|(old, new)| worse(old, new));
    causes.min().filter(|_| is_accepted).map(End::Returned)
}

/// Ends each row whose Finding ended, and each acceptance whose Finding got worse. The first step is the earlier Findings.
/// NOTE: call it in the transaction that has the lock of the Machine. Without a row, it only reads.
pub async fn end_in_evaluation(
    connection: &mut PgConnection,
    machine: Uuid,
    steps: &[&Findings],
) -> Result<(), Error> {
    let live = sqlx::query_as(LIVE).bind(machine);
    let live: Vec<(Uuid, String, String, bool)> = live.fetch_all(&mut *connection).await?;
    let mut gone = (Vec::new(), Vec::new());
    let mut back = (Vec::new(), Vec::new(), Vec::new());
    for (acceptance, source, id, is_accepted) in live {
        match end_of(steps, &source, &id, is_accepted) {
            None => {}
            Some(End::WithFinding) => {
                gone.0.push(acceptance);
                gone.1.push(source);
            }
            Some(End::Returned(cause)) => {
                back.0.push(acceptance);
                back.1.push(source);
                back.2.push(cause.word());
            }
        }
    }
    if !gone.0.is_empty() {
        let end = sqlx::query(END).bind(machine).bind(gone.0).bind(gone.1);
        end.execute(&mut *connection).await?;
    }
    if !back.0.is_empty() {
        let end = sqlx::query(RETURN).bind(machine).bind(back.0);
        let end = end.bind(back.1).bind(back.2);
        end.execute(connection).await?;
    }
    Ok(())
}

/// The record of this Machine has a new Agent, so nobody decided about what is there now.
/// NOTE: call it in the transaction that has the lock of the Machine.
pub async fn end_for_new_agent(connection: &mut PgConnection, machine: Uuid) -> Result<(), Error> {
    let end = sqlx::query(RETURN_ALL).bind(machine);
    let end = end.bind(Cause::RecordContinued.word());
    end.execute(connection).await?;
    Ok(())
}

async fn save_end(pool: &PgPool, person: Person, id: &str, acceptance: Uuid) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    let decision = sqlx::query_as(DECISION).bind(acceptance).bind(id);
    let decision: Option<(String, String)> = decision.fetch_optional(&mut *transaction).await?;
    let (reason, until) = decision.ok_or(Error::NoAcceptance)?;
    let covered = sqlx::query_scalar(COVERED).bind(acceptance);
    let covered: Vec<Uuid> = covered.fetch_all(&mut *transaction).await?;
    // First the Machines, as in an evaluation. The next statement then sees what each transaction before it saved.
    let machines = machines::hold_all(&mut transaction, &covered).await?;
    let ended = sqlx::query_scalar(RETURN_DECISION).bind(acceptance);
    let ended = ended.bind(&machines).bind(Cause::Person.word());
    let ended: Vec<Uuid> = ended.fetch_all(&mut *transaction).await?;
    let ended: BTreeSet<_> = ended.into_iter().collect();
    if ended.is_empty() {
        return Ok(());
    }
    let ended: Vec<_> = ended.into_iter().collect();
    let risk = Risk {
        vulnerability: id,
        reason: &reason,
        until: &until,
    };
    let outcome = Outcome::DoneToRisk(&ended, risk);
    history::record(&mut transaction, Action::RiskEnded, person, outcome).await?;
    Ok(transaction.commit().await?)
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn end_now(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    Extension(person): Extension<Person>,
    address: Result<Path<(String, String)>, PathRejection>,
) -> Result<StatusCode, Error> {
    let Path((id, acceptance)) = address.map_err(|_| Error::NoAcceptance)?;
    let acceptance = Uuid::parse_str(&acceptance).ok().filter(|_| is_id(&id));
    let acceptance = acceptance.ok_or(Error::NoAcceptance)?;
    in_time(save_end(&pool, person, &id, acceptance)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;
