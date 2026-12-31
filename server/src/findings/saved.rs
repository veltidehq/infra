//! An evaluation of a Machine in one transaction: its Findings, one change for each group that came or went, and what the lists of the
//! pages need. An evaluation without news writes nothing.

use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::Error;
use super::changed::changes;
use super::ended::fixed_dates;
use super::evaluate::{Evaluation, State, evaluate};
use super::finding::Findings;
use super::fix::Update;
use super::lists::{Digest, Entry, Lists, id_in};
use super::rows::{load, rows_of};
use super::written::{Because, Cause, moment, save_changes, save_rows};
use crate::inventory::{Software, SystemRelease, release_of};
use crate::machines;
use crate::vulndata::{Assessment, Severity, source_in_data};

const BEFORE: &str = "SELECT data_version_id, is_release_ended FROM findings.evaluations WHERE machine_id = $1 FOR UPDATE";
const SAVE_EVALUATION: &str = "INSERT INTO findings.evaluations AS last (machine_id, data_version_id, state,
        is_release_ended, finding_count, no_data_count, match_failed_count, updates, update_count, system, release, restart)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
    ON CONFLICT (machine_id) DO UPDATE SET data_version_id = excluded.data_version_id, state = excluded.state,
        is_release_ended = excluded.is_release_ended, finding_count = excluded.finding_count,
        no_data_count = excluded.no_data_count, match_failed_count = excluded.match_failed_count,
        updates = excluded.updates, update_count = excluded.update_count,
        system = excluded.system, release = excluded.release, restart = excluded.restart
    WHERE last IS DISTINCT FROM excluded";
const FORGET: &str = "DELETE FROM findings.evaluations WHERE machine_id = $1";

/// An offered update as the database has it. The one with the most serious Finding is first.
#[derive(Deserialize, Serialize)]
pub struct SavedUpdate {
    pub name: String,
    pub architecture: String,
    pub installed_versions: Vec<String>,
    pub offered_version: String,
    pub is_held: bool,
    pub is_assessed: bool,
    pub source_package: String,
    pub finding_count: usize,
    /// The Findings that it closes. `None` when it closes none.
    pub list_id: Option<i64>,
}

/// Evaluates a Machine and saves the result in one transaction. `reported_at` is the time of the report with this software.
/// NOTE: only in the turn of the Machine.
pub async fn save_evaluation(
    pool: &PgPool,
    machine: Uuid,
    software: &Software,
    reported_at: &str,
    assessment: &Assessment,
) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    // First the Machine, as in the transaction of its end. Then nobody can remove it before the commit.
    if !machines::hold(&mut transaction, machine).await? {
        return Ok(());
    }
    let before = sqlx::query_as(BEFORE).bind(machine);
    let before: Option<(Option<Uuid>, bool)> = before.fetch_optional(&mut *transaction).await?;
    let now = moment(&mut transaction).await?;
    let (earlier, rows) = load(&mut *transaction, machine).await?;
    let fixed: Vec<_> = fixed_dates(&earlier).into_iter().collect();
    let proof = machines::proof_of(&mut transaction, machine, reported_at, &fixed).await?;
    let source_of = |package: &_| source_in_data(&software.system, package);
    let answers = &assessment.answers;
    let evaluation = evaluate(&earlier, software, answers, source_of, &proof, &now);
    let has_new_data = before.is_some_and(|(version, _)| version != assessment.data_version);
    // Without a package of the vendor, the last answer stays.
    let was_ended = before.is_some_and(|(_, is_ended)| is_ended);
    let is_ended = assessment.is_release_ended.unwrap_or(was_ended);
    let cause = if has_new_data {
        Cause::NewData
    } else {
        Cause::OutsideInfra
    };

    let mut lists = Lists::default();
    let new_rows = rows_of(&evaluation.findings, &mut lists)?;
    let changes = changes(&earlier, &evaluation.findings, &mut lists)?;
    let updates = evaluation.updates.as_deref();
    let updates = updates.map(|updates| with_lists(updates, &evaluation.findings, &mut lists));
    let updates = updates.transpose()?;
    let ids = lists.save(&mut transaction).await?;
    let id_of = |digest: &Digest| id_in(&ids, digest);

    save_rows(&mut transaction, machine, &rows, &new_rows, id_of).await?;
    let because = Because {
        cause,
        data_version: assessment.data_version,
    };
    save_changes(&mut transaction, machine, &changes, because, id_of).await?;
    let updates = updates.map(|updates| {
        let with_id = |(mut update, list): (SavedUpdate, Option<Digest>)| {
            update.list_id = list.as_ref().map(id_of).transpose()?;
            Ok::<_, Error>(update)
        };
        updates
            .into_iter()
            .map(with_id)
            .collect::<Result<Vec<_>, _>>()
    });
    let state = SavedState {
        data_version: assessment.data_version,
        is_release_ended: is_ended,
        release: release_of(&software.system),
        updates: updates.transpose()?,
    };
    save_state(&mut transaction, machine, &evaluation, state).await?;
    Ok(transaction.commit().await?)
}

fn with_lists(
    updates: &[Update],
    findings: &Findings,
    lists: &mut Lists,
) -> Result<Vec<(SavedUpdate, Option<Digest>)>, Error> {
    let mut all = Vec::new();
    for update in updates {
        let of_source = findings.get(&update.source);
        let closed = update.closes.iter().filter_map(|id| {
            let finding = of_source?.findings.get(id)?;
            Some(Entry::of(id, finding))
        });
        let closed: Vec<_> = closed.collect();
        let worst: Option<(bool, Severity)> = closed
            .iter()
            .map(|one| (one.is_exploited, one.severity))
            .max();
        let saved = SavedUpdate {
            name: update.name.clone(),
            architecture: update.architecture.clone(),
            installed_versions: update.installed_versions.clone(),
            offered_version: update.offered_version.clone(),
            is_held: update.is_held,
            is_assessed: update.is_assessed,
            source_package: update.source.clone(),
            finding_count: closed.len(),
            list_id: None,
        };
        let list = (!closed.is_empty())
            .then(|| lists.add(&closed))
            .transpose()?;
        all.push((worst, saved, list));
    }
    // The updates come in the order of their names, and this keeps it.
    all.sort_by_key(|(worst, ..)| std::cmp::Reverse(*worst));
    Ok(all
        .into_iter()
        .map(|(_, saved, list)| (saved, list))
        .collect())
}

/// What the row of a Machine has besides its evaluation.
struct SavedState {
    data_version: Option<Uuid>,
    is_release_ended: bool,
    release: Option<SystemRelease>,
    updates: Option<Vec<SavedUpdate>>,
}

async fn save_state(
    connection: &mut PgConnection,
    machine: Uuid,
    evaluation: &Evaluation,
    saved: SavedState,
) -> Result<(), Error> {
    let state = match evaluation.state {
        State::Assessed => "assessed",
        State::NoData => "no_data",
        State::NoPackages => "no_packages",
    };
    let findings = evaluation.findings.values();
    let findings = findings.map(|one| {
        let now = one.findings.values().filter(|one| !one.state.has_ended());
        now.count()
    });
    let updates = saved.updates.as_ref();
    let (system, release) = saved.release.map(|one| (one.system, one.release)).unzip();
    let count = |number: usize| i32::try_from(number).unwrap_or(i32::MAX);
    sqlx::query(SAVE_EVALUATION)
        .bind(machine)
        .bind(saved.data_version)
        .bind(state)
        .bind(saved.is_release_ended)
        .bind(count(findings.sum()))
        .bind(count(evaluation.not_assessed.no_data))
        .bind(count(evaluation.not_assessed.match_failed))
        .bind(updates.map(Json))
        .bind(updates.map(|updates| count(updates.len())))
        .bind(system)
        .bind(release)
        .bind(evaluation.restart.as_ref().map(Json))
        .execute(connection)
        .await?;
    Ok(())
}

/// A Machine without a report waits again. Its Findings stay, because no answer ended them.
pub async fn forget_evaluation(pool: &PgPool, machine: Uuid) -> Result<(), Error> {
    sqlx::query(FORGET).bind(machine).execute(pool).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
