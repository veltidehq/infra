//! The rows of an evaluation: the Findings of a Machine, one change for each group that came or went, and what the lists of
//! the pages need. An evaluation without news writes nothing.

use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::Error;
use super::evaluate::{Evaluation, Findings, State, evaluate};
use super::fix::Update;
use super::lists::{Digest, Entry, Lists};
use super::rows::{Rows, load, rows_of};
use crate::inventory::{Software, SystemRelease, release_of};
use crate::machines;
use crate::vulndata::{Assessment, Severity, source_in_data};

const BEFORE: &str = "SELECT data_version_id, is_release_ended FROM findings.evaluations WHERE machine_id = $1 FOR UPDATE";
const NOW: &str = "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')";
const SAVE_FINDINGS: &str = "INSERT INTO findings.findings
        (machine_id, source_package, state, open_since, packages, list_id)
    SELECT $1, source_package, 'open', open_since::timestamptz, packages, list_id
    FROM unnest($2::text[], $3::text[], $4::jsonb[], $5::bigint[]) AS new (source_package, open_since, packages, list_id)
    ON CONFLICT (machine_id, source_package, state, open_since)
        DO UPDATE SET packages = excluded.packages, list_id = excluded.list_id";
const END_FINDINGS: &str = "DELETE FROM findings.findings AS finding
    USING unnest($2::text[], $3::text[]) AS gone (source_package, open_since)
    WHERE finding.machine_id = $1 AND finding.source_package = gone.source_package
        AND finding.open_since = gone.open_since::timestamptz";
const SAVE_CHANGES: &str = "INSERT INTO findings.changes
        (id, machine_id, source_package, old_state, new_state, cause, data_version_id, list_id)
    SELECT id, $1, source_package, CASE WHEN is_new THEN NULL ELSE 'open' END, CASE WHEN is_new THEN 'open' END, $2, $3, list_id
    FROM unnest($4::uuid[], $5::text[], $6::boolean[], $7::bigint[]) AS new (id, source_package, is_new, list_id)";
const SAVE_EVALUATION: &str = "INSERT INTO findings.evaluations AS last (machine_id, data_version_id, state,
        is_release_ended, finding_count, no_data_count, match_failed_count, updates, update_count, system, release)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
    ON CONFLICT (machine_id) DO UPDATE SET data_version_id = excluded.data_version_id, state = excluded.state,
        is_release_ended = excluded.is_release_ended, finding_count = excluded.finding_count,
        no_data_count = excluded.no_data_count, match_failed_count = excluded.match_failed_count,
        updates = excluded.updates, update_count = excluded.update_count,
        system = excluded.system, release = excluded.release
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

/// Evaluates a Machine and saves the result in one transaction. NOTE: only in the turn of the Machine.
pub async fn save_evaluation(
    pool: &PgPool,
    machine: Uuid,
    software: &Software,
    assessment: &Assessment,
) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    let before = sqlx::query_as(BEFORE).bind(machine);
    let before: Option<(Option<Uuid>, bool)> = before.fetch_optional(&mut *transaction).await?;
    if !machines::is_known(&mut *transaction, machine).await? {
        return Ok(());
    }
    let now: String = sqlx::query_scalar(NOW).fetch_one(&mut *transaction).await?;
    let (earlier, rows) = load(&mut *transaction, machine).await?;
    let source_of = |package: &_| source_in_data(&software.system, package);
    let evaluation = evaluate(&earlier, software, &assessment.answers, source_of, &now);
    let has_new_data = before.is_some_and(|(version, _)| version != assessment.data_version);
    // Without a package of the vendor, the last answer stays.
    let was_ended = before.is_some_and(|(_, is_ended)| is_ended);
    let is_ended = assessment.is_release_ended.unwrap_or(was_ended);
    let cause = if has_new_data {
        "new_data"
    } else {
        "outside_infra"
    };

    let mut lists = Lists::default();
    let new_rows = rows_of(&evaluation.findings, &mut lists)?;
    let changes = changes(&earlier, &evaluation.findings, &mut lists)?;
    let updates = evaluation.updates.as_deref();
    let updates = updates.map(|updates| with_lists(updates, &evaluation.findings, &mut lists));
    let updates = updates.transpose()?;
    let ids = lists.save(&mut transaction).await?;
    let id_of = |digest: &Digest| {
        let id = ids.get(digest).copied();
        id.ok_or_else(|| Error::Database("a list has no ID".to_owned()))
    };

    save_rows(&mut transaction, machine, &rows, &new_rows, id_of).await?;
    if !changes.is_empty() {
        let new_ids: Vec<_> = changes.iter().map(|_| Uuid::now_v7()).collect();
        let sources: Vec<_> = changes.iter().map(|one| one.source).collect();
        let are_new: Vec<_> = changes.iter().map(|one| one.is_new).collect();
        let list_ids = changes.iter().map(|one| id_of(&one.list));
        sqlx::query(SAVE_CHANGES)
            .bind(machine)
            .bind(cause)
            .bind(assessment.data_version)
            .bind(new_ids)
            .bind(sources)
            .bind(are_new)
            .bind(list_ids.collect::<Result<Vec<_>, _>>()?)
            .execute(&mut *transaction)
            .await?;
    }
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

async fn save_rows(
    connection: &mut PgConnection,
    machine: Uuid,
    before: &Rows,
    now: &Rows,
    id_of: impl Fn(&Digest) -> Result<i64, Error>,
) -> Result<(), Error> {
    let changed: Vec<_> = now
        .iter()
        .filter(|(key, row)| before.get(*key) != Some(row))
        .collect();
    if !changed.is_empty() {
        let (sources, dates): (Vec<_>, Vec<_>) = changed
            .iter()
            .map(|((source, since), _)| (source.as_str(), since.as_str()))
            .unzip();
        let packages: Vec<_> = changed
            .iter()
            .map(|(_, (packages, _))| Json(packages))
            .collect();
        let list_ids = changed.iter().map(|(_, (_, list))| id_of(list));
        sqlx::query(SAVE_FINDINGS)
            .bind(machine)
            .bind(sources)
            .bind(dates)
            .bind(packages)
            .bind(list_ids.collect::<Result<Vec<_>, _>>()?)
            .execute(&mut *connection)
            .await?;
    }
    let gone = before.keys().filter(|key| !now.contains_key(*key));
    let (sources, dates): (Vec<_>, Vec<_>) = gone
        .map(|(source, since)| (source.as_str(), since.as_str()))
        .unzip();
    if !sources.is_empty() {
        let end = sqlx::query(END_FINDINGS)
            .bind(machine)
            .bind(sources)
            .bind(dates);
        end.execute(connection).await?;
    }
    Ok(())
}

/// The Findings of one source package that came or went together.
struct Change<'a> {
    source: &'a str,
    is_new: bool,
    list: Digest,
}

fn changes<'a>(
    earlier: &'a Findings,
    now: &'a Findings,
    lists: &mut Lists,
) -> Result<Vec<Change<'a>>, Error> {
    let mut changes = Vec::new();
    for (is_new, from, to) in [(true, earlier, now), (false, now, earlier)] {
        for (source, of_source) in to {
            let others = from.get(source).map(|one| &one.findings);
            let is_other = |id: &String| others.is_none_or(|others| !others.contains_key(id));
            let entries = of_source.findings.iter().filter(|(id, _)| is_other(id));
            let entries: Vec<_> = entries.map(|(id, one)| Entry::of(id, one)).collect();
            if !entries.is_empty() {
                let list = lists.add(&entries)?;
                changes.push(Change {
                    source,
                    is_new,
                    list,
                });
            }
        }
    }
    Ok(changes)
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
    let findings = evaluation.findings.values().map(|one| one.findings.len());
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
