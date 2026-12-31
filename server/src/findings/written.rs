//! How the Findings of a Machine and their changes go to the database, after an evaluation and at the end of the Machine.

use sqlx::PgConnection;
use sqlx::types::Json;
use uuid::Uuid;

use super::Error;
use super::changed::Change;
use super::lists::Digest;
use super::rows::{Key, Rows};
use super::state::FindingState;

const NOW: &str = "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')";
const SAVE_FINDINGS: &str = "INSERT INTO findings.findings
        (machine_id, source_package, state, since, packages, list_id)
    SELECT $1, source_package, state, since::timestamptz, packages, list_id
    FROM unnest($2::text[], $3::text[], $4::text[], $5::jsonb[], $6::bigint[])
        AS new (source_package, state, since, packages, list_id)
    ON CONFLICT (machine_id, source_package, state, since)
        DO UPDATE SET packages = excluded.packages, list_id = excluded.list_id";
const END_FINDINGS: &str = "DELETE FROM findings.findings AS finding
    USING unnest($2::text[], $3::text[], $4::text[]) AS gone (source_package, state, since)
    WHERE finding.machine_id = $1 AND finding.source_package = gone.source_package AND finding.state = gone.state
        AND finding.since = gone.since::timestamptz";
const SAVE_CHANGES: &str = "INSERT INTO findings.changes
        (id, machine_id, source_package, old_state, new_state, cause, data_version_id, list_id)
    SELECT id, $1, source_package, old_state, new_state, cause, $2, list_id
    FROM unnest($3::uuid[], $4::text[], $5::text[], $6::text[], $7::text[], $8::bigint[])
        AS new (id, source_package, old_state, new_state, cause, list_id)";

/// Why Findings changed. The database permits only these words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cause {
    OutsideInfra,
    NewData,
    MachineRemoved,
}

#[derive(Clone, Copy)]
pub struct Because {
    pub cause: Cause,
    pub data_version: Option<Uuid>,
}

impl Cause {
    const fn word(self) -> &'static str {
        match self {
            Self::OutsideInfra => "outside_infra",
            Self::NewData => "new_data",
            Self::MachineRemoved => "machine_removed",
        }
    }

    /// Only the Machine can prove a fix, also when new data comes at the same time.
    fn of(self, change: &Change) -> Self {
        match change.new_state {
            Some(FindingState::Fixed | FindingState::Confirmed) => Self::OutsideInfra,
            _ => self,
        }
    }
}

/// The time of this transaction.
pub async fn moment(connection: &mut PgConnection) -> Result<String, Error> {
    Ok(sqlx::query_scalar(NOW).fetch_one(connection).await?)
}

pub async fn save_changes(
    connection: &mut PgConnection,
    machine: Uuid,
    changes: &[Change<'_>],
    because: Because,
    id_of: impl Fn(&Digest) -> Result<i64, Error>,
) -> Result<(), Error> {
    if changes.is_empty() {
        return Ok(());
    }
    let ids: Vec<_> = changes.iter().map(|_| Uuid::now_v7()).collect();
    let sources: Vec<_> = changes.iter().map(|one| one.source).collect();
    let word = |state: Option<FindingState>| state.map(FindingState::word);
    let old_states: Vec<_> = changes.iter().map(|one| word(one.old_state)).collect();
    let new_states: Vec<_> = changes.iter().map(|one| word(one.new_state)).collect();
    let causes = changes.iter().map(|one| because.cause.of(one).word());
    let list_ids = changes.iter().map(|one| id_of(&one.list));
    sqlx::query(SAVE_CHANGES)
        .bind(machine)
        .bind(because.data_version)
        .bind(ids)
        .bind(sources)
        .bind(old_states)
        .bind(new_states)
        .bind(causes.collect::<Vec<_>>())
        .bind(list_ids.collect::<Result<Vec<_>, _>>()?)
        .execute(connection)
        .await?;
    Ok(())
}

/// Writes only the rows that are new, that changed or that went away.
pub async fn save_rows(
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
        let (sources, states, dates) = columns(changed.iter().map(|(key, _)| *key));
        let packages: Vec<_> = changed
            .iter()
            .map(|(_, (packages, _))| Json(packages))
            .collect();
        let list_ids = changed.iter().map(|(_, (_, list))| id_of(list));
        sqlx::query(SAVE_FINDINGS)
            .bind(machine)
            .bind(sources)
            .bind(states)
            .bind(dates)
            .bind(packages)
            .bind(list_ids.collect::<Result<Vec<_>, _>>()?)
            .execute(&mut *connection)
            .await?;
    }
    let gone = before.keys().filter(|key| !now.contains_key(*key));
    let (sources, states, dates) = columns(gone);
    if !sources.is_empty() {
        let end = sqlx::query(END_FINDINGS)
            .bind(machine)
            .bind(sources)
            .bind(states)
            .bind(dates);
        end.execute(connection).await?;
    }
    Ok(())
}

/// The source packages, the states and the dates of these rows.
fn columns<'a>(keys: impl Iterator<Item = &'a Key>) -> (Vec<&'a str>, Vec<&'a str>, Vec<&'a str>) {
    keys.map(|(source, state, since)| (source.as_str(), state.as_str(), since.as_str()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::lists::Lists;
    use super::*;

    #[test]
    fn only_the_machine_is_the_cause_of_a_fix() {
        let list = Lists::default().add(&[]).unwrap();
        let cause = |new_state, cause: Cause| {
            let change = Change {
                source: "openssl",
                old_state: Some(FindingState::Open),
                new_state,
                list: list.clone(),
            };
            cause.of(&change).word()
        };
        for state in [FindingState::Fixed, FindingState::Confirmed] {
            assert_eq!(cause(Some(state), Cause::NewData), "outside_infra");
        }
        for state in [None, Some(FindingState::RestartNeeded)] {
            assert_eq!(cause(state, Cause::NewData), "new_data");
        }
        let closed = cause(Some(FindingState::Closed), Cause::MachineRemoved);
        assert_eq!(closed, "machine_removed");
    }
}
