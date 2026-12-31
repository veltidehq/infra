//! A Machine that somebody installed again: its hardware ID, the question about its old record, and both answers.

use axum::extract::rejection::PathRejection;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::ended::{read_id, revoke_identities};
use super::list::is_known;
use super::{Error, in_time};
use crate::history::{self, Action, Outcome, Person, Scope};

/// What manufacturers write in place of an ID. The last two are one value with the two orders of its bytes.
const PLACEHOLDERS: [Uuid; 4] = [
    Uuid::nil(),
    Uuid::max(),
    Uuid::from_u128(0x03000200_0400_0500_0006_000700080009),
    Uuid::from_u128(0x00020003_0004_0005_0006_000700080009),
];

// NOTE: a record in conflict comes first, because only a new Machine that continues it ends the conflict.
const CANDIDATE: &str = "SELECT machine.id FROM machines.machines AS machine
    WHERE machine.hardware_id = $1 AND machine.removed_at IS NULL
    ORDER BY EXISTS (SELECT FROM machines.identities AS identity WHERE identity.machine_id = machine.id
            AND identity.revoked_at IS NULL AND identity.conflict_at IS NOT NULL) DESC,
        machine.name = $2 DESC, machine.joined_at DESC, machine.id DESC LIMIT 1";
// NOTE: the list in `list.rs` has the same conditions for a question that is open.
const QUESTION: &str = "SELECT new.removed_at IS NOT NULL,
        new.removed_at IS NOT NULL AND $1 <> $2 AND EXISTS (SELECT FROM machines.identities AS moved
            WHERE moved.joined_as = $1 AND moved.machine_id = $2),
        new.possible_replacement_of IS NOT DISTINCT FROM $2
            AND EXISTS (SELECT FROM machines.machines AS old WHERE old.id = $2 AND old.removed_at IS NULL)
            AND EXISTS (SELECT FROM machines.identities AS identity WHERE identity.machine_id = $1
                AND identity.revoked_at IS NULL AND identity.conflict_at IS NULL)
    FROM machines.machines AS new WHERE new.id = $1";
// NOTE: not `FOR UPDATE`, which stops the entry of a conflict, while its transaction has the identity.
const LOCK_MACHINE: &str = "SELECT FROM machines.machines WHERE id = $1 FOR NO KEY UPDATE";
const LOCK_IDENTITIES: &str =
    "SELECT FROM machines.identities WHERE machine_id = $1 ORDER BY id FOR NO KEY UPDATE";
// Also the revoked ones, so that `joined_as` always shows a takeover that is done.
const MOVE_IDENTITIES: &str =
    "UPDATE machines.identities SET machine_id = $2 WHERE machine_id = $1";
const TAKE_OVER: &str = "UPDATE machines.machines AS old
    SET name = new.name, last_reported_at = new.last_reported_at, reporting_since = new.reporting_since
    FROM machines.machines AS new WHERE new.id = $1 AND old.id = $2";
const END_THE_EXTRA_ONE: &str = "UPDATE machines.machines SET removed_at = now() WHERE id = $1";
// A third Machine that asks about the extra one asks about the record that goes on, or it could never continue it.
const MOVE_QUESTIONS: &str =
    "UPDATE machines.machines SET possible_replacement_of = $2 WHERE possible_replacement_of = $1";
const DECLINE: &str = "UPDATE machines.machines SET possible_replacement_of = NULL
    WHERE id = $1 AND removed_at IS NULL AND possible_replacement_of IS NOT NULL";

/// The ID in a join. `None` also for a placeholder, which many different computers have.
pub fn read_hardware_id(sent: Option<&str>) -> Result<Option<Uuid>, Error> {
    let Some(sent) = sent else {
        return Ok(None);
    };
    let id = Uuid::parse_str(sent).map_err(|_| Error::InvalidRequest)?;
    Ok((!PLACEHOLDERS.contains(&id)).then_some(id))
}

/// The one Machine with this hardware about which Infra asks: first one in a conflict, then the same name, then the one that joined last.
pub async fn candidate(
    connection: &mut PgConnection,
    hardware: Uuid,
    name: &str,
) -> Result<Option<Uuid>, Error> {
    let candidate = sqlx::query_scalar(CANDIDATE).bind(hardware).bind(name);
    Ok(candidate.fetch_optional(connection).await?)
}

/// What Infra knows about the question if `new` is the new `old`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Question {
    Open,
    /// Somebody answered Yes before, and the record of `old` has the Agent of `new`.
    Continued,
}

/// The error says that there is no such new Machine, or that the question is not open.
pub async fn question_of(
    transaction: &mut Transaction<'_, Postgres>,
    new: Uuid,
    old: Uuid,
) -> Result<Question, Error> {
    let question = sqlx::query_as(QUESTION).bind(new).bind(old);
    let question: Option<(bool, bool, bool)> = question.fetch_optional(&mut **transaction).await?;
    match question {
        Some((true, true, _)) => Ok(Question::Continued),
        None | Some((true, ..)) => Err(Error::NoMachine),
        Some((false, _, true)) => Ok(Question::Open),
        Some((false, _, false)) => Err(Error::ReplacementNotOpen),
    }
}

/// The record of `old` gets each identity, the name and the times of the reports of `new`, and `new` ends.
/// NOTE: only `Question::Open` changed something. Roll the transaction back after each other end, because the report moved before.
pub async fn continue_record(
    transaction: &mut Transaction<'_, Postgres>,
    new: Uuid,
    old: Uuid,
) -> Result<Question, Error> {
    // First the Machines and then their identities, as in the transaction of a report and of Remove.
    for statement in [LOCK_MACHINE, LOCK_IDENTITIES] {
        for machine in [old, new] {
            let lock = sqlx::query(statement).bind(machine);
            lock.execute(&mut **transaction).await?;
        }
    }
    // A statement of its own after the locks, so that it sees what each transaction before it saved.
    if question_of(transaction, new, old).await? == Question::Continued {
        return Ok(Question::Continued);
    }
    revoke_identities(transaction, old).await?;
    for statement in [MOVE_IDENTITIES, TAKE_OVER, MOVE_QUESTIONS] {
        let change = sqlx::query(statement).bind(new).bind(old);
        change.execute(&mut **transaction).await?;
    }
    let end = sqlx::query(END_THE_EXTRA_ONE).bind(new);
    end.execute(&mut **transaction).await?;
    Ok(Question::Open)
}

/// The answer No.
/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn decline(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    Extension(person): Extension<Person>,
    id: Result<Path<String>, PathRejection>,
) -> Result<StatusCode, Error> {
    let id = read_id(id)?;
    in_time(save_no(&pool, person, id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Also about a question that Infra hides now, which another takeover could show again. Without a changed row, somebody answered
/// before, or there was no question.
async fn save_no(pool: &PgPool, person: Person, new: Uuid) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    let declined = sqlx::query(DECLINE).bind(new);
    if declined.execute(&mut *transaction).await?.rows_affected() > 0 {
        let (action, outcome) = (Action::ReplacementDeclined, Outcome::DoneToMachine(new));
        history::record(&mut transaction, action, person, outcome).await?;
        return Ok(transaction.commit().await?);
    }
    if is_known(&mut *transaction, new).await? {
        Ok(())
    } else {
        Err(Error::NoMachine)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_placeholder_of_a_manufacturer_is_no_hardware_id() {
        for placeholder in [
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
            "03000200-0400-0500-0006-000700080009",
            "00020003-0004-0005-0006-000700080009",
        ] {
            let id = read_hardware_id(Some(placeholder)).unwrap();
            assert_eq!(id, None, "{placeholder}");
        }
        assert_eq!(read_hardware_id(None).unwrap(), None);
        let real = "03000200-0400-0500-0006-000700080010";
        let id = read_hardware_id(Some(real)).unwrap();
        assert_eq!(id.map(|id| id.to_string()).as_deref(), Some(real));
    }

    #[test]
    fn a_text_that_is_no_uuid_is_refused() {
        for text in ["", "no-id", "Not Settable", &"0".repeat(37)] {
            let error = read_hardware_id(Some(text)).err();
            assert!(matches!(error, Some(Error::InvalidRequest)), "{text:?}");
        }
    }
}
