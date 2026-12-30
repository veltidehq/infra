//! The end of an Agent or of a Machine. Both are for good, and no row goes away.

use axum::extract::rejection::PathRejection;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::list::is_known;
use super::{Error, in_time};
use crate::history::{self, Action, Outcome, Person, Scope};

// Only a row without an end, so that a second request changes no date.
const REVOKE: &str = "UPDATE machines.identities SET revoked_at = now()
    WHERE machine_id = $1 AND revoked_at IS NULL";
const REMOVE: &str = "UPDATE machines.machines SET removed_at = now()
    WHERE id = $1 AND removed_at IS NULL";
const WAS_KNOWN: &str = "SELECT EXISTS (SELECT FROM machines.machines WHERE id = $1)";

/// The ID in an address. A text that is no UUID is the ID of no Machine.
pub fn read_id(id: Result<Path<String>, PathRejection>) -> Result<Uuid, Error> {
    let Path(id) = id.map_err(|_| Error::NoMachine)?;
    Uuid::parse_str(&id).map_err(|_| Error::NoMachine)
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn revoke(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    Extension(person): Extension<Person>,
    id: Result<Path<String>, PathRejection>,
) -> Result<StatusCode, Error> {
    let id = read_id(id)?;
    in_time(end(&pool, person, id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Without a changed row, somebody revoked the Agent before, and nothing changes any more.
async fn end(pool: &PgPool, person: Person, id: Uuid) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    if revoke_identities(&mut transaction, id).await? {
        let (action, outcome) = (Action::AgentRevoked, Outcome::DoneToMachine(id));
        history::record(&mut transaction, action, person, outcome).await?;
        return Ok(transaction.commit().await?);
    }
    if is_known(&mut *transaction, id).await? {
        Ok(())
    } else {
        Err(Error::NoMachine)
    }
}

/// Takes the Machine out of each list and revokes its Agent. False when somebody removed it before.
/// NOTE: first the Machine and then its identities, as in the transaction of a report. The other order can stop both.
pub async fn remove(transaction: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<bool, Error> {
    let removed = sqlx::query(REMOVE).bind(id);
    if removed.execute(&mut **transaction).await?.rows_affected() > 0 {
        revoke_identities(transaction, id).await?;
        return Ok(true);
    }
    let was_known = sqlx::query_scalar(WAS_KNOWN).bind(id);
    if was_known.fetch_one(&mut **transaction).await? {
        Ok(false)
    } else {
        Err(Error::NoMachine)
    }
}

/// Says whether an identity of the Machine had no end before.
pub async fn revoke_identities(
    connection: &mut PgConnection,
    machine: Uuid,
) -> Result<bool, Error> {
    // NOTE: two times, because the first statement does not see an identity that a takeover brought while it waited.
    for _ in 0..2 {
        let revoked = sqlx::query(REVOKE).bind(machine);
        if revoked.execute(&mut *connection).await?.rows_affected() > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}
