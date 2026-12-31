//! The end of all Findings of a Machine that somebody removed, or whose record another one continues.

use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::Error;
use super::changed::changes;
use super::ended::closed;
use super::lists::{Digest, Lists, id_in};
use super::rows::{load, rows_of};
use super::written::{Because, Cause, moment, save_changes, save_rows};

/// Closes each Finding, also a fixed one, in the transaction that ends the Machine.
/// NOTE: call it after the end of the Machine, because an evaluation also takes the Machine first.
pub async fn close(
    transaction: &mut Transaction<'_, Postgres>,
    machine: Uuid,
) -> Result<(), Error> {
    let (earlier, rows) = load(&mut **transaction, machine).await?;
    let now = moment(transaction).await?;
    let closed = closed(&earlier, &now);
    let mut lists = Lists::default();
    let new_rows = rows_of(&closed, &mut lists)?;
    let changes = changes(&earlier, &closed, &mut lists)?;
    let ids = lists.save(transaction).await?;
    let id_of = |digest: &Digest| id_in(&ids, digest);
    save_rows(transaction, machine, &rows, &new_rows, id_of).await?;
    let because = Because {
        cause: Cause::MachineRemoved,
        data_version: None,
    };
    save_changes(transaction, machine, &changes, because, id_of).await
}
