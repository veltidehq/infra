//! The commands that change a Machine in more than one module: Remove, and Yes to the question if a new Machine is an older one.

use std::time::Duration;

use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, post};
use axum::{Json, Router};
use riverqueue::Client;
use serde::Deserialize;
use sqlx::{PgPool, Postgres, Transaction};
use tokio::time::timeout;
use uuid::Uuid;

use crate::findings;
use crate::history::{self, Action, Outcome, Person, Scope};
use crate::inventory;
use crate::machines::{self, Error, Question};

// The web interface waits 5 s for an answer, and the check of the session can need 2 s before this.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
async fn remove(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    Extension(person): Extension<Person>,
    id: Result<Path<String>, PathRejection>,
) -> Result<StatusCode, Error> {
    let id = machines::read_id(id)?;
    timeout(ANSWER_LIMIT, save_removal(&pool, person, id))
        .await
        .unwrap_or_else(|_| Err(Error::Database("no answer in time".to_owned())))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Closes the Findings of a Machine that ended in this transaction. The order of the locks: the Machine, the identity, the Findings.
async fn close_findings(
    transaction: &mut Transaction<'_, Postgres>,
    machine: Uuid,
) -> Result<(), Error> {
    let closed = findings::close(transaction, machine).await;
    closed.map_err(of_findings)
}

fn of_findings(error: findings::Error) -> Error {
    match error {
        findings::Error::Database(cause) => Error::Database(cause),
        other => Error::Database(other.to_string()),
    }
}

async fn save_removal(pool: &PgPool, person: Person, id: Uuid) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    if machines::remove(&mut transaction, id).await? {
        close_findings(&mut transaction, id).await?;
        let (action, outcome) = (Action::MachineRemoved, Outcome::DoneToMachine(id));
        history::record(&mut transaction, action, person, outcome).await?;
        transaction.commit().await?;
    }
    Ok(())
}

/// The answer Yes. It names the old Machine, so that it never reaches another one than the person saw.
#[derive(Deserialize)]
struct ContinuedRecord {
    machine_id: String,
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
async fn continue_record(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    Extension(person): Extension<Person>,
    Extension(jobs): Extension<Client>,
    new: Result<Path<String>, PathRejection>,
    body: Result<Json<ContinuedRecord>, JsonRejection>,
) -> Result<StatusCode, inventory::Error> {
    let new = machines::read_id(new)?;
    let Json(ContinuedRecord { machine_id }) = body.map_err(|_| Error::InvalidRequest)?;
    let old = Uuid::parse_str(&machine_id).map_err(|_| Error::InvalidRequest)?;
    timeout(ANSWER_LIMIT, save_takeover(&pool, &jobs, person, new, old))
        .await
        .unwrap_or_else(|_| Err(Error::Database("no answer in time".to_owned()).into()))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Each end without the commit rolls all back, also the report that moved already.
async fn save_takeover(
    pool: &PgPool,
    jobs: &Client,
    person: Person,
    new: Uuid,
    old: Uuid,
) -> Result<(), inventory::Error> {
    let mut transaction = pool.begin().await?;
    // Without locks, so that a closed question stops no report.
    if machines::question_of(&mut transaction, new, old).await? == Question::Continued {
        return Ok(());
    }
    // The order of the locks is the one of a report: the Inventory, the Machine, the identity. Then the Findings.
    inventory::move_report(&mut transaction, jobs, new, old).await?;
    if machines::continue_record(&mut transaction, new, old).await? == Question::Open {
        close_findings(&mut transaction, new).await?;
        let ended = findings::end_for_new_agent(&mut transaction, old).await;
        ended.map_err(of_findings)?;
        let (action, outcome) = (Action::RecordContinued, Outcome::DoneToMachine(old));
        let entry = history::record(&mut transaction, action, person, outcome);
        entry.await.map_err(Error::from)?;
        transaction.commit().await?;
    }
    Ok(())
}

/// The operations of this module below `/api/v1`. `httpapi` closes each one that its list does not open.
/// `jobs` only starts the evaluation of a record that continues.
pub fn api_routes(jobs: Client) -> Router<PgPool> {
    Router::new()
        .route("/machines/{id}", delete(remove))
        .route("/machines/{id}/replacement", post(continue_record))
        .layer(Extension(jobs))
}
