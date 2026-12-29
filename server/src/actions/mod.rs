//! The commands that change a Machine in more than one module. Now this is only Remove.

use std::time::Duration;

use axum::Router;
use axum::extract::rejection::PathRejection;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::routing::delete;
use sqlx::PgPool;
use tokio::time::timeout;
use uuid::Uuid;

use crate::history::{self, Action, Outcome, Person, Scope};
use crate::machines::{self, Error};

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

async fn save_removal(pool: &PgPool, person: Person, id: Uuid) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    if machines::remove(&mut transaction, id).await? {
        let (action, outcome) = (Action::MachineRemoved, Outcome::DoneToMachine(id));
        history::record(&mut transaction, action, person, outcome).await?;
        transaction.commit().await?;
    }
    Ok(())
}

/// The operations of this module below `/api/v1`. `httpapi` closes each one that its list does not open.
pub fn api_routes() -> Router<PgPool> {
    Router::new().route("/machines/{id}", delete(remove))
}
