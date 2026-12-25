//! Gives each refused change its entry in the History, and lets each change run to its end.

use std::panic::resume_unwind;

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;
use tokio_util::task::TaskTracker;

use super::Error;
use super::operations::{Operation, operation_of};
use crate::history::{Action, Person, Reason, Refusal, UNKNOWN};

/// `record` is `history::record_refusal`; only a test without a database gives another one.
/// `changes` has each change that still runs, so that the program can wait for them before it ends.
pub fn record_refusals<W, E>(
    api: Router<PgPool>,
    operations: &'static [Operation],
    record: W,
    changes: TaskTracker,
) -> Router<PgPool>
where
    W: Fn(Refusal) -> E + Clone + Send + Sync + 'static,
    E: Future<Output = ()> + Send,
{
    let layer = move |request: Request, next: Next| {
        let (record, changes) = (record.clone(), changes.clone());
        async move {
            let row = operation_of(operations, &request);
            let Some(action) = row.and_then(Operation::action) else {
                return next.run(request).await;
            };
            // NOTE: a task of its own, because the server drops this future when the browser closes the connection.
            let change = changes.spawn(async move {
                let answer = next.run(request).await;
                if let Some(refusal) = refusal_of(&answer, action) {
                    record(refusal).await;
                }
                answer
            });
            match change.await.map_err(|error| error.try_into_panic()) {
                Ok(answer) => answer,
                Err(Ok(panic)) => resume_unwind(panic),
                // Only the end of the program cancels the task.
                Err(Err(_)) => Error::NoDatabase.into_response(),
            }
        }
    };
    api.layer(middleware::from_fn(layer))
}

/// The status decides, so that no refusal of a later story can go without an entry.
fn refusal_of(answer: &Response, action: Action) -> Option<Refusal> {
    let refusals = [
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::TOO_MANY_REQUESTS,
    ];
    if !refusals.contains(&answer.status()) {
        return None;
    }
    let reason = answer.extensions().get::<Reason>();
    if reason.is_none() {
        let status = answer.status().as_u16();
        let action = action.name();
        tracing::warn!(action, status, "a refusal has no code for the History");
    }
    let person = answer.extensions().get::<Person>().copied();
    let is_counted_attempt = reason.is_some_and(|reason| reason.is_counted_attempt);
    Some(Refusal {
        action,
        person: person.unwrap_or(Person::NotSignedIn),
        code: reason.map_or(UNKNOWN, |reason| reason.code),
        is_limited: person.is_none() && !is_counted_attempt,
    })
}
