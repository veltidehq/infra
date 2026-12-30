//! The list of the Machines, which joins what `machines` and `findings` know about each one.

use std::time::Duration;

use axum::extract::{Extension, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use sqlx::PgPool;
use tokio::time::timeout;

use crate::findings::{self, MachineAssessment};
use crate::history::Scope;
use crate::machines::{self, Machine};

// The web interface waits 5 s for an answer, and the check of the session can need 2 s before this.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);

#[derive(Serialize)]
struct Listed {
    #[serde(flatten)]
    machine: Machine,
    assessment: MachineAssessment,
}

#[derive(Serialize)]
struct MachineList {
    machines: Vec<Listed>,
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
async fn list(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
) -> Result<Json<MachineList>, findings::Error> {
    let answer = async {
        let machines = machines::list(&pool).await?;
        let mut assessments = findings::assessments(&pool).await?;
        let listed = machines.into_iter().map(|machine| Listed {
            assessment: assessments.remove(&machine.id).unwrap_or_default(),
            machine,
        });
        Ok(Json(MachineList {
            machines: listed.collect(),
        }))
    };
    timeout(ANSWER_LIMIT, answer).await.unwrap_or_else(|_| {
        let cause = "no answer in time".to_owned();
        Err(findings::Error::Database(cause))
    })
}

/// It has a row in the list of the operations, as each route of a module.
pub fn api_routes() -> Router<PgPool> {
    Router::new().route("/machines", get(list))
}

/// Each value of the answer for the schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let assessments = findings::assessment_examples().into_iter();
    let machines = machines::machine_examples().into_iter();
    let listed = machines.zip(assessments.chain([MachineAssessment::default()]));
    let listed = listed.map(|(machine, assessment)| Listed {
        machine,
        assessment,
    });
    let machines = listed.collect();
    vec![("MachineList", serde_json::json!(MachineList { machines }))]
}
