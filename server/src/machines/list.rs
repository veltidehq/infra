//! The list of the Machines, the first that joined first. Version 1 is for 1,000 Machines, so it has no pages.

use axum::Json;
use axum::extract::{Extension, State};
use serde::Serialize;
use sqlx::{FromRow, PgPool};

use super::{Error, in_time};
use crate::history::Scope;

const MACHINES: &str = "SELECT machine.id::text AS id, machine.name,
        to_char(machine.joined_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS joined_at
    FROM machines.machines AS machine ORDER BY machine.joined_at, machine.id";

#[derive(FromRow, Serialize)]
struct Machine {
    id: String,
    /// Text of an Agent, so the page shows it only as text.
    name: String,
    joined_at: String,
}

#[derive(Serialize)]
pub struct MachineList {
    machines: Vec<Machine>,
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn list(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
) -> Result<Json<MachineList>, Error> {
    let read = async { Ok(sqlx::query_as(MACHINES).fetch_all(&pool).await?) };
    let machines = in_time(read).await?;
    Ok(Json(MachineList { machines }))
}

/// Each value of the answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let machine = Machine {
        id: uuid::Uuid::now_v7().to_string(),
        name: "web-01".to_owned(),
        joined_at: "2026-03-10T09:12:00.000000Z".to_owned(),
    };
    let machines = vec![machine];
    vec![("MachineList", serde_json::json!(MachineList { machines }))]
}
