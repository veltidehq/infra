//! The answers for the pages Findings and Updates of a Machine. They come from the rows of its last evaluation, and nothing
//! here compares a version. Each text of the Machine goes out as it is, so a page shows it only as text.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as Stored;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::filter::OfMachine;
use super::finding::Findings;
use super::forms::{groups_answer, page_answer};
use super::groups::{Cursor, Group, MOST_ROWS};
use super::lists::Entry;
use super::rows::load;
use super::saved::SavedUpdate;
use super::update_forms::{closed_by, updates_answer};
use super::{Error, accepted, in_time};
use crate::history::Scope;
use crate::inventory;
use crate::machines::{self, Wait};

// All reads of one answer see the same evaluation, also when the next one ends between them.
pub const ONE_MOMENT: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY";
const UPDATES: &str = "SELECT updates FROM findings.evaluations WHERE machine_id = $1";
const LISTS: &str = "SELECT id, findings FROM findings.lists WHERE id = ANY ($1)";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chosen {
    #[serde(default)]
    state: OfMachine,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfFindings {
    #[serde(default)]
    state: OfMachine,
    source_package: String,
    group: Group,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfUpdate {
    name: String,
    architecture: String,
    cursor: Option<String>,
}

async fn read_known(pool: &PgPool, id: Result<Path<String>, PathRejection>) -> Result<Uuid, Error> {
    let id = machines::read_id(id)?;
    if machines::is_known(pool, id).await? {
        Ok(id)
    } else {
        Err(Error::NoMachine)
    }
}

fn read_cursor(cursor: Option<&String>) -> Result<Option<Cursor>, Error> {
    cursor.map(|cursor| Cursor::read(cursor)).transpose()
}

/// How far the Machine is with the 24 hours. Only the page of the fixed Findings needs it.
async fn wait_of(pool: &PgPool, machine: Uuid, state: OfMachine) -> Result<Wait, Error> {
    if state != OfMachine::Fixed {
        return Ok(Wait::default());
    }
    let mut waits = machines::waits(pool, &[machine]).await?;
    Ok(waits.remove(&machine).unwrap_or_default())
}

/// The Findings of a Machine and its accepted risks at one moment.
async fn known_findings(
    pool: &PgPool,
    machine: Uuid,
) -> Result<(Findings, accepted::OfMachine), Error> {
    let mut moment = pool.begin_with(ONE_MOMENT).await?;
    let (findings, _) = load(&mut *moment, machine).await?;
    Ok((findings, accepted::of_machine(&mut moment, machine).await?))
}

async fn saved_updates(
    connection: &mut PgConnection,
    machine: Uuid,
) -> Result<Option<Vec<SavedUpdate>>, Error> {
    let updates = sqlx::query_scalar(UPDATES)
        .bind(machine)
        .fetch_optional(connection);
    let updates: Option<Option<Stored<Vec<SavedUpdate>>>> = updates.await?;
    Ok(updates.flatten().map(|Stored(updates)| updates))
}

async fn read_lists(
    connection: &mut PgConnection,
    ids: Vec<i64>,
) -> Result<BTreeMap<i64, Vec<Entry>>, Error> {
    let lists: Vec<(i64, Stored<Vec<Entry>>)> = sqlx::query_as(LISTS)
        .bind(ids)
        .fetch_all(connection)
        .await?;
    Ok(lists
        .into_iter()
        .map(|(id, Stored(list))| (id, list))
        .collect())
}

pub fn json(answer: impl Serialize) -> Result<Json<serde_json::Value>, Error> {
    let answer = serde_json::to_value(answer);
    Ok(Json(answer.map_err(|_| {
        Error::Database("an answer is no JSON".to_owned())
    })?))
}

pub type Answer = Result<Json<serde_json::Value>, Error>;

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn findings(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    id: Result<Path<String>, PathRejection>,
    parameters: Result<Query<Chosen>, QueryRejection>,
) -> Answer {
    let Query(Chosen { state }) = parameters.map_err(|_| Error::InvalidRequest)?;
    let machine = read_known(&pool, id).await?;
    let (findings, accepted) = in_time(known_findings(&pool, machine)).await?;
    let wait = wait_of(&pool, machine, state).await?;
    json(groups_answer(&findings, &accepted, state.wanted(), &wait))
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn findings_page(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    id: Result<Path<String>, PathRejection>,
    parameters: Result<Query<OfFindings>, QueryRejection>,
) -> Answer {
    let Query(asked) = parameters.map_err(|_| Error::InvalidRequest)?;
    let cursor = read_cursor(asked.cursor.as_ref())?;
    let machine = read_known(&pool, id).await?;
    let (findings, accepted) = in_time(known_findings(&pool, machine)).await?;
    let wait = wait_of(&pool, machine, asked.state).await?;
    let source = &asked.source_package;
    let of_source = findings.get(source).into_iter();
    let shown = of_source.flat_map(|one| one.shown(source, &accepted, asked.state.wanted()));
    let shown = shown.filter(|one| Group::of(one.finding) == asked.group);
    json(page_answer(shown, cursor.as_ref(), &wait))
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn updates(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    id: Result<Path<String>, PathRejection>,
) -> Answer {
    let machine = read_known(&pool, id).await?;
    let read = async {
        let known = inventory::package_lists(&pool, machine).await?;
        let mut moment = pool.begin_with(ONE_MOMENT).await?;
        let updates = saved_updates(&mut moment, machine).await?;
        let few = updates
            .iter()
            .flatten()
            .filter(|one| one.finding_count <= MOST_ROWS);
        let lists = read_lists(&mut moment, few.filter_map(|one| one.list_id).collect()).await?;
        let (findings, _) = load(&mut *moment, machine).await?;
        let accepted = accepted::of_machine(&mut moment, machine).await?;
        let updates = updates.as_deref();
        json(updates_answer(updates, &findings, &accepted, &lists, known))
    };
    in_time(read).await
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn update_page(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    id: Result<Path<String>, PathRejection>,
    parameters: Result<Query<OfUpdate>, QueryRejection>,
) -> Answer {
    let Query(asked) = parameters.map_err(|_| Error::InvalidRequest)?;
    let cursor = read_cursor(asked.cursor.as_ref())?;
    let machine = read_known(&pool, id).await?;
    let read = async {
        let mut moment = pool.begin_with(ONE_MOMENT).await?;
        let updates = saved_updates(&mut moment, machine)
            .await?
            .unwrap_or_default();
        let is_asked =
            |one: &&SavedUpdate| one.name == asked.name && one.architecture == asked.architecture;
        let Some(update) = updates.iter().find(is_asked) else {
            return json(page_answer([], None, &Wait::default()));
        };
        let lists = read_lists(&mut moment, update.list_id.into_iter().collect()).await?;
        let (findings, _) = load(&mut *moment, machine).await?;
        let accepted = accepted::of_machine(&mut moment, machine).await?;
        let list = lists.values().next().map_or(&[][..], Vec::as_slice);
        json(page_answer(
            closed_by(&findings, &accepted, update, list),
            cursor.as_ref(),
            &Wait::default(),
        ))
    };
    in_time(read).await
}
