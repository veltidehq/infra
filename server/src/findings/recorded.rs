//! The saved changes of one vulnerability: pages of 25, the newest first. A change never goes away, so this is its History.

use std::collections::HashMap;

use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as Stored;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use super::answer::{Answer, ONE_MOMENT, json};
use super::vulnerability::read_id;
use super::{Error, in_time};
use crate::history::Scope;
use crate::machines::{self, NameOfAny};
use crate::vulndata;

const PAGE_SIZE: usize = 25;
const NEW_DATA: &str = "new_data";

const IS_CHANGE: &str = "SELECT EXISTS (SELECT FROM findings.changes AS change
    JOIN findings.lists AS list ON list.id = change.list_id WHERE change.id = $1 AND list.findings @> $2)";
/// One change more than a page has, which says whether another page follows. `$1` is the cursor, or NULL.
const PAGE: &str = "SELECT id, machine_id, source_package, old_state, new_state, old_fix, new_fix, old_severity, new_severity,
        old_is_exploited, new_is_exploited, cause, data_version_id,
        to_char(changed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS changed_at
    FROM findings.changes
    WHERE list_id IN (SELECT id FROM findings.lists WHERE findings @> $2)
        AND ($1 IS NULL OR (changes.changed_at, id) < (SELECT last.changed_at, last.id FROM findings.changes AS last WHERE last.id = $1))
    ORDER BY changes.changed_at DESC, id DESC LIMIT $3";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    cursor: Option<String>,
}

/// The table permits only the words of the contract, so the texts go out as they are.
#[derive(Clone, FromRow)]
struct Saved {
    id: Uuid,
    machine_id: Uuid,
    source_package: String,
    old_state: Option<String>,
    new_state: Option<String>,
    old_fix: Option<String>,
    new_fix: Option<String>,
    old_severity: Option<String>,
    new_severity: Option<String>,
    old_is_exploited: Option<bool>,
    new_is_exploited: Option<bool>,
    cause: String,
    data_version_id: Option<Uuid>,
    changed_at: String,
}

#[derive(Debug, Serialize)]
struct Change {
    id: Uuid,
    machine_id: Uuid,
    /// Text of an Agent, so a page shows it only as text.
    machine_name: String,
    is_machine_removed: bool,
    source_package: String,
    old_state: Option<String>,
    new_state: Option<String>,
    old_fix: Option<String>,
    new_fix: Option<String>,
    old_severity: Option<String>,
    new_severity: Option<String>,
    old_is_exploited: Option<bool>,
    new_is_exploited: Option<bool>,
    cause: String,
    /// Only when new data is the cause.
    data_published_at: Option<String>,
    changed_at: String,
}

#[derive(Debug, Serialize)]
struct Page {
    changes: Vec<Change>,
    next_cursor: Option<Uuid>,
}

impl Saved {
    /// The version of the data that made this change.
    fn new_data(&self) -> Option<Uuid> {
        self.data_version_id.filter(|_| self.cause == NEW_DATA)
    }
}

/// Removes what is too much for a page, and gives the cursor of the next one.
fn cut(saved: &mut Vec<Saved>) -> Option<Uuid> {
    let has_next = saved.len() > PAGE_SIZE;
    saved.truncate(PAGE_SIZE);
    saved.last().filter(|_| has_next).map(|one| one.id)
}

fn shown(
    saved: Vec<Saved>,
    names: &HashMap<Uuid, NameOfAny>,
    published: &HashMap<Uuid, String>,
) -> Result<Vec<Change>, Error> {
    let shown = |one: Saved| {
        // The database keeps the row of each Machine that a change names.
        let machine = names.get(&one.machine_id);
        let machine =
            machine.ok_or_else(|| Error::Database("a Machine is not there".to_owned()))?;
        Ok(Change {
            data_published_at: one.new_data().and_then(|id| published.get(&id).cloned()),
            id: one.id,
            machine_id: one.machine_id,
            machine_name: machine.name.clone(),
            is_machine_removed: machine.is_removed,
            source_package: one.source_package,
            old_state: one.old_state,
            new_state: one.new_state,
            old_fix: one.old_fix,
            new_fix: one.new_fix,
            old_severity: one.old_severity,
            new_severity: one.new_severity,
            old_is_exploited: one.old_is_exploited,
            new_is_exploited: one.new_is_exploited,
            cause: one.cause,
            changed_at: one.changed_at,
        })
    };
    saved.into_iter().map(shown).collect()
}

async fn read(pool: &PgPool, id: &str, cursor: Option<Uuid>) -> Answer {
    let has_id = Stored(serde_json::json!([{ "id": id }]));
    let mut moment = pool.begin_with(ONE_MOMENT).await?;
    if let Some(cursor) = cursor {
        let is_change = sqlx::query_scalar(IS_CHANGE).bind(cursor).bind(&has_id);
        if !is_change.fetch_one(&mut *moment).await? {
            return Err(Error::InvalidRequest);
        }
    }
    let saved = sqlx::query_as(PAGE).bind(cursor).bind(&has_id);
    let saved = saved.bind(PAGE_SIZE as i64 + 1).fetch_all(&mut *moment);
    let mut saved: Vec<Saved> = saved.await?;
    let next_cursor = cut(&mut saved);
    let machines: Vec<_> = saved.iter().map(|one| one.machine_id).collect();
    let names = machines::names_of_any(&mut *moment, &machines).await?;
    let versions: Vec<_> = saved.iter().filter_map(Saved::new_data).collect();
    let published = vulndata::publication_times(&mut *moment, &versions).await?;
    let changes = shown(saved, &names, &published)?;
    json(Page {
        changes,
        next_cursor,
    })
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn changes(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    id: Result<Path<String>, PathRejection>,
    asked: Result<Query<Asked>, QueryRejection>,
) -> Answer {
    let id = read_id(id)?;
    let Query(Asked { cursor }) = asked.map_err(|_| Error::InvalidRequest)?;
    let cursor = cursor.as_deref().map(Uuid::parse_str).transpose();
    let cursor = cursor.map_err(|_| Error::InvalidRequest)?;
    in_time(read(&pool, &id, cursor)).await
}

#[cfg(test)]
pub mod tests;
