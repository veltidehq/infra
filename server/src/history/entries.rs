//! The list of the entries: pages of 25, the newest entry first.

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as Stored;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use super::{Error, in_time};

const PAGE_SIZE: usize = 25;

const IS_ENTRY: &str = "SELECT EXISTS (SELECT FROM history.entries WHERE id = $1)";
/// One entry more than a page has, which says whether another page follows. `$1` is the cursor, or NULL.
/// NOTE: the last pair is larger than each entry. With `$1 IS NULL OR ...` in its place, a later page can miss the index.
const PAGE: &str = "SELECT entry.id::text AS id,
        to_char(entry.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS occurred_at,
        entry.action, entry.person, entry.result, entry.refusal, entry.is_limit_reached,
        CASE WHEN entry.vulnerability_id IS NOT NULL THEN jsonb_build_object('vulnerability_id', entry.vulnerability_id,
            'reason', entry.reason, 'until', to_char(entry.until, 'YYYY-MM-DD')) END AS accepted_risk,
        entry.longest_months
    FROM history.entries AS entry
    WHERE (entry.occurred_at, entry.id) < (
        SELECT last.occurred_at, last.id FROM history.entries AS last WHERE last.id = $1
        UNION ALL
        SELECT 'infinity'::timestamptz, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::uuid WHERE $1 IS NULL)
    ORDER BY entry.occurred_at DESC, entry.id DESC LIMIT $2";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parameters {
    cursor: Option<String>,
}

/// The table permits only the words of the contract, so the texts go out as they are.
#[derive(FromRow, Serialize)]
struct HistoryEntry {
    id: String,
    occurred_at: String,
    action: String,
    person: String,
    result: String,
    refusal: Option<String>,
    is_limit_reached: bool,
    accepted_risk: Option<Stored<AcceptedRisk>>,
    longest_months: Option<i16>,
}

#[derive(Deserialize, Serialize)]
struct AcceptedRisk {
    vulnerability_id: String,
    /// Text of a person, so a page shows it only as text.
    reason: String,
    until: String,
}

#[derive(Serialize)]
pub struct HistoryPage {
    history_entries: Vec<HistoryEntry>,
    next_cursor: Option<String>,
}

impl HistoryPage {
    fn of(mut entries: Vec<HistoryEntry>) -> Self {
        let has_next = entries.len() > PAGE_SIZE;
        entries.truncate(PAGE_SIZE);
        let last = entries.last().filter(|_| has_next);
        Self {
            next_cursor: last.map(|entry| entry.id.clone()),
            history_entries: entries,
        }
    }
}

pub async fn list(
    State(pool): State<PgPool>,
    parameters: Result<Query<Parameters>, QueryRejection>,
) -> Result<Json<HistoryPage>, Error> {
    let Query(Parameters { cursor }) = parameters.map_err(|_| Error::InvalidRequest)?;
    let cursor = cursor.as_deref().map(Uuid::parse_str).transpose();
    let cursor = cursor.map_err(|_| Error::InvalidRequest)?;
    Ok(Json(in_time(read(&pool, cursor)).await?))
}

async fn read(pool: &PgPool, cursor: Option<Uuid>) -> Result<HistoryPage, Error> {
    if let Some(cursor) = cursor {
        let is_entry = sqlx::query_scalar(IS_ENTRY).bind(cursor).fetch_one(pool);
        if !is_entry.await? {
            return Err(Error::InvalidRequest);
        }
    }
    let entries = sqlx::query_as(PAGE)
        .bind(cursor)
        .bind(PAGE_SIZE as i64 + 1)
        .fetch_all(pool);
    Ok(HistoryPage::of(entries.await?))
}

/// Each value of each answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    use super::{Action, Person};
    use tests::entry;

    let mut entries = vec![entry(
        Action::SignOut,
        Person::NotSignedIn,
        Some("signed_out"),
    )];
    entries.extend(Action::ALL.map(|action| entry(action, Person::LocalAccount, None)));
    entries.push(entry(Action::PasswordSet, Person::HostCommand, None));
    entries.push(entry(Action::ServerIdentityCreated, Person::Infra, None));
    entries.push(entry(Action::MachineJoined, Person::Agent, None));
    let more = (0..=PAGE_SIZE).map(|_| entry(Action::SignIn, Person::LocalAccount, None));
    [entries, more.collect()]
        .map(|entries| ("HistoryPage", serde_json::json!(HistoryPage::of(entries))))
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::{Action, Person};

    pub fn entry(action: Action, person: Person, refusal: Option<&str>) -> HistoryEntry {
        HistoryEntry {
            id: Uuid::now_v7().to_string(),
            occurred_at: "2026-03-10T09:12:00.000000Z".to_owned(),
            action: action.name().to_owned(),
            person: person.name().to_owned(),
            result: refusal.map_or("done", |_| "refused").to_owned(),
            refusal: refusal.map(str::to_owned),
            is_limit_reached: refusal.is_some(),
            longest_months: (action == Action::AcceptanceLimitChanged).then_some(3),
            accepted_risk: [Action::RiskAccepted, Action::RiskEnded]
                .contains(&action)
                .then(|| {
                    Stored(AcceptedRisk {
                        vulnerability_id: "CVE-2025-15467".to_owned(),
                        reason: "Payment freeze".to_owned(),
                        until: "2027-01-31".to_owned(),
                    })
                }),
        }
    }

    #[test]
    fn a_page_has_25_entries_and_a_cursor_only_when_more_follow() {
        for (found, on_page, has_cursor) in [(0, 0, false), (25, 25, false), (26, 25, true)] {
            let entries = (0..found).map(|_| entry(Action::SignIn, Person::LocalAccount, None));
            let entries: Vec<_> = entries.collect();
            let ids: Vec<_> = entries.iter().map(|one| one.id.clone()).collect();
            let page = HistoryPage::of(entries);
            let shown: Vec<_> = page.history_entries.iter().map(|one| &one.id).collect();
            assert_eq!(shown, Vec::from_iter(&ids[..on_page]), "{found}");
            let expected = has_cursor.then(|| ids[on_page - 1].clone());
            assert_eq!(page.next_cursor, expected, "{found}");
        }
    }
}
