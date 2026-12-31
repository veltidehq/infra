//! A person accepts the risk of one vulnerability on some Machines until a day: for each Finding that they have at this moment.

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Extension, Path, State};
use jiff::ToSpan;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use sqlx::types::Json as Stored;
use uuid::Uuid;

use super::answer::{Answer, json};
use super::vulnerability::read_id;
use super::{Error, in_time};
use crate::history::{self, Action, Outcome, Person, Risk, Scope};
use crate::machines;

/// 5,000 IDs of Machines need 200 KB.
pub const BODY_LIMIT: usize = 256 * 1024;
const MOST_MACHINES: usize = 5_000;
const LONGEST_REASON: usize = 1_000;

const TODAY: &str = "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD')";
const SAVE: &str = "INSERT INTO findings.acceptances (id, vulnerability_id, person, reason, until)
    VALUES ($1, $2, $3, $4, $5::date)";
// The index on the lists finds the few that have the vulnerability, as for its page.
const COVER: &str = "INSERT INTO findings.accepted_findings (acceptance_id, machine_id, source_package)
    SELECT DISTINCT $1::uuid, machine_id, source_package FROM findings.findings
    WHERE list_id IN (SELECT id FROM findings.lists WHERE findings @> $2)
        AND machine_id = ANY ($3) AND state IN ('open', 'restart_needed')
        AND (machine_id, source_package) NOT IN (SELECT machine_id, source_package FROM findings.accepted_now
            WHERE vulnerability_id = $4)
    RETURNING machine_id";
const IS_KNOWN: &str = "SELECT EXISTS (SELECT FROM findings.findings
    WHERE list_id IN (SELECT id FROM findings.lists WHERE findings @> $1))";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    machine_ids: Vec<Uuid>,
    until: String,
    reason: String,
}

struct Acceptance {
    machines: Vec<Uuid>,
    until: Date,
    reason: String,
}

#[derive(Serialize)]
struct Accepted {
    machine_count: usize,
}

impl Acceptance {
    fn read(asked: Asked) -> Result<Self, Error> {
        let reason = asked.reason.trim();
        // PostgreSQL has no text with the sign 0.
        let is_good = !reason.is_empty()
            && reason.chars().count() <= LONGEST_REASON
            && !reason.contains('\0')
            && (1..=MOST_MACHINES).contains(&asked.machine_ids.len());
        let until: Date = asked.until.parse().map_err(|_| Error::InvalidRequest)?;
        // The reader also takes other forms, for example a day with a time.
        if !is_good || until.to_string() != asked.until {
            return Err(Error::InvalidRequest);
        }
        let machines: BTreeSet<_> = asked.machine_ids.into_iter().collect();
        Ok(Self {
            machines: machines.into_iter().collect(),
            until,
            reason: reason.to_owned(),
        })
    }
}

/// From tomorrow to the same day of the next year. After 29 Feb, this is 28 Feb.
fn is_permitted(until: Date, today: Date) -> bool {
    let last = today.checked_add(1.year());
    until > today && last.is_ok_and(|last| until <= last)
}

async fn save(
    pool: &PgPool,
    person: Person,
    id: &str,
    acceptance: &Acceptance,
) -> Result<Accepted, Error> {
    let mut transaction = pool.begin().await?;
    let today: String = sqlx::query_scalar(TODAY)
        .fetch_one(&mut *transaction)
        .await?;
    let today = today.parse();
    let today = today.map_err(|_| Error::Database("the day is not readable".to_owned()))?;
    if !is_permitted(acceptance.until, today) {
        return Err(Error::EndNotPermitted);
    }
    // First the Machines, as in an evaluation. The next statement then sees what each transaction before it saved.
    let machines = machines::hold_all(&mut transaction, &acceptance.machines).await?;
    let has_id = Stored(serde_json::json!([{ "id": id }]));
    let until = acceptance.until.to_string();
    let decision = Uuid::now_v7();
    let saved = sqlx::query(SAVE)
        .bind(decision)
        .bind(id)
        .bind(person.name());
    let saved = saved.bind(&acceptance.reason).bind(&until);
    saved.execute(&mut *transaction).await?;
    let covered = sqlx::query_scalar(COVER).bind(decision).bind(&has_id);
    let covered = covered.bind(&machines).bind(id);
    let covered: Vec<Uuid> = covered.fetch_all(&mut *transaction).await?;
    let covered: BTreeSet<_> = covered.into_iter().collect();
    if covered.is_empty() {
        // Without a commit, the decision about nothing goes away.
        let is_known = sqlx::query_scalar(IS_KNOWN).bind(&has_id);
        let is_known: bool = is_known.fetch_one(&mut *transaction).await?;
        let nothing = Accepted { machine_count: 0 };
        return is_known.then_some(nothing).ok_or(Error::NoVulnerability);
    }
    let covered: Vec<_> = covered.into_iter().collect();
    let risk = Risk {
        vulnerability: id,
        reason: &acceptance.reason,
        until: &until,
    };
    let outcome = Outcome::RiskAccepted(&covered, risk);
    history::record(&mut transaction, Action::RiskAccepted, person, outcome).await?;
    transaction.commit().await?;
    Ok(Accepted {
        machine_count: covered.len(),
    })
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn accept(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    Extension(person): Extension<Person>,
    id: Result<Path<String>, PathRejection>,
    body: Result<Json<Asked>, JsonRejection>,
) -> Answer {
    let id = read_id(id)?;
    let Json(asked) = body.map_err(|_| Error::InvalidRequest)?;
    let acceptance = Acceptance::read(asked)?;
    json(in_time(save(&pool, person, &id, &acceptance)).await?)
}

/// Each value of each answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let accepted = |machine_count| serde_json::json!(Accepted { machine_count });
    vec![
        ("RiskAcceptance", accepted(0)),
        ("RiskAcceptance", accepted(2)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(machines: usize, until: &str, reason: &str) -> Asked {
        Asked {
            machine_ids: (0..machines)
                .map(|one| Uuid::from_u128(one as u128))
                .collect(),
            until: until.to_owned(),
            reason: reason.to_owned(),
        }
    }

    #[test]
    fn the_last_day_is_the_same_day_of_the_next_year() {
        let day = |text: &str| -> Date { text.parse().unwrap() };
        for (today, until, expected) in [
            ("2026-12-31", "2026-12-30", false),
            ("2026-12-31", "2026-12-31", false),
            ("2026-12-31", "2027-01-01", true),
            ("2026-12-31", "2027-12-31", true),
            ("2026-12-31", "2028-01-01", false),
            ("2028-02-29", "2029-02-28", true),
            ("2028-02-29", "2029-03-01", false),
            ("2027-02-28", "2028-02-28", true),
            ("2027-02-28", "2028-02-29", false),
        ] {
            let is_permitted = is_permitted(day(until), day(today));
            assert_eq!(is_permitted, expected, "{today}: {until}");
        }
    }

    #[test]
    fn a_wrong_request_is_refused() {
        let long = "ü".repeat(LONGEST_REASON);
        let good = Acceptance::read(asked(MOST_MACHINES, "2027-01-31", &format!(" {long}\n")));
        assert_eq!(good.ok().map(|one| one.reason), Some(long.clone()));
        let too_long = long + "a";
        for (machines, until, reason) in [
            (0, "2027-01-31", "a"),
            (MOST_MACHINES + 1, "2027-01-31", "a"),
            (1, "2027-01-31", ""),
            (1, "2027-01-31", " \n\t"),
            (1, "2027-01-31", "a\0b"),
            (1, "2027-01-31", &*too_long),
            (1, "", "a"),
            (1, "2027-02-29", "a"),
            (1, "2027-1-31", "a"),
            (1, "20270131", "a"),
            (1, "2027-01-31T00:00:00", "a"),
        ] {
            let read = Acceptance::read(asked(machines, until, reason));
            let number = reason.len();
            assert!(
                matches!(read, Err(Error::InvalidRequest)),
                "{machines} {until} {number}"
            );
        }
        // One Machine two times is one Machine, and each one has the same order in each request.
        let mut twice = asked(3, "2027-01-31", "a");
        twice.machine_ids.reverse();
        twice.machine_ids.push(Uuid::from_u128(1));
        let read = Acceptance::read(twice).ok().unwrap().machines;
        assert_eq!(read, [0, 1, 2].map(Uuid::from_u128));
    }
}
