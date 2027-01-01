//! The longest time for an accepted risk: the one limit of the whole install, which days it permits, and its two operations.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use jiff::ToSpan;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};

use super::answer::{Answer, json};
use super::{Error, in_time};
use crate::history::{self, Action, Outcome, Person};

const PERMITTED_MONTHS: std::ops::RangeInclusive<i16> = 1..=24;
const READ: &str = "SELECT months, to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD') FROM findings.longest_acceptance";
const CHANGE: &str = "UPDATE findings.longest_acceptance SET months = $1 WHERE months <> $1";

/// The limit for an acceptance of today, by the clock of the database.
pub struct Limit {
    months: i16,
    today: Date,
}

#[derive(Serialize)]
struct Settings {
    longest_months: i16,
    last_day: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewSettings {
    longest_months: i16,
}

impl Limit {
    pub async fn read(connection: &mut PgConnection) -> Result<Self, Error> {
        let (months, today): (i16, String) = sqlx::query_as(READ).fetch_one(connection).await?;
        let today = today.parse();
        let today = today.map_err(|_| Error::Database("the day is not readable".to_owned()))?;
        Ok(Self { months, today })
    }

    /// In a month that does not have this day, it is the last day of the month.
    fn last_day(&self) -> Result<Date, Error> {
        let last = self.today.checked_add(i64::from(self.months).months());
        last.map_err(|_| Error::Database("the calendar ends".to_owned()))
    }

    /// From tomorrow to the last day.
    pub fn permits(&self, until: Date) -> Result<bool, Error> {
        Ok(until > self.today && until <= self.last_day()?)
    }

    fn settings(&self) -> Result<Settings, Error> {
        Ok(Settings {
            longest_months: self.months,
            last_day: self.last_day()?.to_string(),
        })
    }
}

pub async fn settings(State(pool): State<PgPool>) -> Answer {
    let read = async {
        let mut connection = pool.acquire().await?;
        json(Limit::read(&mut connection).await?.settings()?)
    };
    in_time(read).await
}

async fn save(pool: &PgPool, person: Person, months: i16) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    let changed = sqlx::query(CHANGE).bind(months);
    if changed.execute(&mut *transaction).await?.rows_affected() == 0 {
        return Ok(());
    }
    let (action, outcome) = (
        Action::AcceptanceLimitChanged,
        Outcome::LongestMonths(months),
    );
    history::record(&mut transaction, action, person, outcome).await?;
    Ok(transaction.commit().await?)
}

pub async fn change(
    State(pool): State<PgPool>,
    Extension(person): Extension<Person>,
    body: Result<Json<NewSettings>, JsonRejection>,
) -> Result<StatusCode, Error> {
    let Json(NewSettings { longest_months }) = body.map_err(|_| Error::InvalidRequest)?;
    if !PERMITTED_MONTHS.contains(&longest_months) {
        return Err(Error::InvalidRequest);
    }
    in_time(save(&pool, person, longest_months)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Each value of each answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let today = jiff::civil::date(2027, 1, 31);
    let limit = Limit { months: 1, today };
    vec![(
        "AcceptedRiskSettings",
        serde_json::json!(limit.settings().unwrap()),
    )]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_day_is_the_same_day_some_months_later() {
        let day = |text: &str| -> Date { text.parse().unwrap() };
        for (today, months, until, expected) in [
            ("2026-12-31", 12, "2026-12-30", false),
            ("2026-12-31", 12, "2026-12-31", false),
            ("2026-12-31", 12, "2027-01-01", true),
            ("2026-12-31", 12, "2027-12-31", true),
            ("2026-12-31", 12, "2028-01-01", false),
            ("2028-02-29", 12, "2029-02-28", true),
            ("2028-02-29", 12, "2029-03-01", false),
            ("2027-02-28", 12, "2028-02-28", true),
            ("2027-02-28", 12, "2028-02-29", false),
            ("2027-01-31", 1, "2027-02-28", true),
            ("2027-01-31", 1, "2027-03-01", false),
            ("2027-02-28", 1, "2027-03-28", true),
            ("2027-02-28", 1, "2027-03-29", false),
            ("2027-01-31", 24, "2029-01-31", true),
            ("2027-01-31", 24, "2029-02-01", false),
        ] {
            let limit = Limit {
                months,
                today: day(today),
            };
            let is_permitted = limit.permits(day(until)).unwrap();
            assert_eq!(is_permitted, expected, "{today}, {months}: {until}");
        }
    }

    #[test]
    fn only_a_whole_number_is_readable() {
        let read = |text: &str| serde_json::from_str::<NewSettings>(text).is_ok();
        assert!(read(r#"{"longest_months": 3}"#));
        for wrong in ["1.5", "\"3\"", "null", "3, \"until\": 1", "99999"] {
            let body = format!(r#"{{"longest_months": {wrong}}}"#);
            assert!(!read(&body), "{body}");
        }
    }
}
