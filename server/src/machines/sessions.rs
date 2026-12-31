//! The session of each start of an Agent and the numbers of its requests, which show when two Agents use one identity.

use std::time::Instant;

use sqlx::postgres::types::PgInterval;
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::agents::{KnownAgent, lock};
use super::client_certificate::ClientCertificate;
use super::{Error, in_time};
use crate::history::{self, Action, Outcome, Person};

/// How many numbers of a session Infra keeps. An Agent sends one request after the other, so these are many more than it needs.
const KEPT_NUMBERS: usize = 64;

// Two reasons for a conflict. The next session opened more than 60 s before the request arrived. Or it opened more than 80 s
// after that: a connection ends after 80 s, so this time is from a wrong clock.
const FIND: &str = "SELECT used_numbers, replaced_at IS NOT NULL AS is_replaced,
        coalesce(replaced_at < arrived.at - interval '60 seconds' OR replaced_at > arrived.at + interval '80 seconds',
            false) AS is_too_late
    FROM machines.agent_sessions CROSS JOIN (SELECT clock_timestamp() - $3 AS at) AS arrived
    WHERE identity_id = $1 AND id = $2";
const NOTE: &str =
    "UPDATE machines.agent_sessions SET used_numbers = $3 WHERE identity_id = $1 AND id = $2";
const REPLACE_NEWEST: &str = "UPDATE machines.agent_sessions SET replaced_at = clock_timestamp()
    WHERE identity_id = $1 AND replaced_at IS NULL";
const FORGET: &str = "DELETE FROM machines.agent_sessions
    WHERE identity_id = $1 AND replaced_at < clock_timestamp() - interval '1 hour'";
const OPEN: &str = "INSERT INTO machines.agent_sessions (identity_id, id, opened_at, used_numbers)
    VALUES ($1, $2, clock_timestamp(), $3)";
const SET_CONFLICT: &str =
    "UPDATE machines.identities SET conflict_at = clock_timestamp() WHERE id = $1";

/// What each request of an Agent says about itself, and when it came.
#[derive(Clone, Copy)]
pub struct Numbered {
    pub session: Uuid,
    pub number: i64,
    arrived: Instant,
}

impl Numbered {
    /// `arrived` is the time before the body, because a slow body makes no request late.
    pub fn read(session_id: &str, number: u64, arrived: Instant) -> Result<Self, Error> {
        let session = Uuid::parse_str(session_id).ok();
        let number = i64::try_from(number).ok().filter(|number| *number > 0);
        match (session, number) {
            (Some(session), Some(number)) => Ok(Self {
                session,
                number,
                arrived,
            }),
            _ => Err(Error::InvalidRequest),
        }
    }

    /// The time since the request came. NOTE: not a time of day, because only the clock of the database counts.
    pub fn age(&self) -> PgInterval {
        PgInterval {
            months: 0,
            days: 0,
            microseconds: i64::try_from(self.arrived.elapsed().as_micros()).unwrap_or(i64::MAX),
        }
    }
}

#[derive(FromRow)]
struct Session {
    used_numbers: Vec<i64>,
    is_replaced: bool,
    is_too_late: bool,
}

/// Notes the number of this request and gives the Agent. Only the newest session of an identity gets through.
pub async fn admit(
    pool: &PgPool,
    shown: &ClientCertificate,
    request: &Numbered,
) -> Result<KnownAgent, Error> {
    in_time(enter(pool, shown, request, false)).await
}

/// The same for the first request of a start. A session that Infra does not know is the newest one then.
pub async fn open_session(
    pool: &PgPool,
    shown: &ClientCertificate,
    request: &Numbered,
) -> Result<KnownAgent, Error> {
    in_time(enter(pool, shown, request, true)).await
}

async fn enter(
    pool: &PgPool,
    shown: &ClientCertificate,
    request: &Numbered,
    is_opening: bool,
) -> Result<KnownAgent, Error> {
    let mut transaction = pool.begin().await?;
    let agent = lock(&mut transaction, shown).await?;
    let (machine, identity) = (agent.machine, agent.name.identity);
    // NOTE: a statement of its own after the lock, so that it sees what the transaction before it saved.
    let session: Option<Session> = sqlx::query_as(FIND)
        .bind(identity)
        .bind(request.session)
        .bind(request.age())
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(session) = session else {
        if !is_opening {
            tracing::info!(%machine, "Infra does not know the session of an Agent");
            return Err(Error::SessionUnknown);
        }
        open(&mut transaction, identity, request).await?;
        transaction.commit().await?;
        return Ok(agent);
    };
    let numbers = with_number(session.used_numbers, request.number);
    let Some(numbers) = numbers.filter(|_| !session.is_too_late) else {
        return Err(save_conflict(transaction, &agent).await?);
    };
    let note = sqlx::query(NOTE).bind(identity).bind(request.session);
    note.bind(numbers).execute(&mut *transaction).await?;
    // Also the number of a refused request counts as used.
    transaction.commit().await?;
    if session.is_replaced {
        tracing::info!(%machine, "Infra refused a request of an older session of an Agent");
        return Err(Error::SessionReplaced);
    }
    Ok(agent)
}

async fn open(
    transaction: &mut Transaction<'_, Postgres>,
    identity: Uuid,
    request: &Numbered,
) -> Result<(), Error> {
    for statement in [FORGET, REPLACE_NEWEST] {
        let change = sqlx::query(statement).bind(identity);
        change.execute(&mut **transaction).await?;
    }
    let open = sqlx::query(OPEN).bind(identity).bind(request.session);
    let numbers = vec![request.number];
    open.bind(numbers).execute(&mut **transaction).await?;
    Ok(())
}

/// Saves the conflict with its entry, and gives the refusal. When this fails, the next request finds the conflict again.
async fn save_conflict(
    mut transaction: Transaction<'_, Postgres>,
    agent: &KnownAgent,
) -> Result<Error, Error> {
    let machine = agent.machine;
    let conflict = sqlx::query(SET_CONFLICT).bind(agent.name.identity);
    conflict.execute(&mut *transaction).await?;
    let (action, outcome) = (Action::IdentityConflict, Outcome::DoneToMachine(machine));
    history::record(&mut transaction, action, Person::Infra, outcome).await?;
    transaction.commit().await?;
    tracing::warn!(%machine, "Infra found two Agents that use one identity");
    Ok(Error::IdentityConflict)
}

/// The numbers to keep with this one. `None` when it came before, or when it is below all kept ones: then nobody knows it.
fn with_number(mut used: Vec<i64>, number: i64) -> Option<Vec<i64>> {
    let place = used.binary_search(&number).err()?;
    if used.len() < KEPT_NUMBERS {
        used.insert(place, number);
        return Some(used);
    }
    if place == 0 {
        return None;
    }
    used.insert(place, number);
    used.remove(0);
    Some(used)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(numbers: impl IntoIterator<Item = i64>) -> Option<Vec<i64>> {
        numbers.into_iter().try_fold(Vec::new(), with_number)
    }

    #[test]
    fn numbers_come_in_any_order_and_with_gaps() {
        assert_eq!(after([5, 3, 9, 4]), Some(vec![3, 4, 5, 9]));
        assert_eq!(after([i64::MAX, 1]), Some(vec![1, i64::MAX]));
        for again in [5, 3, 9, 4] {
            assert_eq!(after([5, 3, 9, 4, again]), None, "{again}");
        }
    }

    #[test]
    fn infra_keeps_the_64_highest_numbers() {
        let full = after(101..=164).unwrap();
        assert_eq!(full.len(), 64);
        for (number, is_permitted) in [
            (1, false),
            (100, false),
            (101, false),
            (164, false),
            (165, true),
        ] {
            let after = with_number(full.clone(), number);
            assert_eq!(after.is_some(), is_permitted, "{number}");
        }
        // With 63 used ones, a lower one still has its place.
        assert_eq!(after((102..=164).chain([1])).unwrap()[..2], [1, 102]);
        let next = with_number(full, 200).unwrap();
        assert_eq!((next.len(), next[0], next[63]), (64, 102, 200));
    }

    #[test]
    fn a_request_needs_a_uuid_and_a_number_from_1() {
        let read = |id: &str, number| Numbered::read(id, number, Instant::now());
        let id = Uuid::now_v7().to_string();
        let highest = u64::try_from(i64::MAX).unwrap();
        for number in [1, highest] {
            assert!(read(&id, number).is_ok(), "{number}");
        }
        for (id, number) in [(&*id, 0), (&id, highest + 1), ("", 1), ("no UUID", 1)] {
            let error = read(id, number).err().unwrap();
            assert!(matches!(error, Error::InvalidRequest), "{id}: {number}");
        }
    }
}
