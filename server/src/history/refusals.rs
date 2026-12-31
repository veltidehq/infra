//! The entry of a refused request, and the limit that keeps a flood of refusals from filling the disk.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sqlx::PgPool;
use tokio::time::Instant;

use super::{Action, Error, Outcome, Person, in_time, record};

/// The code of a refusal whose answer has no `Reason`.
pub const UNKNOWN: &str = "unknown";

const PLACES: u8 = 10;
const PERIOD: Duration = Duration::from_secs(10 * 60);

/// What an error says about itself, in the extensions of its answer.
#[derive(Clone, Copy, Debug)]
pub struct Reason {
    pub code: &'static str,
    /// A wrong password that counted as an attempt. The count already limits these, so each one gets its entry.
    pub is_counted_attempt: bool,
}

/// A request to change something that Infra refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub action: Action,
    pub person: Person,
    pub code: &'static str,
    /// Whether the entry needs a place in the `Limit`.
    pub is_limited: bool,
}

/// How many refusals of each code got a place, and when the first one came.
/// Nobody can delete an entry, so without this, everybody who can open the address could fill the disk.
#[derive(Clone, Default)]
pub struct Limit(Arc<Mutex<HashMap<&'static str, (Instant, u8)>>>);

impl Limit {
    /// Gives a place, and says whether it is the last one. `None` when there is no place.
    fn take(&self, code: &'static str, now: Instant) -> Option<bool> {
        let mut periods = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (begin, taken) = periods.entry(code).or_insert((now, 0));
        if now.duration_since(*begin) >= PERIOD {
            (*begin, *taken) = (now, 0);
        }
        if *taken == PLACES {
            return None;
        }
        *taken += 1;
        Some(*taken == PLACES)
    }
}

/// Writes the entry in a transaction of its own. The refusal stays the same when this fails.
pub async fn record_refusal(pool: PgPool, limit: Limit, refusal: Refusal) {
    let Refusal { action, code, .. } = refusal;
    // Before the write, so that parallel requests cannot go around the limit.
    let place = if refusal.is_limited {
        limit.take(code, Instant::now())
    } else {
        Some(false)
    };
    let Some(is_limit_reached) = place else {
        return;
    };
    let outcome = Outcome::Refused {
        code,
        is_limit_reached,
    };
    if let Err(error) = in_time(save(&pool, action, refusal.person, outcome)).await {
        let action = action.name();
        tracing::warn!(action, code, cause = %error, "a refusal has no History entry");
    }
}

async fn save(
    pool: &PgPool,
    action: Action,
    person: Person,
    outcome: Outcome<'_>,
) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    record(&mut transaction, action, person, outcome).await?;
    Ok(transaction.commit().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_refusals_of_a_code_get_a_place_in_ten_minutes() {
        let limit = Limit::default();
        let begin = Instant::now();
        let after = |seconds| begin + Duration::from_secs(seconds);
        let mut ten = vec![Some(false); 9];
        ten.push(Some(true));
        // One each minute, so the period is surely counted from the first one and not from the last one.
        let taken: Vec<_> = (0..10).map(|n| limit.take("a", after(n * 60))).collect();
        assert_eq!(taken, ten);
        assert_eq!(limit.take("a", after(599)), None);
        // Another code has places of its own, and a period of its own.
        assert_eq!(limit.take("b", after(599)), Some(false));

        let again: Vec<_> = (0..10).map(|_| limit.take("a", after(600))).collect();
        assert_eq!(again, ten, "entries come again");
        assert_eq!(limit.take("a", after(1199)), None);
        assert_eq!(limit.take("a", after(1200)), Some(false));
        // A copy is the same limit, because each request gets one.
        for _ in 0..8 {
            assert_eq!(limit.clone().take("a", after(1200)), Some(false));
        }
        assert_eq!(limit.take("a", after(1200)), Some(true));
    }
}
