//! The lists of Findings in memory, in a short form, for the page about all Machines. A list never changes, so a copy is never
//! wrong. 1,000 Machines have about 8 MB of them, and 60 MB in the database.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use sqlx::PgConnection;

use super::Error;
use super::fix::Fix;
use super::lists::Entry;
use crate::vulndata::Severity;

const LISTS: &str = "SELECT id, findings::text FROM findings.lists WHERE id = ANY ($1)";
/// So many together. Each part stays, so a first request that is too late helps the next one.
const PART: usize = 200;
/// The badge asks each minute, and a filter needs other lists. Without this, each one would remove the lists of the other one.
const KEPT_FOR: Duration = Duration::from_secs(60 * 60);

/// One Finding of a list, with a number in place of its ID.
#[derive(Clone, Copy, Debug)]
pub struct Short {
    pub vulnerability: u32,
    pub severity: Severity,
    pub fix: Fix,
    pub is_exploited: bool,
    pub score: Option<Score>,
}

/// In tenths, because a CVSS score has one digit after the point.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Score(u8);

impl From<f64> for Score {
    fn from(score: f64) -> Self {
        Self((score * 10.0).round() as u8)
    }
}

impl From<Score> for f64 {
    fn from(Score(tenths): Score) -> Self {
        Self::from(tenths) / 10.0
    }
}

pub type List = Arc<[Short]>;

/// All requests share it.
#[derive(Clone, Default)]
pub struct ShortLists(Arc<Mutex<Kept>>);

#[derive(Default)]
struct Kept {
    /// By their numbers. ponytail: an ID stays until the next start, about 100 bytes for each one that the data ever had.
    ids: Vec<Arc<str>>,
    numbers: HashMap<Arc<str>, u32>,
    /// Each one with its last use.
    lists: HashMap<i64, (List, Instant)>,
}

impl Kept {
    fn number_of(&mut self, id: String) -> Result<u32, Error> {
        if let Some(number) = self.numbers.get(id.as_str()) {
            return Ok(*number);
        }
        let number = u32::try_from(self.ids.len())
            .map_err(|_| Error::Database("too many different IDs".to_owned()))?;
        let id: Arc<str> = id.into();
        self.ids.push(Arc::clone(&id));
        self.numbers.insert(id, number);
        Ok(number)
    }

    fn add(&mut self, list: i64, entries: Vec<Entry>) -> Result<List, Error> {
        let entries = entries.into_iter().map(|entry| {
            Ok::<_, Error>(Short {
                vulnerability: self.number_of(entry.id)?,
                severity: entry.severity,
                fix: entry.fix,
                is_exploited: entry.is_exploited,
                score: entry.score.map(Score::from),
            })
        });
        let entries: List = entries.collect::<Result<_, _>>()?;
        self.lists
            .insert(list, (Arc::clone(&entries), Instant::now()));
        Ok(entries)
    }

    fn list(&mut self, id: i64, now: Instant) -> Option<List> {
        let (list, last_use) = self.lists.get_mut(&id)?;
        *last_use = now;
        Some(Arc::clone(list))
    }

    fn forget_unused(&mut self, now: Instant) {
        let is_used = |last_use: Instant| now.saturating_duration_since(last_use) < KEPT_FOR;
        self.lists.retain(|_, (_, last_use)| is_used(*last_use));
    }
}

impl ShortLists {
    fn lock(&self) -> MutexGuard<'_, Kept> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn keep(&self, part: Vec<(i64, String)>) -> Result<Vec<(i64, List)>, Error> {
        let read = |(id, list): (i64, String)| {
            let entries: Vec<Entry> = serde_json::from_str(&list)
                .map_err(|_| Error::Database("a saved list is not readable".to_owned()))?;
            Ok((id, self.lock().add(id, entries)?))
        };
        part.into_iter().map(read).collect()
    }

    /// The lists that are `used` by this question, and the ID for each number. A list that no question used for an hour goes.
    pub async fn load(
        &self,
        connection: &mut PgConnection,
        used: &BTreeSet<i64>,
    ) -> Result<(BTreeMap<i64, List>, Vec<Arc<str>>), Error> {
        let mut lists: BTreeMap<_, _> = {
            let mut kept = self.lock();
            let now = Instant::now();
            let known = used.iter();
            known
                .filter_map(|id| Some((*id, kept.list(*id, now)?)))
                .collect()
        };
        let missing = used.iter().filter(|id| !lists.contains_key(*id)).copied();
        let missing: Vec<_> = missing.collect();
        for part in missing.chunks(PART) {
            let part = sqlx::query_as(LISTS).bind(part).fetch_all(&mut *connection);
            let part: Vec<(i64, String)> = part.await?;
            let own = self.clone();
            let part = tokio::task::spawn_blocking(move || own.keep(part)).await;
            lists.extend(part.map_err(|_| Error::Database("a list failed".to_owned()))??);
        }
        let mut kept = self.lock();
        kept.forget_unused(Instant::now());
        Ok((lists, kept.ids.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = r#"[{"id": "CVE-1", "severity": "High", "score": 7.8, "is_exploited": true, "fix": "held"},
        {"id": "CVE-2", "severity": "Low", "fix": "refused", "places": [1]}]"#;

    #[test]
    fn a_short_list_says_the_same_and_an_id_has_one_number() {
        let lists = ShortLists::default();
        let kept = lists
            .keep(vec![(7, LIST.to_owned()), (8, LIST.to_owned())])
            .unwrap();
        let [(7, first), (8, second)] = &kept[..] else {
            panic!("other lists");
        };
        assert_eq!(
            (first[0].severity, first[0].fix),
            (Severity::High, Fix::Held)
        );
        assert!(first[0].is_exploited && !first[1].is_exploited);
        assert_eq!(
            (first[0].score.map(f64::from), first[1].score.is_none()),
            (Some(7.8), true)
        );
        assert_eq!(first[1].vulnerability, second[1].vulnerability);
        let ids: Vec<_> = lists.lock().ids.iter().map(ToString::to_string).collect();
        assert_eq!(ids, ["CVE-1", "CVE-2"]);
        assert_eq!(size_of::<Short>(), 12);
        let wrong = lists.keep(vec![(9, "{}".to_owned())]);
        assert!(matches!(wrong, Err(Error::Database(_))));
    }

    #[test]
    fn a_list_stays_for_an_hour_after_its_last_use() {
        let lists = ShortLists::default();
        let both = vec![(7, LIST.to_owned()), (8, LIST.to_owned())];
        lists.keep(both).unwrap();
        let mut kept = lists.lock();
        let later = |minutes: u64| Instant::now() + Duration::from_secs(minutes * 60);
        assert!(kept.list(7, later(30)).is_some());
        kept.forget_unused(later(59));
        assert_eq!(kept.lists.len(), 2);
        kept.forget_unused(later(61));
        assert_eq!(kept.lists.keys().collect::<Vec<_>>(), [&7]);
        assert!(kept.list(8, later(61)).is_none());
    }

    #[test]
    fn each_score_comes_back_as_it_was() {
        for tenths in 0..=100 {
            let score: f64 = format!("{}.{}", tenths / 10, tenths % 10).parse().unwrap();
            assert_eq!(f64::from(Score::from(score)), score);
        }
    }
}
