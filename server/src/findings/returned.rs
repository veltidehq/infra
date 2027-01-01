//! Which Findings are back in the Main List because their acceptance ended, since when and why: for all Machines and for one.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde::Serialize;
use sqlx::PgConnection;
use uuid::Uuid;

use super::Error;
use super::machine_set::MachineSet;
use super::overview::Pair;

const OF_ALL: &str = "SELECT vulnerability_id, source_package, to_char(since, 'YYYY-MM-DD'), cause, array_agg(machine_id)
    FROM findings.returned_now WHERE $1 IS NULL OR vulnerability_id = $1 GROUP BY 1, 2, 3, 4";
const OF_ONE: &str = "SELECT source_package, vulnerability_id, to_char(since, 'YYYY-MM-DD'), cause
    FROM findings.returned_now WHERE machine_id = $1";

/// Why an acceptance ended before its Finding. Of two on one day, a list shows the first one.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    Exploited,
    Severity,
    Person,
    RecordContinued,
    /// The end date came. Nothing writes it, because no job runs then.
    Time,
}

impl Cause {
    pub const ALL: [Self; 5] = [
        Self::Exploited,
        Self::Severity,
        Self::Person,
        Self::RecordContinued,
        Self::Time,
    ];

    pub const fn word(self) -> &'static str {
        match self {
            Self::Exploited => "exploited",
            Self::Severity => "severity",
            Self::Person => "person",
            Self::RecordContinued => "record_continued",
            Self::Time => "time",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReturnedRisk {
    /// A day in UTC, for example `2027-01-31`.
    pub since: String,
    pub cause: Cause,
}

/// The largest one is the one that a list shows: the newest day, and then the first cause.
impl Ord for ReturnedRisk {
    fn cmp(&self, other: &Self) -> Ordering {
        let key = |one: &Self| Reverse(one.cause);
        (&self.since, key(self)).cmp(&(&other.since, key(other)))
    }
}

impl PartialOrd for ReturnedRisk {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The Findings of one vulnerability below one source package that are back since the same day with the same cause.
pub struct Returned {
    pub source: u32,
    pub risk: ReturnedRisk,
    pub machines: MachineSet,
}

/// By the number of the vulnerability.
pub type OfAll = HashMap<u32, Vec<Returned>>;

/// The same as the database has it.
pub struct Row {
    pub vulnerability: String,
    pub source: String,
    pub risk: ReturnedRisk,
    pub machines: Vec<Uuid>,
}

fn read(since: String, cause: &str) -> Result<ReturnedRisk, Error> {
    let cause = Cause::ALL.into_iter().find(|one| one.word() == cause);
    let cause = cause.ok_or_else(|| Error::Database("a saved row is not readable".to_owned()))?;
    Ok(ReturnedRisk { since, cause })
}

/// All of them, or the ones of one vulnerability.
/// ponytail: at each request, one ID for each Finding that is back, as for the accepted ones.
pub async fn of_all(
    connection: &mut PgConnection,
    vulnerability: Option<&str>,
) -> Result<Vec<Row>, Error> {
    type Saved = (String, String, String, String, Vec<Uuid>);
    let rows = sqlx::query_as(OF_ALL).bind(vulnerability);
    let rows: Vec<Saved> = rows.fetch_all(connection).await?;
    let row = |(vulnerability, source, since, cause, machines): Saved| {
        Ok(Row {
            vulnerability,
            source,
            risk: read(since, &cause)?,
            machines,
        })
    };
    rows.into_iter().map(row).collect()
}

/// With numbers in place of the names, as in the lists.
pub fn by_number(
    rows: Vec<Row>,
    sources: &BTreeMap<&String, u32>,
    ids: &[Arc<str>],
    places: &HashMap<Uuid, usize>,
) -> OfAll {
    let mut all = OfAll::new();
    if rows.is_empty() {
        return all;
    }
    let numbers: HashMap<&str, u32> = ids.iter().map(|id| &**id).zip(0..).collect();
    for row in rows {
        let found = sources
            .get(&row.source)
            .zip(numbers.get(&*row.vulnerability));
        let Some((source, vulnerability)) = found else {
            continue;
        };
        let machines = row.machines.iter().filter_map(|id| places.get(id).copied());
        all.entry(*vulnerability).or_default().push(Returned {
            source: *source,
            risk: row.risk,
            machines: machines.collect(),
        });
    }
    all
}

/// The one that a row shows, and how many Machines have it. `parts` are the Findings of the row, by their source package.
pub fn newest<'a>(
    returned: &'a [Returned],
    parts: impl Iterator<Item = (u32, &'a MachineSet)>,
) -> Option<(&'a ReturnedRisk, usize)> {
    let mut of_risks: BTreeMap<&ReturnedRisk, MachineSet> = BTreeMap::new();
    for (source, machines) in parts {
        for one in returned.iter().filter(|one| one.source == source) {
            let own = one.machines.both(machines);
            if !own.is_empty() {
                of_risks.entry(&one.risk).or_default().add(&own);
            }
        }
    }
    let (risk, machines) = of_risks.pop_last()?;
    Some((risk, machines.len()))
}

/// The newest one of each Machine, by its place, for one vulnerability that it has now.
pub fn of_machines<'a>(
    returned: &'a [Returned],
    pairs: &[Pair],
    vulnerability: u32,
) -> BTreeMap<usize, &'a ReturnedRisk> {
    let mut newest: BTreeMap<usize, &ReturnedRisk> = BTreeMap::new();
    let now = pairs.iter().filter(|pair| !pair.state.has_ended());
    for pair in now.filter(|pair| pair.has(vulnerability)) {
        for one in returned.iter().filter(|one| one.source == pair.source) {
            for place in one.machines.both(&pair.machines).places() {
                let last = newest.entry(place).or_insert(&one.risk);
                *last = (*last).max(&one.risk);
            }
        }
    }
    newest
}

/// The ones of one Machine, each with its source package and its ID.
pub async fn of_machine(
    connection: &mut PgConnection,
    machine: Uuid,
) -> Result<Vec<(String, String, ReturnedRisk)>, Error> {
    type Saved = (String, String, String, String);
    let rows = sqlx::query_as(OF_ONE).bind(machine);
    let rows: Vec<Saved> = rows.fetch_all(connection).await?;
    let row = |(source, id, since, cause): Saved| Ok((source, id, read(since, &cause)?));
    rows.into_iter().map(row).collect()
}

#[cfg(test)]
mod tests;
