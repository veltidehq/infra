//! What the database has about all Machines at one moment: their systems, and each list with the Machines that have it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::Error;
use super::accepted::{self, Decision};
use super::answer::ONE_MOMENT;
use super::machine_set::MachineSet;
use super::overview::Pair;
use super::returned;
use super::short_lists::ShortLists;
use super::state::FindingState;
use crate::inventory::SystemRelease;
use crate::machines;

const EVALUATIONS: &str = "SELECT machine_id, state, system, release FROM findings.evaluations
    WHERE machine_id = ANY ($1)";
// 1,000 Machines have 117,000 rows, and only 1,500 different pairs. A Machine that somebody removed has only closed Findings, and one
// from before this rule has none that counts.
const PAIRS: &str =
    "SELECT list_id, source_package, state, true, array_agg(machine_id) FROM findings.findings
    WHERE state = ANY ($2) AND (state = 'closed' OR machine_id = ANY ($1)) GROUP BY 1, 2, 3";
// A Machine has one row for each date of a source package, and a name in one of them is a name for all of them.
const PAIRS_WITH_SEARCH: &str = "SELECT list_id, source_package, state, fits, array_agg(machine_id)
    FROM (SELECT list_id, source_package, state, machine_id, bool_or(strpos(lower(source_package), $3) > 0
            OR EXISTS (SELECT FROM jsonb_array_elements(packages) AS package WHERE strpos(lower(package ->> 'name'), $3) > 0))
            OVER (PARTITION BY machine_id, source_package) AS fits
        FROM findings.findings WHERE state = ANY ($2) AND (state = 'closed' OR machine_id = ANY ($1))) AS finding
    GROUP BY 1, 2, 3, 4";
const PAIRS_OF_ONE: &str = "SELECT list_id, source_package, state, true, array_agg(machine_id) FROM findings.findings
    WHERE list_id IN (SELECT id FROM findings.lists WHERE findings @> $2) AND (state = 'closed' OR machine_id = ANY ($1))
    GROUP BY 1, 2, 3";

/// Which Findings a question is about.
#[derive(Clone, Copy)]
pub enum About<'a> {
    /// All Findings with these states, and which ones of them fit a search.
    States(&'static [FindingState], Option<&'a str>),
    /// Each list with this vulnerability, in all states.
    Vulnerability(&'a str),
}

pub struct Machine {
    pub id: Uuid,
    /// Text of an Agent, so a page shows it only as text.
    pub name: String,
    /// `None` until its next evaluation, and for a system that Infra does not support.
    pub release: Option<SystemRelease>,
    pub is_removed: bool,
}

/// The value of the filter System, for example `ubuntu-24.04`.
pub fn filter_id(release: &SystemRelease) -> String {
    format!("{}-{}", release.system, release.release)
}

/// A Machine that somebody removed is only here with a closed Finding, and then only in `machines`.
pub struct Moment {
    /// The place of a Machine here is its place in each set. The removed ones are the last ones.
    pub machines: Vec<Machine>,
    /// Without an answer for any package.
    pub not_assessed: usize,
    /// Without an evaluation.
    pub waiting: usize,
    pub pairs: Vec<Pair>,
    /// In the order of the names, so that a lower number is the earlier name.
    pub sources: Vec<String>,
    /// The ID for each number in the lists.
    pub ids: Vec<Arc<str>>,
    /// Each decision that accepts a risk now. The one that ends first is first.
    pub decisions: Vec<Decision>,
    /// Each Finding of now whose acceptance ended.
    pub returned: returned::OfAll,
}

impl Moment {
    /// The number of an ID in the lists. `None` for one that Infra never found.
    pub fn number_of(&self, id: &str) -> Option<u32> {
        let number = self.ids.iter().position(|one| **one == *id);
        number.and_then(|number| u32::try_from(number).ok())
    }

    pub fn name_of(&self, source: u32) -> &str {
        self.sources.get(source as usize).map_or("", String::as_str)
    }

    /// The Machines with this value of the filter. An unknown one has none.
    pub fn with_system(&self, id: &str) -> MachineSet {
        self.with_release(|release| filter_id(release) == id)
    }

    pub fn with_release(&self, is_one: impl Fn(&SystemRelease) -> bool) -> MachineSet {
        let machines = self.machines.iter().enumerate();
        let own = machines.filter(|(_, one)| one.release.as_ref().is_some_and(&is_one));
        own.map(|(place, _)| place).collect()
    }

    /// NOTE: the caller has the scope of the person. Now the only one is all Machines.
    pub async fn read(pool: &PgPool, lists: &ShortLists, about: About<'_>) -> Result<Self, Error> {
        let mut moment = pool.begin_with(ONE_MOMENT).await?;
        Self::read_in(&mut moment, lists, about).await
    }

    /// The same for a caller that has more questions about this moment. `connection` has a transaction of `ONE_MOMENT`.
    pub async fn read_in(
        connection: &mut PgConnection,
        lists: &ShortLists,
        about: About<'_>,
    ) -> Result<Self, Error> {
        let known = machines::names(&mut *connection).await?;
        let known_ids: Vec<_> = known.iter().map(|(id, _)| *id).collect();
        let rows = read_rows(connection, &known_ids, about).await?;
        let used: BTreeSet<_> = rows.iter().map(|one| one.list).collect();
        let (lists, ids) = lists.load(connection, &used).await?;
        let machines = read_machines(connection, known, &rows).await?;
        let only = match about {
            About::States(..) => None,
            About::Vulnerability(id) => Some(id),
        };
        let (accepted, returned) = match about {
            // An ended Finding has neither of them.
            About::States(states, _) if states.iter().all(|one| one.has_ended()) => {
                Default::default()
            }
            _ => (
                accepted::of_all(connection, only).await?,
                returned::of_all(connection, only).await?,
            ),
        };

        let sources: BTreeSet<_> = rows.iter().map(|one| one.source.clone()).collect();
        let sources = Vec::from_iter(sources);
        let numbers: BTreeMap<_, _> = sources.iter().zip(0..).collect();
        let places = machines.all.iter().enumerate();
        let places: HashMap<_, _> = places.map(|(place, one)| (one.id, place)).collect();
        let (decisions, accepted) = accepted::by_source(accepted, &numbers, &ids, &places);
        let returned = returned::by_number(returned, &numbers, &ids, &places);
        let pair = |row: &Row| {
            let machines = row.machines.iter();
            let machines = machines.filter_map(|id| places.get(id).copied());
            let source = *numbers.get(&row.source)?;
            Some(Pair {
                source,
                list_id: row.list,
                list: Arc::clone(lists.get(&row.list)?),
                state: row.state,
                is_found: row.is_found,
                machines: machines.collect(),
                accepted: accepted.get(&source).cloned(),
            })
        };
        let pairs: Option<Vec<_>> = rows.iter().map(pair).collect();
        let pairs = pairs.ok_or_else(|| Error::Database("a list is not there".to_owned()))?;
        Ok(Self {
            machines: machines.all,
            not_assessed: machines.not_assessed,
            waiting: machines.waiting,
            pairs,
            sources,
            ids,
            decisions,
            returned,
        })
    }
}

/// A list below a source package, with the Machines that have it in one state.
struct Row {
    list: i64,
    source: String,
    state: FindingState,
    is_found: bool,
    machines: Vec<Uuid>,
}

async fn read_rows(
    connection: &mut PgConnection,
    known: &[Uuid],
    about: About<'_>,
) -> Result<Vec<Row>, Error> {
    type Saved = (i64, String, String, bool, Vec<Uuid>);
    let words = |states: &[FindingState]| states.iter().map(|one| one.word()).collect::<Vec<_>>();
    let rows = match about {
        About::States(states, None) => sqlx::query_as(PAIRS).bind(known).bind(words(states)),
        About::States(states, Some(search)) => sqlx::query_as(PAIRS_WITH_SEARCH)
            .bind(known)
            .bind(words(states))
            .bind(search),
        About::Vulnerability(id) => sqlx::query_as(PAIRS_OF_ONE)
            .bind(known)
            .bind(Json(serde_json::json!([{ "id": id }]))),
    };
    let rows: Vec<Saved> = rows.fetch_all(connection).await?;
    let row = |(list, source, state, is_found, machines): Saved| {
        let state = FindingState::read(&state)
            .ok_or_else(|| Error::Database("a saved row is not readable".to_owned()))?;
        Ok(Row {
            list,
            source,
            state,
            is_found,
            machines,
        })
    };
    rows.into_iter().map(row).collect()
}

struct Machines {
    all: Vec<Machine>,
    not_assessed: usize,
    waiting: usize,
}

/// The ones that Infra knows, and then each other one of the rows. Only the first ones count.
async fn read_machines(
    connection: &mut PgConnection,
    known: Vec<(Uuid, String)>,
    rows: &[Row],
) -> Result<Machines, Error> {
    let known_ids: BTreeSet<_> = known.iter().map(|(id, _)| *id).collect();
    let others = rows.iter().flat_map(|row| &row.machines).copied();
    let removed: BTreeSet<_> = others.filter(|id| !known_ids.contains(id)).collect();
    let removed: Vec<_> = removed.into_iter().collect();
    let removed = if removed.is_empty() {
        HashMap::new()
    } else {
        machines::names_of_any(&mut *connection, &removed).await?
    };
    let all: Vec<_> = known_ids.iter().chain(removed.keys()).copied().collect();
    let evaluations = sqlx::query_as(EVALUATIONS).bind(&all);
    let evaluations: Vec<(Uuid, String, Option<String>, Option<String>)> =
        evaluations.fetch_all(connection).await?;
    let counted = evaluations.iter().filter(|one| known_ids.contains(&one.0));
    let counted: Vec<_> = counted.map(|one| one.1.as_str()).collect();
    let is_not_assessed = |state: &&&str| ["no_data", "no_packages"].contains(*state);
    let not_assessed = counted.iter().filter(is_not_assessed).count();
    let waiting = known.len() - counted.len();
    let releases = evaluations
        .into_iter()
        .filter_map(|(id, _, system, release)| {
            let (system, release) = system.zip(release)?;
            Some((id, SystemRelease { system, release }))
        });
    let mut releases: HashMap<_, _> = releases.collect();
    let known = known.into_iter().map(|(id, name)| (id, name, false));
    let removed = removed.into_iter().map(|(id, one)| (id, one.name, true));
    let machine = |(id, name, is_removed): (Uuid, String, bool)| Machine {
        release: releases.remove(&id),
        id,
        name,
        is_removed,
    };
    Ok(Machines {
        all: known.chain(removed).map(machine).collect(),
        not_assessed,
        waiting,
    })
}
