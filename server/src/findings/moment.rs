//! What the database has about all Machines at one moment: their systems, and each list with the Machines that have it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::Error;
use super::answer::ONE_MOMENT;
use super::machine_set::MachineSet;
use super::overview::Pair;
use super::short_lists::ShortLists;
use crate::inventory::SystemRelease;
use crate::machines;

const EVALUATIONS: &str = "SELECT machine_id, state, system, release FROM findings.evaluations
    WHERE machine_id = ANY ($1)";
// 1,000 Machines have 117,000 rows, and only 1,500 different pairs.
const PAIRS: &str =
    "SELECT list_id, source_package, true, array_agg(machine_id) FROM findings.findings
    WHERE machine_id = ANY ($1) GROUP BY 1, 2";
// A Machine has one row for each date of a source package, and a name in one of them is a name for all of them.
const PAIRS_WITH_SEARCH: &str = "SELECT list_id, source_package, fits, array_agg(machine_id)
    FROM (SELECT list_id, source_package, machine_id, bool_or(strpos(lower(source_package), $2) > 0
            OR EXISTS (SELECT FROM jsonb_array_elements(packages) AS package WHERE strpos(lower(package ->> 'name'), $2) > 0))
            OVER (PARTITION BY machine_id, source_package) AS fits
        FROM findings.findings WHERE machine_id = ANY ($1)) AS finding
    GROUP BY 1, 2, 3";

pub struct Machine {
    pub id: Uuid,
    /// Text of an Agent, so a page shows it only as text.
    pub name: String,
    /// `None` until its next evaluation, and for a system that Infra does not support.
    pub release: Option<SystemRelease>,
}

/// The value of the filter System, for example `ubuntu-24.04`.
pub fn filter_id(release: &SystemRelease) -> String {
    format!("{}-{}", release.system, release.release)
}

/// A Machine that somebody removed is nowhere here.
pub struct Moment {
    /// The place of a Machine here is its place in each set.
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
    pub async fn read(
        pool: &PgPool,
        lists: &ShortLists,
        search: Option<&str>,
    ) -> Result<Self, Error> {
        let mut moment = pool.begin_with(ONE_MOMENT).await?;
        Self::read_in(&mut moment, lists, search).await
    }

    /// The same for a caller that has more questions about this moment. `connection` has a transaction of `ONE_MOMENT`.
    pub async fn read_in(
        connection: &mut PgConnection,
        lists: &ShortLists,
        search: Option<&str>,
    ) -> Result<Self, Error> {
        let known = machines::names(&mut *connection).await?;
        let known_ids: Vec<_> = known.iter().map(|(id, _)| *id).collect();
        let evaluations = sqlx::query_as(EVALUATIONS).bind(&known_ids);
        let evaluations: Vec<(Uuid, String, Option<String>, Option<String>)> =
            evaluations.fetch_all(&mut *connection).await?;
        type Row = (i64, String, bool, Vec<Uuid>);
        let rows = match search {
            None => sqlx::query_as(PAIRS).bind(&known_ids),
            Some(search) => sqlx::query_as(PAIRS_WITH_SEARCH)
                .bind(&known_ids)
                .bind(search),
        };
        let rows: Vec<Row> = rows.fetch_all(&mut *connection).await?;
        let used: BTreeSet<_> = rows.iter().map(|(list, ..)| *list).collect();
        let (lists, ids) = lists.load(connection, &used).await?;

        let is_not_assessed = |state: &str| ["no_data", "no_packages"].contains(&state);
        let not_assessed = evaluations.iter().filter(|one| is_not_assessed(&one.1));
        let not_assessed = not_assessed.count();
        let waiting = known.len() - evaluations.len();
        let releases = evaluations
            .into_iter()
            .filter_map(|(id, _, system, release)| {
                let (system, release) = system.zip(release)?;
                Some((id, SystemRelease { system, release }))
            });
        let mut releases: HashMap<_, _> = releases.collect();

        let sources: BTreeSet<_> = rows.iter().map(|(_, source, ..)| source.clone()).collect();
        let sources = Vec::from_iter(sources);
        let numbers: BTreeMap<_, _> = sources.iter().zip(0..).collect();
        let places = known_ids.iter().enumerate();
        let places: HashMap<_, _> = places.map(|(place, id)| (id, place)).collect();
        let pair = |(list, source, is_found, machines): &Row| {
            let machines = machines.iter().filter_map(|id| places.get(id).copied());
            Some(Pair {
                source: *numbers.get(source)?,
                list_id: *list,
                list: Arc::clone(lists.get(list)?),
                is_found: *is_found,
                machines: machines.collect(),
            })
        };
        let pairs: Option<Vec<_>> = rows.iter().map(pair).collect();
        let pairs = pairs.ok_or_else(|| Error::Database("a list is not there".to_owned()))?;
        let machines = known.into_iter().map(|(id, name)| Machine {
            id,
            name,
            release: releases.remove(&id),
        });
        Ok(Self {
            machines: machines.collect(),
            not_assessed,
            waiting,
            pairs,
            sources,
            ids,
        })
    }
}
