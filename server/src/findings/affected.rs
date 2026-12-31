//! The Machines that have one vulnerability now: one row for each, with its installed versions, the versions that close it, and its fix.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use axum::extract::rejection::PathRejection;
use axum::extract::{Extension, Path, State};
use serde::Serialize;
use sqlx::types::Json as Stored;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::answer::{Answer, ONE_MOMENT, json};
use super::evaluate::Named;
use super::fix::Fix;
use super::lists::Entry;
use super::moment::{Machine, Moment};
use super::short_lists::ShortLists;
use super::vulnerability::read_id;
use super::{Error, in_time};
use crate::history::Scope;

const ENTRIES: &str =
    "SELECT list.id, one FROM findings.lists AS list, jsonb_array_elements(list.findings) AS one
    WHERE list.id = ANY ($1) AND one ->> 'id' = $2";
const FINDINGS: &str = "SELECT machine_id,
        to_char(open_since AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), packages, list_id
    FROM findings.findings WHERE list_id = ANY ($1) AND machine_id = ANY ($2)";
/// A Machine without such an update has one empty row, and one whose updates nobody knows has none.
const UPDATES: &str =
    "SELECT machine_id, one ->> 'offered_version', (one ->> 'list_id')::bigint FROM findings.evaluations
    LEFT JOIN LATERAL jsonb_array_elements(updates) AS one
        ON one ->> 'source_package' = ANY ($2) AND one ->> 'list_id' IS NOT NULL
    WHERE machine_id = ANY ($1) AND updates IS NOT NULL";
const CLOSING: &str = "SELECT id FROM findings.lists WHERE id = ANY ($1) AND findings @> $2";

/// The Findings of the vulnerability in one row of the database.
struct Found {
    machine: Uuid,
    since: String,
    /// All packages of the row.
    packages: Vec<Named>,
    list: i64,
}

/// What the database has about one vulnerability.
struct Known {
    findings: Vec<Found>,
    /// The vulnerability in each list that has it.
    entries: HashMap<i64, Entry>,
    /// The versions that close it, for each Machine whose updates somebody knows.
    offered: HashMap<Uuid, BTreeSet<String>>,
}

#[derive(Debug, Serialize)]
struct Affected<'a> {
    id: Uuid,
    /// Text of an Agent, so a page shows it only as text.
    name: &'a str,
    system: Option<&'a str>,
    release: Option<&'a str>,
    state: &'static str,
    open_since: &'a str,
    fix: Fix,
    installed: BTreeSet<&'a Named>,
    /// `None` when nobody knows it.
    offered_versions: Option<&'a BTreeSet<String>>,
}

#[derive(Serialize)]
struct Shown<'a> {
    machines: Vec<Affected<'a>>,
}

/// Each package of the row that has the vulnerability.
fn packages_of<'a>(found: &'a Found, entry: &Entry) -> Vec<&'a Named> {
    let is_own = |place: &usize| entry.places.is_empty() || entry.places.contains(place);
    let packages = found.packages.iter().enumerate();
    let own = packages.filter(|(place, _)| is_own(place));
    own.map(|(_, package)| package).collect()
}

/// By the name and then by the ID. A Machine without a row in `known` is not there.
fn rows<'a>(machines: &'a [Machine], known: &'a Known) -> Vec<Affected<'a>> {
    let mut of_machines: BTreeMap<Uuid, Vec<(&Found, &Entry)>> = BTreeMap::new();
    for found in &known.findings {
        if let Some(entry) = known.entries.get(&found.list) {
            let own = of_machines.entry(found.machine).or_default();
            own.push((found, entry));
        }
    }
    let row = |one: &'a Machine| {
        let own = of_machines.get(&one.id)?;
        let release = one.release.as_ref();
        let fix = own.iter().map(|(_, entry)| entry.fix).max()?;
        let offered = known.offered.get(&one.id);
        let is_fixed_somewhere = own.iter().any(|(_, entry)| entry.fix == Fix::Available);
        Some(Affected {
            id: one.id,
            name: &one.name,
            system: release.map(|one| &*one.system),
            release: release.map(|one| &*one.release),
            state: "open",
            open_since: own.iter().map(|(found, _)| &*found.since).min()?,
            fix,
            installed: own
                .iter()
                .flat_map(|(found, entry)| packages_of(found, entry))
                .collect(),
            // NOTE: a newer kernel can be installed already. Then there is a fix without an update, and "none" would be wrong.
            offered_versions: offered.filter(|all| !is_fixed_somewhere || !all.is_empty()),
        })
    };
    let mut rows: Vec<_> = machines.iter().filter_map(row).collect();
    rows.sort_by_key(|one| (one.name, one.id));
    rows
}

async fn read_offered(
    connection: &mut PgConnection,
    id: &str,
    machines: &[Uuid],
    sources: &[&str],
) -> Result<HashMap<Uuid, BTreeSet<String>>, Error> {
    let updates = sqlx::query_as(UPDATES).bind(machines).bind(sources);
    let updates: Vec<(Uuid, Option<String>, Option<i64>)> =
        updates.fetch_all(&mut *connection).await?;
    let lists: BTreeSet<_> = updates.iter().filter_map(|(.., list)| *list).collect();
    let lists: Vec<_> = lists.into_iter().collect();
    let closing = sqlx::query_scalar(CLOSING).bind(lists);
    let closing = closing.bind(Stored(serde_json::json!([{ "id": id }])));
    let closing: Vec<i64> = closing.fetch_all(connection).await?;
    let closing: BTreeSet<_> = closing.into_iter().collect();
    let mut offered: HashMap<_, BTreeSet<_>> = HashMap::new();
    for (machine, version, list) in updates {
        let own = offered.entry(machine).or_default();
        if list.is_some_and(|list| closing.contains(&list)) {
            own.extend(version);
        }
    }
    Ok(offered)
}

// ponytail: an open page asks for all Machines of the CVE each minute, 0.2 s with 1,000 of them. More need pages.
async fn read(pool: &PgPool, lists: &ShortLists, id: &str) -> Answer {
    let mut connection = pool.begin_with(ONE_MOMENT).await?;
    let moment = Moment::read_in(&mut connection, lists, None).await?;
    let number = moment.number_of(id).ok_or(Error::NoVulnerability)?;
    let pairs = moment.pairs.iter();
    let own = pairs.filter(|pair| pair.list.iter().any(|one| one.vulnerability == number));
    let own: Vec<_> = own.collect();
    if own.is_empty() {
        return Err(Error::NoVulnerability);
    }
    let list_ids: BTreeSet<_> = own.iter().map(|pair| pair.list_id).collect();
    let list_ids: Vec<_> = list_ids.into_iter().collect();
    let sources: BTreeSet<_> = own.iter().map(|pair| moment.name_of(pair.source)).collect();
    let sources: Vec<_> = sources.into_iter().collect();
    let places: BTreeSet<_> = own.iter().flat_map(|pair| pair.machines.places()).collect();
    let machines = places
        .into_iter()
        .filter_map(|place| moment.machines.get(place));
    let machines: Vec<_> = machines.map(|one| one.id).collect();

    let entries = sqlx::query_as(ENTRIES).bind(&list_ids).bind(id);
    let entries: Vec<(i64, Stored<Entry>)> = entries.fetch_all(&mut *connection).await?;
    let entries = entries
        .into_iter()
        .map(|(list, Stored(entry))| (list, entry));
    type Row = (Uuid, String, Stored<Vec<Named>>, i64);
    let findings = sqlx::query_as(FINDINGS).bind(&list_ids).bind(&machines);
    let findings: Vec<Row> = findings.fetch_all(&mut *connection).await?;
    let findings = findings
        .into_iter()
        .map(|(machine, since, Stored(packages), list)| Found {
            machine,
            since,
            packages,
            list,
        });
    let known = Known {
        findings: findings.collect(),
        entries: entries.collect(),
        offered: read_offered(&mut connection, id, &machines, &sources).await?,
    };
    json(Shown {
        machines: rows(&moment.machines, &known),
    })
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn machines(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    Extension(lists): Extension<ShortLists>,
    id: Result<Path<String>, PathRejection>,
) -> Answer {
    let id = read_id(id)?;
    in_time(read(&pool, &lists, &id)).await
}

#[cfg(test)]
pub mod tests;
