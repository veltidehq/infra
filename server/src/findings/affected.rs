//! The Machines that have or had one vulnerability: one row for each, with its state, its installed versions, the versions that close
//! it, its fix, and what must start again.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use axum::extract::rejection::PathRejection;
use axum::extract::{Extension, Path, State};
use serde::Serialize;
use sqlx::types::Json as Stored;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::accepted::{AcceptedRisk, whole_machines};
use super::answer::{Answer, ONE_MOMENT, json};
use super::confirmation::Confirmation;
use super::finding::{InUse, Named, Place};
use super::fix::Fix;
use super::lists::Entry;
use super::moment::{About, Machine, Moment};
use super::returned::{self, ReturnedRisk};
use super::short_lists::ShortLists;
use super::state::FindingState;
use super::vulnerability::read_id;
use super::{Error, in_time};
use crate::history::Scope;
use crate::inventory::Restart;
use crate::machines::{self, Wait};

const ENTRIES: &str =
    "SELECT list.id, one FROM findings.lists AS list, jsonb_array_elements(list.findings) AS one
    WHERE list.id = ANY ($1) AND one ->> 'id' = $2";
const FINDINGS: &str = "SELECT machine_id, state,
        to_char(since AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), packages, list_id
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
    state: FindingState,
    since: String,
    /// All packages of the row.
    packages: Vec<Place>,
    list: i64,
}

/// What the database has about one vulnerability.
struct Known {
    findings: Vec<Found>,
    /// The vulnerability in each list that has it.
    entries: HashMap<i64, Entry>,
    /// The versions that close it, for each Machine whose updates somebody knows.
    offered: HashMap<Uuid, BTreeSet<String>>,
    /// Of each Machine with a fixed Finding.
    waits: HashMap<Uuid, Wait>,
    /// Of each Machine whose Findings of now are all accepted.
    accepted: HashMap<Uuid, AcceptedRisk>,
    /// The newest one of each Machine.
    returned: HashMap<Uuid, ReturnedRisk>,
}

#[derive(Debug, Serialize)]
struct Affected<'a> {
    id: Uuid,
    /// Text of an Agent, so a page shows it only as text.
    name: &'a str,
    system: Option<&'a str>,
    release: Option<&'a str>,
    is_removed: bool,
    state: &'static str,
    since: &'a str,
    came_back: bool,
    /// `None` for each Machine that is not Fixed.
    confirmation: Option<Confirmation>,
    /// `None` for each Machine that is not Closed.
    closed_by: Option<&'static str>,
    /// `None` when the Machine does not have it any more.
    fix: Option<Fix>,
    /// After the end, the last packages that had it.
    installed: BTreeSet<&'a Named>,
    removed_packages: BTreeSet<&'a Named>,
    /// `None` when nobody knows it. Empty for a Machine that is not open, because it needs none.
    offered_versions: Option<BTreeSet<&'a str>>,
    /// `None` for a Machine whose installed version has the vulnerability.
    restart: Option<Restart>,
    /// The old versions in use that somebody knows.
    old_versions: BTreeSet<&'a str>,
    /// `None` while one Finding that it has now is not accepted.
    accepted_risk: Option<&'a AcceptedRisk>,
    returned_risk: Option<&'a ReturnedRisk>,
}

#[derive(Serialize)]
struct Shown<'a> {
    machines: Vec<Affected<'a>>,
}

/// Each package of the row that has the vulnerability.
fn packages_of<'a>(found: &'a Found, entry: &Entry) -> Vec<&'a Place> {
    let is_own = |place: &usize| entry.places.is_empty() || entry.places.contains(place);
    let packages = found.packages.iter().enumerate();
    let own = packages.filter(|(place, _)| is_own(place));
    own.map(|(_, package)| package).collect()
}

/// By the state, so that no fixed Machine hides an open one, and then by the name and the ID. A Machine without a row in `known` is
/// not there.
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
        let state = own.iter().map(|(found, _)| found.state).min()?;
        Some((state, affected(one, own, state, known)?))
    };
    let mut rows: Vec<_> = machines.iter().filter_map(row).collect();
    rows.sort_by_key(|(state, one)| (*state, one.name, one.id));
    rows.into_iter().map(|(_, one)| one).collect()
}

/// `own` are all Findings of the Machine, one for each source package. The ones with the first state decide.
fn affected<'a>(
    one: &'a Machine,
    own: &[(&'a Found, &'a Entry)],
    state: FindingState,
    known: &'a Known,
) -> Option<Affected<'a>> {
    let deciding = || own.iter().filter(|(found, _)| found.state == state);
    let packages = deciding().flat_map(|(found, entry)| packages_of(found, entry));
    let packages: Vec<&Place> = packages.collect();
    let (removed, installed): (Vec<&Place>, Vec<&Place>) =
        packages.iter().partition(|one| one.is_removed);
    let in_use = || packages.iter().filter_map(|one| one.in_use.as_ref());
    // The oldest one that it has now. After the end, the last one that ended.
    let mut now = own.iter().filter(|(found, _)| !found.state.has_ended());
    let since = if state.has_ended() {
        deciding().max_by_key(|(found, _)| &found.since)
    } else {
        now.clone().min_by_key(|(found, _)| &found.since)
    };
    let (since, entry) = since?;
    let release = one.release.as_ref();
    let is_fixed = state == FindingState::Fixed;
    let wait = known.waits.get(&one.id).filter(|_| is_fixed);
    let lacks_answer = deciding().any(|(_, entry)| entry.lacks_answer);
    let is_fixed_somewhere = now.any(|(_, entry)| entry.fix == Fix::Available);
    let offered = known.offered.get(&one.id);
    Some(Affected {
        id: one.id,
        name: &one.name,
        system: release.map(|one| &*one.system),
        release: release.map(|one| &*one.release),
        is_removed: one.is_removed,
        state: state.word(),
        since: &since.since,
        came_back: entry.came_back,
        confirmation: wait.map(|wait| Confirmation::new(&since.since, wait, lacks_answer)),
        closed_by: state.closed_by(entry.is_closed_by_data),
        // Each other word is worse than "installed", so the worst one is the one of an open Finding.
        fix: deciding()
            .map(|(_, entry)| entry.fix)
            .max()
            .filter(|_| !state.has_ended()),
        installed: installed.into_iter().map(|one| &one.installed).collect(),
        removed_packages: removed.into_iter().map(|one| &one.installed).collect(),
        // NOTE: a newer kernel can be installed already. Then there is a fix without an update, and "none" would be wrong.
        offered_versions: if state == FindingState::Open {
            offered
                .filter(|all| !is_fixed_somewhere || !all.is_empty())
                .map(|all| all.iter().map(String::as_str).collect())
        } else {
            Some(BTreeSet::new())
        },
        restart: Restart::union(in_use().map(|one| &one.restart)),
        old_versions: in_use().filter_map(InUse::known_version).collect(),
        accepted_risk: known.accepted.get(&one.id),
        returned_risk: known.returned.get(&one.id),
    })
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
    let moment = Moment::read_in(&mut connection, lists, About::Vulnerability(id)).await?;
    let number = moment.number_of(id).ok_or(Error::NoVulnerability)?;
    let pairs = moment.pairs.iter();
    let own = pairs.filter(|pair| pair.has(number));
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
    type Row = (Uuid, String, String, Stored<Vec<Place>>, i64);
    let findings = sqlx::query_as(FINDINGS).bind(&list_ids).bind(&machines);
    let findings: Vec<Row> = findings.fetch_all(&mut *connection).await?;
    let found = |(machine, state, since, Stored(packages), list): Row| {
        let state = FindingState::read(&state)
            .ok_or_else(|| Error::Database("a saved row is not readable".to_owned()))?;
        Ok(Found {
            machine,
            state,
            since,
            packages,
            list,
        })
    };
    let findings: Vec<Found> = findings
        .into_iter()
        .map(found)
        .collect::<Result<_, Error>>()?;
    let fixed = findings
        .iter()
        .filter(|one| one.state == FindingState::Fixed);
    let fixed: Vec<_> = fixed.map(|one| one.machine).collect();
    let accepted = whole_machines(&moment.pairs, number).into_iter();
    let accepted = accepted.filter_map(|(place, decision)| {
        let risk = &moment.decisions.get(decision)?.risk;
        Some((moment.machines.get(place)?.id, risk.clone()))
    });
    let returned = moment.returned.get(&number).map_or(&[][..], Vec::as_slice);
    let returned = returned::of_machines(returned, &moment.pairs, number).into_iter();
    let returned =
        returned.filter_map(|(place, risk)| Some((moment.machines.get(place)?.id, risk.clone())));
    let known = Known {
        accepted: accepted.collect(),
        returned: returned.collect(),
        waits: machines::waits(&mut *connection, &fixed).await?,
        findings,
        entries: entries.collect(),
        offered: read_offered(&mut connection, id, &machines, &sources).await?,
    };
    json(Shown {
        machines: rows(&moment.machines, &known),
    })
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn machines_of_one(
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
