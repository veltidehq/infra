//! Which acceptance of a risk counts now: for the lists of all Machines, for one Machine, and until its Finding ends.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde::Serialize;
use sqlx::PgConnection;
use uuid::Uuid;

use super::Error;
use super::finding::Findings;
use super::machine_set::MachineSet;
use super::overview::Pair;

// The one that ends first is the first one, and a row shows it.
const OF_ALL: &str =
    "SELECT vulnerability_id, source_package, person, reason, to_char(until, 'YYYY-MM-DD'),
        acceptance_id, array_agg(machine_id)
    FROM findings.accepted_now WHERE $1 IS NULL OR vulnerability_id = $1
    GROUP BY 1, 2, 3, 4, 5, 6 ORDER BY 5, 6";
const OF_ONE: &str =
    "SELECT source_package, vulnerability_id, person, reason, to_char(until, 'YYYY-MM-DD')
    FROM findings.accepted_now WHERE machine_id = $1";
const COVERED: &str =
    "SELECT acceptance_id, source_package, vulnerability_id FROM findings.accepted_now
    WHERE machine_id = $1";
const END: &str = "UPDATE findings.accepted_findings AS one SET ended_at = now()
    FROM unnest($2::uuid[], $3::text[]) AS gone (acceptance_id, source_package)
    WHERE one.machine_id = $1 AND one.acceptance_id = gone.acceptance_id AND one.source_package = gone.source_package";

/// Who accepted a risk, why and until when. The reason is a text of a person, so a page shows it only as text.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AcceptedRisk {
    pub person: String,
    pub reason: String,
    /// A day in UTC, for example `2027-01-31`.
    pub until: String,
}

/// Which Findings a list has.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Which {
    #[default]
    All,
    /// Without the ones with an accepted risk.
    NotAccepted,
    Accepted,
}

/// The accepted risks of one source package: for each number of a vulnerability, the place of the decision and its Machines.
pub type OfSource = HashMap<u32, Vec<(usize, MachineSet)>>;
/// The accepted risks of one Machine, by the source package and then by the ID.
pub type OfMachine = BTreeMap<String, BTreeMap<String, AcceptedRisk>>;

/// One decision for one source package, as the database has it.
pub struct Row {
    pub vulnerability: String,
    pub source: String,
    pub risk: AcceptedRisk,
    pub acceptance: Uuid,
    pub machines: Vec<Uuid>,
}

/// All of them that count now, or the ones of one vulnerability. The one that ends first is first.
/// ponytail: at each request, one ID for each accepted Finding. With 500,000 of them, this needs a saved table.
pub async fn of_all(
    connection: &mut PgConnection,
    vulnerability: Option<&str>,
) -> Result<Vec<Row>, Error> {
    type Saved = (String, String, String, String, String, Uuid, Vec<Uuid>);
    let rows = sqlx::query_as(OF_ALL).bind(vulnerability);
    let rows: Vec<Saved> = rows.fetch_all(connection).await?;
    let row = |(vulnerability, source, person, reason, until, acceptance, machines): Saved| Row {
        vulnerability,
        source,
        risk: AcceptedRisk {
            person,
            reason,
            until,
        },
        acceptance,
        machines,
    };
    Ok(rows.into_iter().map(row).collect())
}

/// The decisions in the order of the rows, and what each source package has of them, with numbers in place of the names.
pub fn by_source(
    rows: Vec<Row>,
    sources: &BTreeMap<&String, u32>,
    ids: &[Arc<str>],
    places: &HashMap<Uuid, usize>,
) -> (Vec<AcceptedRisk>, HashMap<u32, Arc<OfSource>>) {
    if rows.is_empty() {
        return Default::default();
    }
    let numbers: HashMap<&str, u32> = ids.iter().map(|id| &**id).zip(0..).collect();
    let mut decisions: HashMap<Uuid, usize> = HashMap::new();
    let mut risks = Vec::new();
    let mut of_sources: HashMap<u32, OfSource> = HashMap::new();
    for row in rows {
        let found = sources
            .get(&row.source)
            .zip(numbers.get(&*row.vulnerability));
        let Some((source, vulnerability)) = found else {
            continue;
        };
        let decision = *decisions.entry(row.acceptance).or_insert_with(|| {
            risks.push(row.risk);
            risks.len() - 1
        });
        let machines = row.machines.iter().filter_map(|id| places.get(id).copied());
        let of_source = of_sources.entry(*source).or_default();
        let own = of_source.entry(*vulnerability).or_default();
        own.push((decision, machines.collect()));
    }
    let shared = of_sources
        .into_iter()
        .map(|(source, one)| (source, Arc::new(one)));
    (risks, shared.collect())
}

/// The Machines whose Findings of now with this vulnerability are all accepted, each one with the decision that ends first.
pub fn whole_machines(pairs: &[Pair], vulnerability: u32) -> BTreeMap<usize, usize> {
    let mut not_accepted = MachineSet::default();
    let mut first: BTreeMap<usize, usize> = BTreeMap::new();
    let now = pairs.iter().filter(|pair| !pair.state.has_ended());
    for pair in now.filter(|pair| pair.has(vulnerability)) {
        let mut rest = pair.machines.clone();
        for (decision, machines) in pair.accepted_of(vulnerability) {
            for place in machines.both(&rest).places() {
                let last = first.entry(place).or_insert(*decision);
                *last = (*last).min(*decision);
            }
            rest = rest.without(machines);
        }
        not_accepted.add(&rest);
    }
    for place in not_accepted.places() {
        first.remove(&place);
    }
    first
}

pub async fn of_machine(connection: &mut PgConnection, machine: Uuid) -> Result<OfMachine, Error> {
    type Saved = (String, String, String, String, String);
    let rows = sqlx::query_as(OF_ONE).bind(machine);
    let rows: Vec<Saved> = rows.fetch_all(connection).await?;
    let mut accepted = OfMachine::new();
    for (source, id, person, reason, until) in rows {
        let risk = AcceptedRisk {
            person,
            reason,
            until,
        };
        accepted.entry(source).or_default().insert(id, risk);
    }
    Ok(accepted)
}

/// Whether the Machine has the Finding now, after this step.
fn is_there(findings: &Findings, source: &str, id: &str) -> bool {
    let finding = findings.get(source).and_then(|one| one.findings.get(id));
    finding.is_some_and(|one| !one.state.has_ended())
}

/// A Finding that ended in one step and is there again after the next one came back, so its acceptance is over too.
fn stays(steps: &[&Findings], source: &str, id: &str) -> bool {
    steps.iter().all(|findings| is_there(findings, source, id))
}

/// Ends each acceptance whose Finding ended or is gone after one of these steps, so that it does not hide one that comes back.
/// NOTE: call it in the transaction that has the lock of the Machine. Without an acceptance, it only reads.
pub async fn end_with_findings(
    connection: &mut PgConnection,
    machine: Uuid,
    steps: &[&Findings],
) -> Result<(), Error> {
    let covered = sqlx::query_as(COVERED).bind(machine);
    let covered: Vec<(Uuid, String, String)> = covered.fetch_all(&mut *connection).await?;
    let gone = covered.into_iter();
    let (acceptances, sources): (Vec<_>, Vec<_>) = gone
        .filter(|(_, source, id)| !stays(steps, source, id))
        .map(|(acceptance, source, _)| (acceptance, source))
        .unzip();
    if acceptances.is_empty() {
        return Ok(());
    }
    let end = sqlx::query(END)
        .bind(machine)
        .bind(acceptances)
        .bind(sources);
    end.execute(connection).await?;
    Ok(())
}

#[cfg(test)]
pub mod tests;
