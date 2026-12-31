//! The Inventory of one Machine for its page. Each text in it comes from the Machine, so the page shows it only as text.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Extension, Path, State};
use infra_protocol::{Fact, Facts, ManagedNode, Reason, Service, Snap, System};
use serde::Serialize;
use sqlx::types::Json as Stored;
use sqlx::{FromRow, PgPool};

use super::assessed::{Gap, gaps};
use super::kernels::{Kernel, Kernels, kernels};
use super::old_versions::{OldInUse, in_use};
use super::restart::Restart;
use super::systems::{CannotUpdate, cannot_update};
use super::{ANSWER_LIMIT, Error, in_time};
use crate::history::Scope;
use crate::machines;

const INVENTORY: &str = "SELECT agent_version, facts,
        to_char(reported_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS reported_at
    FROM inventory.inventories WHERE machine_id = $1";

#[derive(FromRow)]
struct Row {
    reported_at: String,
    agent_version: String,
    facts: Stored<Facts>,
}

#[derive(Serialize)]
pub struct Inventory {
    /// `None` before the first report.
    report: Option<LastReport>,
}

#[derive(Serialize)]
struct LastReport {
    reported_at: String,
    agent_version: String,
    system: System,
    boot_id: String,
    running_kernel: String,
    next_kernel: Option<String>,
    /// The other installed ones, which do not count.
    other_kernels: Vec<String>,
    virtual_machines: u32,
    managed_node: Option<ManagedNode>,
    repository_version: Option<String>,
    /// `None` for a system that Infra supports.
    cannot_update: Option<CannotUpdate>,
    services: Option<Vec<Service>>,
    packages: Option<Vec<Package>>,
    snaps: Option<Vec<Snap>>,
    old_versions: Option<Vec<OldVersion>>,
    /// Why a part above is missing.
    gaps: Vec<MissingPart>,
    not_assessed: Vec<NotAssessed>,
}

#[derive(Serialize)]
struct Package {
    name: String,
    version: String,
    architecture: String,
    source: String,
    module_stream: Option<String>,
    origins: Vec<String>,
    is_held: bool,
    offered_version: Option<String>,
    not_assessed: Option<Gap>,
}

/// An old version that at least one process still uses.
#[derive(Serialize)]
struct OldVersion {
    package: String,
    architecture: String,
    version: Option<String>,
    restart: Restart,
}

#[derive(Serialize)]
struct MissingPart {
    part: &'static str,
    reason: Reason,
}

/// How many packages Infra will not assess for this reason.
#[derive(Serialize)]
struct NotAssessed {
    reason: Gap,
    count: usize,
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn inventory(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    id: Result<Path<String>, PathRejection>,
) -> Result<Json<Inventory>, Error> {
    let id = machines::read_id(id)?;
    if !machines::is_known(&pool, id).await? {
        return Err(Error::NoMachine);
    }
    let row = sqlx::query_as(INVENTORY).bind(id).fetch_optional(&pool);
    let row: Option<Row> = in_time(ANSWER_LIMIT, row).await?;
    let report = row.map(LastReport::from);
    Ok(Json(Inventory { report }))
}

impl From<Row> for LastReport {
    fn from(row: Row) -> Self {
        let Stored(facts) = row.facts;
        let missing = [
            ("next_kernel", facts.next_kernel.reason()),
            ("services", facts.services.reason()),
            ("packages", facts.packages.reason()),
            ("updates", facts.updates.reason()),
            ("snaps", facts.snaps.reason()),
            ("old_versions", facts.old_versions.reason()),
        ];
        let missing = missing.into_iter().filter_map(|(part, reason)| {
            let reason = reason?;
            Some(MissingPart { part, reason })
        });
        let gaps = missing.collect();
        let Kernels {
            of_packages,
            others: other_kernels,
            ..
        } = kernels(&facts);
        let snaps = value_of(facts.snaps);
        let installed = facts.packages.known().map_or(&[][..], Vec::as_slice);
        let old_versions = old_versions(&facts.old_versions, installed, &of_packages);
        let packages = value_of(facts.packages)
            .map(|packages| with_updates(&facts.system, packages, value_of(facts.updates)));
        let not_assessed = count(packages.as_deref(), snaps.as_ref().map_or(0, Vec::len));
        Self {
            reported_at: row.reported_at,
            agent_version: row.agent_version,
            cannot_update: cannot_update(&facts.system),
            system: facts.system,
            boot_id: facts.boot_id,
            running_kernel: facts.running_kernel,
            next_kernel: value_of(facts.next_kernel),
            other_kernels,
            virtual_machines: facts.virtual_machines,
            managed_node: facts.managed_node,
            repository_version: facts.repository_version,
            services: value_of(facts.services),
            packages,
            snaps,
            old_versions,
            gaps,
            not_assessed,
        }
    }
}

fn value_of<T>(fact: Fact<T>) -> Option<T> {
    match fact {
        Fact::Known(value) => Some(value),
        Fact::Unknown(_) => None,
    }
}

fn with_updates(
    system: &System,
    packages: Vec<infra_protocol::Package>,
    updates: Option<Vec<infra_protocol::Update>>,
) -> Vec<Package> {
    let gaps = gaps(system, &packages);
    let updates = updates.into_iter().flatten();
    let offered: BTreeMap<_, _> = updates
        .map(|one| ((one.name, one.architecture), one.version))
        .collect();
    let packages = packages.into_iter().zip(gaps).map(|(one, not_assessed)| {
        let key = (one.name, one.architecture);
        // Not only the first one, because several versions of a package can be installed.
        let offered_version = offered.get(&key).cloned();
        let (name, architecture) = key;
        Package {
            name,
            version: one.version,
            architecture,
            source: one.source,
            module_stream: one.module_stream,
            origins: one.origins,
            is_held: one.is_held,
            offered_version,
            not_assessed,
        }
    });
    packages.collect()
}

fn old_versions(
    known: &Fact<Vec<infra_protocol::OldVersion>>,
    installed: &[infra_protocol::Package],
    kernels: &[Option<Kernel>],
) -> Option<Vec<OldVersion>> {
    let of_package = |((package, architecture), versions): ((&str, &str), Vec<_>)| {
        let (package, architecture) = (package.to_owned(), architecture.to_owned());
        let version = move |one: OldInUse| OldVersion {
            package: package.clone(),
            architecture: architecture.clone(),
            version: one.version,
            restart: one.restart,
        };
        versions.into_iter().map(version)
    };
    let found = in_use(known, installed, kernels)?;
    Some(found.into_iter().flat_map(of_package).collect())
}

/// Each reason that at least one package or snap has.
fn count(packages: Option<&[Package]>, snaps: usize) -> Vec<NotAssessed> {
    let mut counts = BTreeMap::new();
    let packages = packages.unwrap_or_default().iter();
    for reason in packages.filter_map(|one| one.not_assessed) {
        *counts.entry(reason).or_insert(0) += 1;
    }
    if snaps > 0 {
        counts.insert(Gap::Snap, snaps);
    }
    let counts = counts.into_iter();
    counts
        .map(|(reason, count)| NotAssessed { reason, count })
        .collect()
}

#[cfg(test)]
mod tests;

/// Each value of the answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub use tests::answer_examples;
