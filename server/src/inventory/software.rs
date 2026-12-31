//! The software of a Machine: each installed package with its offered version, and which of them Infra compares with the
//! data of the vendor.

use std::collections::{BTreeMap, BTreeSet};

use infra_protocol::{Facts, Package, System, Update};
use sqlx::PgPool;
use sqlx::types::Json;
use uuid::Uuid;

use super::assessed::{Gap, gaps, is_of_vendor};
use super::kernels::{Kernel, Kernels, Replaced, kernels};
use super::old_versions::{OldInUse, in_use, package_of};
use super::restart::Restart;
use super::{Error, SAVE_LIMIT, in_time};

const REPORT: &str =
    "SELECT facts, reported_at::text FROM inventory.inventories WHERE machine_id = $1";
const REPORTED: &str = "SELECT machine_id FROM inventory.inventories ORDER BY machine_id";

pub struct Software {
    pub system: System,
    /// `None` when the Agent could not read them. The Inventory has the reason.
    pub installed: Option<Vec<Installed>>,
    pub are_updates_known: bool,
    /// The known uses of the packages that are not installed any more, by the name and the architecture.
    pub removed_in_use: BTreeMap<(String, String), Vec<OldInUse>>,
    /// Else a process can still use another package that somebody removed.
    pub are_removed_packages_known: bool,
    /// What must start again so that no old kernel and no known old version is in use. `None` when nothing must.
    pub restart: Option<Restart>,
}

pub struct Installed {
    pub package: Package,
    /// Why Infra will not assess it. `None` for a package of the vendor.
    pub gap: Option<Gap>,
    pub offer: Option<Offer>,
    /// `None` for a package that does not belong to a kernel of which Infra knows the use.
    pub kernel: Option<Kernel>,
    /// Only the first installed package with a name and an architecture has them.
    pub old_versions: Vec<OldInUse>,
}

/// A higher version that the Machine can install, as a package of its own.
pub struct Offer {
    pub package: Package,
    pub is_of_vendor: bool,
}

impl Installed {
    /// The offer of the vendor for a package of the vendor. Infra compares no other one.
    pub fn offer_of_vendor(&self) -> Option<&Package> {
        let offer = self.offer.as_ref().filter(|offer| offer.is_of_vendor);
        let offer = offer.filter(|_| self.gap.is_none());
        offer.map(|offer| &offer.package)
    }

    /// Whether it belongs to a kernel that neither runs nor starts next.
    pub fn is_unused_kernel(&self) -> bool {
        matches!(self.kernel, Some(Kernel::Unused | Kernel::Candidate))
    }

    /// Gives the package its old versions. Infra compares no old version of a package that is not from the vendor.
    pub fn with_old_versions(mut self, old_versions: Vec<OldInUse>) -> Self {
        let is_of_vendor = self.gap.is_none();
        let old_versions = old_versions.into_iter().map(|one| OldInUse {
            package: one
                .version
                .as_deref()
                .filter(|_| is_of_vendor)
                .and_then(|version| package_of(&self.package, version)),
            ..one
        });
        self.old_versions = old_versions.collect();
        self
    }
}

impl Software {
    /// What Infra compares with the data: each installed package of the vendor, directly followed by its offer of the vendor
    /// and by its old versions that a process uses.
    pub fn of_vendor(&self) -> impl Iterator<Item = &Package> {
        let installed = self.installed.iter().flatten();
        let of_vendor = installed.filter(|one| one.gap.is_none());
        of_vendor.flat_map(|one| {
            let old = one
                .old_versions
                .iter()
                .filter_map(|old| old.package.as_ref());
            let own = [Some(&one.package), one.offer_of_vendor()];
            own.into_iter().flatten().chain(old)
        })
    }
}

/// The software with the time of its report, as PostgreSQL writes it. `None` for a Machine without a report.
pub async fn software(pool: &PgPool, machine: Uuid) -> Result<Option<(Software, String)>, Error> {
    let report = sqlx::query_as(REPORT).bind(machine).fetch_optional(pool);
    let report: Option<(Json<Facts>, String)> = in_time(SAVE_LIMIT, report).await?;
    Ok(report.map(|(Json(facts), reported_at)| (Software::from(facts), reported_at)))
}

/// Each Machine that has a report.
pub async fn machines_with_report(pool: &PgPool) -> Result<Vec<Uuid>, Error> {
    in_time(SAVE_LIMIT, sqlx::query_scalar(REPORTED).fetch_all(pool)).await
}

impl From<Facts> for Software {
    fn from(facts: Facts) -> Self {
        let kernels = kernels(&facts);
        let are_removed_packages_known =
            facts.are_removed_packages_known && facts.old_versions.known().is_some();
        let system = facts.system;
        let updates = facts.updates.known();
        let are_updates_known = updates.is_some();
        let updates = updates.into_iter().flatten();
        let updates: BTreeMap<_, _> = updates
            .map(|one| ((&one.name, &one.architecture), one))
            .collect();
        let Kernels {
            of_packages,
            replaced,
            restart: of_kernel,
            ..
        } = kernels;
        let packages = facts.packages.known().map_or(&[][..], Vec::as_slice);
        let mut old_versions = in_use(&facts.old_versions, packages, &of_packages);
        let known = old_versions.iter().flat_map(BTreeMap::values).flatten();
        let restart = Restart::union(known.map(|one| &one.restart).chain(&of_kernel));
        let installed: Option<Vec<_>> = facts.packages.known().map(|packages| {
            let gaps = gaps(&system, packages);
            let mut seen = BTreeSet::new();
            let all = packages.iter().zip(gaps).zip(of_packages).enumerate();
            all.map(|(place, ((package, gap), kernel))| {
                let update = updates.get(&(&package.name, &package.architecture));
                let key = (package.name.as_str(), package.architecture.as_str());
                let old = match &mut old_versions {
                    _ if kernel.is_some() => old_kernel(replaced.as_ref(), place),
                    Some(old) => old.remove(&key).unwrap_or_default(),
                    // Each package can have one, and nobody knows it.
                    None if seen.insert(key) => vec![OldInUse {
                        version: None,
                        restart: Restart::unknown(),
                        package: None,
                    }],
                    None => Vec::new(),
                };
                let installed = Installed {
                    offer: update.map(|update| Offer::of(&system, package, update)),
                    package: package.clone(),
                    gap,
                    kernel,
                    old_versions: Vec::new(),
                };
                installed.with_old_versions(old)
            })
            .collect()
        });
        // The loop above took the ones of the installed packages.
        let removed_in_use = old_versions.unwrap_or_default().into_iter();
        let removed_in_use = removed_in_use
            .map(|((name, architecture), uses)| ((name.to_owned(), architecture.to_owned()), uses));
        Self {
            installed,
            are_updates_known,
            removed_in_use: removed_in_use.collect(),
            are_removed_packages_known,
            system,
            restart,
        }
    }
}

/// The kernel that still runs and is not installed any more, below the package that has its place now.
fn old_kernel(replaced: Option<&Replaced>, place: usize) -> Vec<OldInUse> {
    let own = replaced.into_iter().filter(|one| one.by == place);
    let old = own.map(|one| OldInUse {
        version: one.version.clone(),
        restart: Restart::of_kernel(),
        package: None,
    });
    old.collect()
}

impl Offer {
    fn of(system: &System, package: &Package, update: &Update) -> Self {
        Self {
            is_of_vendor: is_of_vendor(system, &update.origins),
            // NOTE: an update never changes the stream of a module.
            package: Package {
                version: update.version.clone(),
                source: update.source.clone(),
                source_version: update.source_version.clone(),
                origins: update.origins.clone(),
                ..package.clone()
            },
        }
    }
}

#[cfg(test)]
mod tests;
