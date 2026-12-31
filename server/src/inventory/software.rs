//! The software of a Machine: each installed package with its offered version, and which of them Infra compares with the
//! data of the vendor.

use std::collections::{BTreeMap, BTreeSet};

use infra_protocol::{Facts, Package, System, Update};
use sqlx::PgPool;
use sqlx::types::Json;
use uuid::Uuid;

use super::assessed::{Gap, gaps, is_of_vendor};
use super::old_versions::{OldInUse, in_use, package_of};
use super::restart::Restart;
use super::{Error, SAVE_LIMIT, in_time};

const FACTS: &str = "SELECT facts FROM inventory.inventories WHERE machine_id = $1";
const REPORTED: &str = "SELECT machine_id FROM inventory.inventories ORDER BY machine_id";

pub struct Software {
    pub system: System,
    /// `None` when the Agent could not read them. The Inventory has the reason.
    pub installed: Option<Vec<Installed>>,
    pub are_updates_known: bool,
}

pub struct Installed {
    pub package: Package,
    /// Why Infra will not assess it. `None` for a package of the vendor.
    pub gap: Option<Gap>,
    pub offer: Option<Offer>,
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

/// `None` for a Machine without a report.
pub async fn software(pool: &PgPool, machine: Uuid) -> Result<Option<Software>, Error> {
    let facts = sqlx::query_scalar(FACTS).bind(machine).fetch_optional(pool);
    let facts: Option<Json<Facts>> = in_time(SAVE_LIMIT, facts).await?;
    Ok(facts.map(|Json(facts)| Software::from(facts)))
}

/// Each Machine that has a report.
pub async fn machines_with_report(pool: &PgPool) -> Result<Vec<Uuid>, Error> {
    in_time(SAVE_LIMIT, sqlx::query_scalar(REPORTED).fetch_all(pool)).await
}

impl From<Facts> for Software {
    fn from(facts: Facts) -> Self {
        let system = facts.system;
        let updates = facts.updates.known();
        let are_updates_known = updates.is_some();
        let updates = updates.into_iter().flatten();
        let updates: BTreeMap<_, _> = updates
            .map(|one| ((&one.name, &one.architecture), one))
            .collect();
        let installed = facts.packages.known().map(|packages| {
            let gaps = gaps(&system, packages);
            let mut old_versions = in_use(&facts.old_versions, packages);
            let mut seen = BTreeSet::new();
            let all = packages.iter().zip(gaps);
            all.map(|(package, gap)| {
                let update = updates.get(&(&package.name, &package.architecture));
                let key = (package.name.as_str(), package.architecture.as_str());
                let old = match &mut old_versions {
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
                    old_versions: Vec::new(),
                };
                installed.with_old_versions(old)
            })
            .collect()
        });
        Self {
            installed,
            are_updates_known,
            system,
        }
    }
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
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_versions_of_the_vendor_are_compared() {
        let package = |name: &str, origin: &str| {
            json!({"name": name, "version": "1", "architecture": "amd64", "source": "s", "source_version": "1",
                "module_stream": "m:1", "origins": [origin], "other_origins": [], "is_held": false})
        };
        let update = |name: &str, architecture: &str, origins: &[&str]| {
            json!({"name": name, "architecture": architecture, "version": "2", "source": "t", "source_version": "3",
                "origins": origins})
        };
        let old = |name: &str, version: Option<&str>| {
            json!({"package": name, "architecture": "amd64", "version": version, "process": "a", "service": "a.service",
                "runs_virtual_machines": false, "is_first_process": false})
        };
        let facts = json!({
            "system": {"id": "ubuntu", "version": "24.04", "name": "Ubuntu", "architecture": "x86_64"},
            "boot_id": "", "running_kernel": "", "next_kernel": {"state": "unknown", "value": "failed"},
            "virtual_machines": 0, "managed_node": null, "services": {"state": "unknown", "value": "failed"},
            "snaps": {"state": "known", "value": [{"name": "lxd", "version": "5"}]},
            "packages": {"state": "known", "value": [
                package("both", "Ubuntu"), package("foreign", "Docker"), package("foreign-update", "Ubuntu"),
                package("older-agent", "Ubuntu"), package("other-architecture", "Ubuntu")]},
            "updates": {"state": "known", "value": [
                update("both", "amd64", &["Docker", "Ubuntu"]), update("foreign", "amd64", &["Ubuntu"]),
                update("foreign-update", "amd64", &["Docker"]), update("older-agent", "amd64", &[]),
                update("other-architecture", "i386", &["Ubuntu"])]},
            "old_versions": {"state": "known", "value": [
                old("both", Some("0")), old("both", None), old("foreign", Some("0")), old("both", Some("1"))]},
        });
        let software = |facts| Software::from(serde_json::from_value::<Facts>(facts).unwrap());
        let found = software(facts.clone());
        assert_eq!(found.system.version, "24.04");
        let compared: Vec<_> = found
            .of_vendor()
            .map(|one| {
                let source = format!("{} {}", one.source, one.source_version);
                assert_eq!(one.module_stream.as_deref(), Some("m:1"));
                (one.name.as_str(), one.version.as_str(), source)
            })
            .collect();
        let expected = [
            ("both", "1", "s 1"),
            ("both", "2", "t 3"),
            ("both", "0", "s 0"),
            ("foreign-update", "1", "s 1"),
            ("older-agent", "1", "s 1"),
            ("other-architecture", "1", "s 1"),
        ];
        let expected = expected.map(|(name, version, source)| (name, version, source.to_owned()));
        assert_eq!(compared, expected);
        // The offers of others are there too, for the page of the updates.
        let installed = found.installed.as_ref().unwrap();
        let offers: Vec<_> = installed
            .iter()
            .map(|one| one.offer.as_ref().map(|offer| offer.is_of_vendor))
            .collect();
        let expected = [Some(true), Some(true), Some(false), Some(false), None];
        assert_eq!(offers, expected);
        assert_eq!(installed[1].gap, Some(Gap::OtherSource));
        assert!(installed[1].offer_of_vendor().is_none());
        assert!(found.are_updates_known);
        // The one without a version and the one of somebody else have no match, but they are still in use.
        let old: Vec<_> = installed.iter().map(|one| one.old_versions.len()).collect();
        assert_eq!(old, [2, 1, 0, 0, 0]);

        // Of two installed versions, only the first one has them. An older Agent says nothing, and each package can have one.
        let mut older = facts.clone();
        older["old_versions"] = json!({"state": "unknown", "value": "failed"});
        let again = older["packages"]["value"][0].clone();
        older["packages"]["value"]
            .as_array_mut()
            .unwrap()
            .push(again);
        let older = software(older);
        let installed = older.installed.as_ref().unwrap().iter();
        let old: Vec<_> = installed.map(|one| one.old_versions.len()).collect();
        assert_eq!(old, [1, 1, 1, 1, 1, 0]);
        let first = &older.installed.as_ref().unwrap()[0].old_versions[0];
        assert_eq!(
            (&first.version, &first.restart),
            (&None, &Restart::unknown())
        );

        // Without the list of the updates, the installed packages are still there. And no other system has any.
        let mut without_updates = facts.clone();
        without_updates["updates"] = json!({"state": "unknown", "value": "no_package_lists"});
        let without_updates = software(without_updates);
        assert_eq!(without_updates.of_vendor().count(), 5);
        assert!(!without_updates.are_updates_known);
        for (part, value) in [
            ("packages", json!({"state": "unknown", "value": "failed"})),
            (
                "system",
                json!({"id": "fedora", "version": "43", "name": "", "architecture": ""}),
            ),
        ] {
            let mut nothing = facts.clone();
            nothing[part] = value;
            let nothing = software(nothing);
            assert_eq!(nothing.of_vendor().count(), 0, "{part}");
            assert_eq!(nothing.installed.is_none(), part == "packages");
        }
    }
}
