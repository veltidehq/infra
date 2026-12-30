//! The software of a Machine that Infra compares with the data of its vendor: the installed packages and their offered versions.

use std::collections::BTreeMap;

use infra_protocol::{Facts, Package, System};
use sqlx::PgPool;
use sqlx::types::Json;
use uuid::Uuid;

use super::assessed::{gaps, is_of_vendor};
use super::{Error, SAVE_LIMIT, in_time};

const FACTS: &str = "SELECT facts FROM inventory.inventories WHERE machine_id = $1";
const REPORTED: &str = "SELECT machine_id FROM inventory.inventories ORDER BY machine_id";

pub struct Software {
    pub system: System,
    /// Each one is from the vendor of the system. An offered version is a package of its own.
    pub packages: Vec<Package>,
}

/// `None` for a Machine without a report.
pub async fn software(pool: &PgPool, machine: Uuid) -> Result<Option<Software>, Error> {
    let facts = sqlx::query_scalar(FACTS).bind(machine).fetch_optional(pool);
    let facts: Option<Json<Facts>> = in_time(SAVE_LIMIT, facts).await?;
    Ok(facts.map(|Json(facts)| of_vendor(facts)))
}

/// Each Machine that has a report.
pub async fn machines_with_report(pool: &PgPool) -> Result<Vec<Uuid>, Error> {
    in_time(SAVE_LIMIT, sqlx::query_scalar(REPORTED).fetch_all(pool)).await
}

fn of_vendor(facts: Facts) -> Software {
    let system = facts.system;
    let installed = facts.packages.known().map_or(&[][..], Vec::as_slice);
    let updates = facts.updates.known().into_iter().flatten();
    let updates: BTreeMap<_, _> = updates
        .filter(|one| is_of_vendor(&system, &one.origins))
        .map(|one| ((&one.name, &one.architecture), one))
        .collect();
    let mut packages = Vec::new();
    for (package, gap) in installed.iter().zip(gaps(&system, installed)) {
        if gap.is_some() {
            continue;
        }
        packages.push(package.clone());
        let update = updates.get(&(&package.name, &package.architecture));
        // NOTE: an update never changes the stream of a module.
        packages.extend(update.map(|update| Package {
            version: update.version.clone(),
            source: update.source.clone(),
            source_version: update.source_version.clone(),
            origins: update.origins.clone(),
            ..package.clone()
        }));
    }
    Software { system, packages }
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
        });
        let software = |facts| of_vendor(serde_json::from_value(facts).unwrap());
        let found = software(facts.clone());
        assert_eq!(found.system.version, "24.04");
        let found: Vec<_> = found
            .packages
            .iter()
            .map(|one| {
                let source = format!("{} {}", one.source, one.source_version);
                assert_eq!(one.module_stream.as_deref(), Some("m:1"));
                (one.name.as_str(), one.version.as_str(), source)
            })
            .collect();
        let expected = [
            ("both", "1", "s 1"),
            ("both", "2", "t 3"),
            ("foreign-update", "1", "s 1"),
            ("older-agent", "1", "s 1"),
            ("other-architecture", "1", "s 1"),
        ];
        let expected = expected.map(|(name, version, source)| (name, version, source.to_owned()));
        assert_eq!(found, expected);

        // Without the list of the updates, the installed packages are still there. And no other system has any.
        let mut without_updates = facts.clone();
        without_updates["updates"] = json!({"state": "unknown", "value": "no_package_lists"});
        assert_eq!(software(without_updates).packages.len(), 4);
        for (part, value) in [
            ("packages", json!({"state": "unknown", "value": "failed"})),
            (
                "system",
                json!({"id": "fedora", "version": "43", "name": "", "architecture": ""}),
            ),
        ] {
            let mut nothing = facts.clone();
            nothing[part] = value;
            assert!(software(nothing).packages.is_empty(), "{part}");
        }
    }
}
