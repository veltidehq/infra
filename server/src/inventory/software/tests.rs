//! Which packages of a report Infra compares, and what must start again.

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
    // Two services, and nobody knows a use of the kernel.
    let restart = found.restart.as_ref().unwrap();
    assert!(restart.services.contains("a") && !restart.is_old_kernel);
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

    // An Agent that looks only for updates knows nothing about a removed package.
    let mut knows_all = facts.clone();
    for (is_said, is_known) in [(false, false), (true, true)] {
        knows_all["are_removed_packages_known"] = json!(is_said);
        let found = software(knows_all.clone());
        assert_eq!(found.are_removed_packages_known, is_known);
    }
    assert!(!software(facts.clone()).are_removed_packages_known);
    assert!(!older.are_removed_packages_known);

    // Nobody knows if something must start again.
    assert_eq!(older.restart, None);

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
