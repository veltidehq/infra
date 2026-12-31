//! The form of a report: its closed list of fields, what a newer Agent can add, and what the Server refuses.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::*;
use crate::read;

/// A report with something in each part.
fn report() -> Value {
    json!({
        "protocol_version": 1,
        "session_id": "another ID",
        "request_number": 7,
        "machine_id": "an ID",
        "agent_version": "0.1.0",
        "facts": {
            "system": {"id": "ubuntu", "version": "24.04", "name": "Ubuntu 24.04 LTS", "architecture": "x86_64",
                "is_image_based": true},
            "boot_id": "a boot",
            "running_kernel": "6.8.0-1",
            "running_kernel_version": "6.8.0-1.1",
            "next_kernel": {"state": "known", "value": "6.8.0-2"},
            "virtual_machines": 2,
            "managed_node": "eks",
            "repository_version": "2023.12.20261219",
            "services": {"state": "known", "value": [
                {"name": "ssh.service", "state": "active", "sub_state": "running"}]},
            "packages": {"state": "known", "value": [
                {"name": "bash", "version": "5.2", "architecture": "amd64", "source": "bash",
                    "source_version": "5.2", "module_stream": "bash:5",
                    "origins": ["Ubuntu"], "other_origins": [""], "newer_origins": [""], "is_held": true}]},
            "updates": {"state": "known", "value": [
                {"name": "bash", "architecture": "amd64", "version": "5.3", "source": "bash", "source_version": "5.3",
                    "origins": ["Ubuntu"]}]},
            "package_lists_published_at": 1798000000,
            "snaps": {"state": "known", "value": [{"name": "core22", "version": "1"}]},
            "old_versions": {"state": "known", "value": [
                {"package": "libssl3t64", "architecture": "amd64", "version": "3.0.13-0ubuntu3", "process": "nginx",
                    "service": "nginx.service", "runs_virtual_machines": false, "is_first_process": false}]},
            "are_removed_packages_known": true,
        },
    })
}

fn read_report(report: &Value) -> Option<Report> {
    read(report.to_string().as_bytes())
}

fn is_permitted(report: &Value) -> bool {
    read_report(report).is_some_and(|report| report.is_permitted())
}

fn with(place: &str, value: Value) -> Value {
    let mut changed = report();
    *changed.pointer_mut(place).unwrap() = value;
    changed
}

/// The address of each value, with `[]` for each item of a list.
fn fields(value: &Value, place: &str, found: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields_here) => {
            for (name, value) in fields_here {
                fields(value, &format!("{place}.{name}"), found);
            }
        }
        Value::Array(items) => {
            for item in items {
                fields(item, &format!("{place}[]"), found);
            }
        }
        _ => drop(found.insert(place.to_owned())),
    }
}

/// NOTE: a new field needs a decision. It must have a fixed meaning, and never a command line, an environment variable, the
/// content of a file or the address of a package source.
#[test]
fn a_report_has_only_these_fields() {
    let read = read_report(&report()).unwrap();
    let sent = json!(read);
    assert_eq!(sent, report(), "a field got lost");
    let mut found = BTreeSet::new();
    fields(&sent, "", &mut found);
    let expected = [
        ".agent_version",
        ".facts.are_removed_packages_known",
        ".facts.boot_id",
        ".facts.managed_node",
        ".facts.next_kernel.state",
        ".facts.next_kernel.value",
        ".facts.old_versions.state",
        ".facts.old_versions.value[].architecture",
        ".facts.old_versions.value[].is_first_process",
        ".facts.old_versions.value[].package",
        ".facts.old_versions.value[].process",
        ".facts.old_versions.value[].runs_virtual_machines",
        ".facts.old_versions.value[].service",
        ".facts.old_versions.value[].version",
        ".facts.package_lists_published_at",
        ".facts.packages.state",
        ".facts.packages.value[].architecture",
        ".facts.packages.value[].is_held",
        ".facts.packages.value[].module_stream",
        ".facts.packages.value[].name",
        ".facts.packages.value[].newer_origins[]",
        ".facts.packages.value[].origins[]",
        ".facts.packages.value[].other_origins[]",
        ".facts.packages.value[].source",
        ".facts.packages.value[].source_version",
        ".facts.packages.value[].version",
        ".facts.repository_version",
        ".facts.running_kernel",
        ".facts.running_kernel_version",
        ".facts.services.state",
        ".facts.services.value[].name",
        ".facts.services.value[].state",
        ".facts.services.value[].sub_state",
        ".facts.snaps.state",
        ".facts.snaps.value[].name",
        ".facts.snaps.value[].version",
        ".facts.system.architecture",
        ".facts.system.id",
        ".facts.system.is_image_based",
        ".facts.system.name",
        ".facts.system.version",
        ".facts.updates.state",
        ".facts.updates.value[].architecture",
        ".facts.updates.value[].name",
        ".facts.updates.value[].origins[]",
        ".facts.updates.value[].source",
        ".facts.updates.value[].source_version",
        ".facts.updates.value[].version",
        ".facts.virtual_machines",
        ".machine_id",
        ".protocol_version",
        ".request_number",
        ".session_id",
    ];
    let found: Vec<_> = found.iter().map(String::as_str).collect();
    assert_eq!(found, expected);
}

#[test]
fn a_newer_agent_can_say_more() {
    for place in [
        "",
        "/facts",
        "/facts/system",
        "/facts/services",
        "/facts/packages/value/0",
    ] {
        let mut newer = report();
        newer.pointer_mut(place).unwrap()["later"] = json!({"a": [1]});
        assert!(is_permitted(&newer), "{place}");
    }
    let unknown = with(
        "/facts/services",
        json!({"state": "unknown", "value": "too_late"}),
    );
    let read = read_report(&unknown).unwrap();
    assert_eq!(read.facts.services, Fact::Unknown(Reason::Other));
    let read = read_report(&with("/facts/managed_node", json!("oke"))).unwrap();
    assert_eq!(read.facts.managed_node, Some(ManagedNode::Other));
    // What the database keeps must be readable again.
    assert_eq!(json!(read.facts)["managed_node"], json!("other"));
}

#[test]
fn a_report_without_a_field_or_with_a_wrong_type_is_refused() {
    assert!(is_permitted(&with("/facts/managed_node", json!(null))));
    for (place, field) in [
        ("", "machine_id"),
        ("", "session_id"),
        ("", "request_number"),
        ("", "facts"),
        ("/facts", "managed_node"),
        ("/facts", "snaps"),
        ("/facts/system", "id"),
        ("/facts/packages", "value"),
        ("/facts/packages/value/0", "is_held"),
    ] {
        let mut short = report();
        let object = short.pointer_mut(place).unwrap().as_object_mut().unwrap();
        assert!(object.remove(field).is_some());
        assert!(read_report(&short).is_none(), "{place} without {field}");
    }
    for (place, value) in [
        ("/protocol_version", json!(0)),
        ("/session_id", json!(7)),
        ("/request_number", json!(-1)),
        ("/request_number", json!("7")),
        ("/facts/virtual_machines", json!(-1)),
        ("/facts/virtual_machines", json!("2")),
        ("/facts/package_lists_published_at", json!(-1)),
        ("/facts/boot_id", json!(null)),
        ("/facts/packages", json!([])),
        ("/facts/packages/value", json!("bash")),
        ("/facts/packages/state", json!("later")),
        ("/facts/packages/value/0/origins", json!("Ubuntu")),
    ] {
        assert!(read_report(&with(place, value)).is_none(), "{place}");
    }
}

/// The database keeps reports from before these fields, and an Agent of the version before sends none of them.
#[test]
fn a_report_of_an_older_agent_stays_readable() {
    let mut older = report();
    for (place, field) in [
        ("/facts/system", "is_image_based"),
        ("/facts", "running_kernel_version"),
        ("/facts", "repository_version"),
        ("/facts", "package_lists_published_at"),
        ("/facts", "old_versions"),
        ("/facts", "are_removed_packages_known"),
        ("/facts/packages/value/0", "module_stream"),
        ("/facts/packages/value/0", "source_version"),
        ("/facts/packages/value/0", "newer_origins"),
        ("/facts/updates/value/0", "source"),
        ("/facts/updates/value/0", "source_version"),
        ("/facts/updates/value/0", "origins"),
    ] {
        let object = older.pointer_mut(place).unwrap().as_object_mut().unwrap();
        assert!(object.remove(field).is_some());
    }
    let read = read_report(&older).unwrap();
    assert!(read.is_permitted());
    assert!(!read.facts.system.is_image_based);
    assert_eq!(read.facts.running_kernel_version, None);
    assert_eq!(read.facts.repository_version, None);
    assert_eq!(read.facts.package_lists_published_at, None);
    // Not an empty list, which would say that no process uses an old version.
    assert_eq!(read.facts.old_versions, Fact::Unknown(Reason::Other));
    assert!(!read.facts.are_removed_packages_known);
    let package = &read.facts.packages.known().unwrap()[0];
    assert_eq!(package.module_stream, None);
    assert_eq!(package.source_version, "");
    assert!(package.newer_origins.is_empty());
    let update = &read.facts.updates.known().unwrap()[0];
    assert_eq!((&*update.source, &*update.source_version), ("", ""));
    assert!(update.origins.is_empty());
}

#[test]
fn each_text_and_each_list_has_its_limits() {
    assert!(is_permitted(&report()));
    let mut texts = 0;
    let mut check = |place: &str| {
        texts += 1;
        assert!(is_permitted(&with(place, json!("é".repeat(256)))));
        for bad in ["é".repeat(257), "a\nb".to_owned(), "\u{0}".to_owned()] {
            assert!(!is_permitted(&with(place, json!(bad))), "{place}");
        }
    };
    for place in [
        "/machine_id",
        "/agent_version",
        "/facts/boot_id",
        "/facts/running_kernel",
        "/facts/running_kernel_version",
        "/facts/next_kernel/value",
        "/facts/repository_version",
        "/facts/packages/value/0/module_stream",
        "/facts/packages/value/0/origins/0",
        "/facts/packages/value/0/other_origins/0",
        "/facts/packages/value/0/newer_origins/0",
        "/facts/updates/value/0/origins/0",
        "/facts/old_versions/value/0/version",
        "/facts/old_versions/value/0/service",
    ] {
        check(place);
    }
    for (place, names) in [
        ("system", &["id", "version", "name", "architecture"][..]),
        ("services/value/0", &["name", "state", "sub_state"]),
        ("packages/value/0", &["name", "version", "architecture"]),
        ("packages/value/0", &["source", "source_version"]),
        ("updates/value/0", &["name", "version", "architecture"]),
        ("updates/value/0", &["source", "source_version"]),
        ("snaps/value/0", &["name", "version"]),
        (
            "old_versions/value/0",
            &["package", "architecture", "process"],
        ),
    ] {
        for name in names {
            check(&format!("/facts/{place}/{name}"));
        }
    }
    // Each text of the closed list, without the words of an enum.
    assert_eq!(texts, 36);

    for part in ["services", "packages", "updates", "snaps", "old_versions"] {
        let place = format!("/facts/{part}/value");
        let one = report().pointer(&place).unwrap()[0].clone();
        let list = |length| with(&place, json!(vec![one.clone(); length]));
        assert!(is_permitted(&list(LIST_LIMIT)), "{part}");
        assert!(!is_permitted(&list(LIST_LIMIT + 1)), "{part}");
    }
    for origins in [
        "packages/value/0/origins",
        "packages/value/0/other_origins",
        "packages/value/0/newer_origins",
        "updates/value/0/origins",
    ] {
        let place = format!("/facts/{origins}");
        let list = |length| with(&place, json!(vec!["Ubuntu"; length]));
        assert!(is_permitted(&list(ORIGINS_LIMIT)), "{origins}");
        assert!(!is_permitted(&list(ORIGINS_LIMIT + 1)), "{origins}");
    }
}

#[test]
fn an_agent_keeps_the_limits_itself() {
    assert_eq!(clean("a\nb\u{7f}\u{0}<b>é"), "ab<b>é");
    let long = clean(&"é\t".repeat(300));
    assert_eq!(long, "é".repeat(256));
    assert!(is_text(&long));
    assert_eq!(Fact::of_list(vec![0; LIST_LIMIT]).reason(), None);
    let too_long = Fact::of_list(vec![0; LIST_LIMIT + 1]);
    assert_eq!(too_long, Fact::Unknown(Reason::Failed));
}
