//! Tests of the answer without a database: what it says about each part of the last report.

use infra_protocol::Update;
use serde_json::{Value, json};

use super::*;

fn package(name: &str, architecture: &str, origins: &[&str]) -> infra_protocol::Package {
    infra_protocol::Package {
        name: name.to_owned(),
        version: "1".to_owned(),
        architecture: architecture.to_owned(),
        source: name.to_owned(),
        source_version: "1".to_owned(),
        module_stream: (name == "nginx").then(|| "nginx:1.24".to_owned()),
        origins: origins.iter().map(|&one| one.to_owned()).collect(),
        other_origins: Vec::new(),
        newer_origins: Vec::new(),
        is_held: name == "held",
    }
}

fn old(package: &str, version: Option<&str>, service: Option<&str>) -> infra_protocol::OldVersion {
    infra_protocol::OldVersion {
        package: package.to_owned(),
        architecture: "amd64".to_owned(),
        version: version.map(str::to_owned),
        process: "a process".to_owned(),
        service: service.map(str::to_owned),
        runs_virtual_machines: false,
        is_first_process: false,
    }
}

fn facts() -> Facts {
    let update = |name: &str, architecture: &str| Update {
        name: name.to_owned(),
        architecture: architecture.to_owned(),
        version: "2".to_owned(),
        source: name.to_owned(),
        source_version: "2".to_owned(),
        origins: vec!["Ubuntu".to_owned()],
    };
    let snap = |name: &str| Snap {
        name: name.to_owned(),
        version: "1".to_owned(),
    };
    Facts {
        system: System {
            id: "ubuntu".to_owned(),
            version: "24.04".to_owned(),
            name: "Ubuntu 24.04.3 LTS".to_owned(),
            architecture: "x86_64".to_owned(),
            is_image_based: false,
        },
        boot_id: "a boot".to_owned(),
        running_kernel: "6.8.0-1".to_owned(),
        running_kernel_version: Some("6.8.0-1.1".to_owned()),
        next_kernel: Fact::Known("6.8.0-2".to_owned()),
        virtual_machines: 2,
        managed_node: Some(ManagedNode::Eks),
        repository_version: Some("2023.12.20261219".to_owned()),
        services: Fact::Known(vec![Service {
            name: "ssh.service".to_owned(),
            state: "active".to_owned(),
            sub_state: "running".to_owned(),
        }]),
        packages: Fact::Known(vec![
            package("held", "amd64", &["Ubuntu"]),
            package("libc6", "amd64", &["Ubuntu"]),
            package("libc6", "i386", &["Ubuntu"]),
            package("docker", "amd64", &["Docker"]),
            package("local", "amd64", &[]),
            package("nginx", "amd64", &["Nginx"]),
        ]),
        updates: Fact::Known(vec![update("held", "amd64"), update("libc6", "i386")]),
        package_lists_published_at: Some(1_798_000_000),
        snaps: Fact::Known(vec![snap("core22"), snap("lxd"), snap("snapd")]),
        old_versions: Fact::Known(vec![
            old("libc6", Some("0"), Some("cron.service")),
            old("libc6", Some("0"), None),
            old("nginx", None, Some("nginx.service")),
            old("docker", None, None),
            // The installed version, and a package that is gone.
            old("held", Some("1"), None),
            old("gone", Some("1"), None),
        ]),
        are_removed_packages_known: true,
    }
}

fn answer(facts: Facts) -> Value {
    let row = Row {
        reported_at: "2026-03-10T09:12:00.000000Z".to_owned(),
        agent_version: "0.1.0".to_owned(),
        facts: Stored(facts),
    };
    let report = Some(LastReport::from(row));
    json!(Inventory { report })
}

fn without_a_part() -> Facts {
    Facts {
        next_kernel: Fact::Unknown(Reason::OwnChoice),
        managed_node: None,
        repository_version: None,
        services: Fact::Unknown(Reason::NoSystemd),
        packages: Fact::Unknown(Reason::UnsupportedSystem),
        updates: Fact::Unknown(Reason::NoPackageLists),
        snaps: Fact::Unknown(Reason::Failed),
        old_versions: Fact::Unknown(Reason::Other),
        ..facts()
    }
}

/// Each reason and each managed node that an answer can have.
pub fn answer_examples() -> Vec<(&'static str, Value)> {
    let reasons = [Reason::NoBootMenu, Reason::Other].map(|reason| Facts {
        next_kernel: Fact::Unknown(reason),
        ..facts()
    });
    let nodes = [ManagedNode::Aks, ManagedNode::Gke, ManagedNode::Other].map(|node| Facts {
        managed_node: Some(node),
        ..facts()
    });
    let mut other_system = facts();
    other_system.system.id = "fedora".to_owned();
    let mut image = facts();
    image.system.is_image_based = true;
    let all = [facts(), without_a_part(), other_system, image];
    let all = all.into_iter().chain(reasons).chain(nodes).map(answer);
    let none = json!(Inventory { report: None });
    all.chain([none]).map(|one| ("Inventory", one)).collect()
}

#[test]
fn each_package_has_its_update_and_its_gap() {
    let answer = answer(facts());
    let packages = answer["report"]["packages"].as_array().unwrap();
    let found: Vec<_> = packages
        .iter()
        .map(|one| {
            let name = one["name"].as_str().unwrap();
            let offered = one["offered_version"].as_str();
            (name, offered, one["not_assessed"].as_str())
        })
        .collect();
    let expected = [
        ("held", Some("2"), None),
        ("libc6", None, None),
        // Only this one of the two architectures has an update.
        ("libc6", Some("2"), None),
        ("docker", None, Some("other_source")),
        ("local", None, Some("unknown_source")),
        ("nginx", None, Some("other_source")),
    ];
    assert_eq!(found, expected);
    let expected = json!([
        {"reason": "snap", "count": 3},
        {"reason": "other_source", "count": 2},
        {"reason": "unknown_source", "count": 1},
    ]);
    assert_eq!(answer["report"]["not_assessed"], expected);
    assert_eq!(answer["report"]["gaps"], json!([]));
}

#[test]
fn each_installed_version_has_the_offered_one() {
    let mut facts = facts();
    let kernels = ["1", "2"].map(|version| infra_protocol::Package {
        version: version.to_owned(),
        ..package("kernel", "x86_64", &["Ubuntu"])
    });
    facts.packages = Fact::Known(kernels.to_vec());
    facts.updates = Fact::Known(vec![Update {
        name: "kernel".to_owned(),
        architecture: "x86_64".to_owned(),
        version: "3".to_owned(),
        source: "kernel".to_owned(),
        source_version: "3".to_owned(),
        origins: vec!["Ubuntu".to_owned()],
    }]);
    let answer = answer(facts);
    for (place, version) in ["1", "2"].iter().enumerate() {
        let package = &answer["report"]["packages"][place];
        assert_eq!(package["version"], *version);
        assert_eq!(package["offered_version"], "3");
    }
}

#[test]
fn a_system_that_infra_cannot_update_has_the_reason() {
    let supported = answer(facts());
    assert_eq!(supported["report"]["cannot_update"], Value::Null);
    let mut other = facts();
    other.system.id = "fedora".to_owned();
    let answer = answer(other);
    let report = &answer["report"];
    assert_eq!(report["cannot_update"], "unsupported_system");
    for package in report["packages"].as_array().unwrap() {
        assert_eq!(package["not_assessed"], "unsupported_system");
    }
}

#[test]
fn a_missing_part_is_null_and_has_its_reason() {
    let answer = answer(without_a_part());
    let report = &answer["report"];
    for part in [
        "next_kernel",
        "services",
        "packages",
        "snaps",
        "old_versions",
    ] {
        assert_eq!(report[part], Value::Null, "{part}");
    }
    let expected = json!([
        {"part": "next_kernel", "reason": "own_choice"},
        {"part": "services", "reason": "no_systemd"},
        {"part": "packages", "reason": "unsupported_system"},
        {"part": "updates", "reason": "no_package_lists"},
        {"part": "snaps", "reason": "failed"},
        {"part": "old_versions", "reason": "other"},
    ]);
    assert_eq!(report["gaps"], expected);
    assert_eq!(report["not_assessed"], json!([]));
    assert_eq!(report["running_kernel"], "6.8.0-1");
}

/// The kernel has its own place on the page, and a process that uses one of its files says nothing about it.
#[test]
fn the_other_installed_kernels_are_information() {
    let mut facts = facts();
    let images = ["1", "2", "3"].map(|number| {
        let name = format!("linux-image-6.8.0-{number}");
        infra_protocol::Package {
            version: format!("6.8.0-{number}.1"),
            ..package(&name, "amd64", &["Ubuntu"])
        }
    });
    facts.packages = Fact::Known(images.to_vec());
    facts.old_versions = Fact::Known(vec![old("linux-image-6.8.0-2", Some("0"), None)]);
    let answer = answer(facts);
    let report = &answer["report"];
    assert_eq!(report["other_kernels"], json!(["6.8.0-3"]));
    assert_eq!(report["old_versions"], json!([]));
}

#[test]
fn each_old_version_has_what_it_needs() {
    let answer = answer(facts());
    let row = |package: &str, version: Option<&str>, restart: Value| json!({"package": package, "architecture": "amd64", "version": version, "restart": restart});
    let expected = json!([
        row(
            "docker",
            None,
            json!({"needs": "no_safe_restart", "services": [], "others": ["a process"], "is_old_kernel": false})
        ),
        // Somebody removed it, and a process still uses it.
        row(
            "gone",
            Some("1"),
            json!({"needs": "no_safe_restart", "services": [], "others": ["a process"], "is_old_kernel": false})
        ),
        row(
            "libc6",
            Some("0"),
            json!({"needs": "reboot", "services": ["cron"], "others": ["a process"], "is_old_kernel": false})
        ),
        row(
            "nginx",
            None,
            json!({"needs": "service_restart", "services": ["nginx"], "others": [], "is_old_kernel": false})
        ),
    ]);
    assert_eq!(answer["report"]["old_versions"], expected);
}
