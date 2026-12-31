//! The answers for a planted Machine: rows, collapsed rows, pages, and each form for the comparison with the contract.

mod ended;

use serde_json::{Value, json};

use super::super::evaluate::tests::planted;
use super::super::finding::{Finding as Evaluated, OfSource, Place};
use super::super::fix::Fix;
use super::*;
use ended::{ended, silent};

const SINCE: &str = "2026-12-23T00:00:00.000000Z";

/// `number` Findings of one source with two packages, of which each second Finding has only the first.
fn of_source(number: usize, severity: Severity) -> OfSource {
    let named = |name: &str| {
        Place::of(Named {
            name: name.to_owned(),
            version: "1-1".to_owned(),
            architecture: "amd64".to_owned(),
        })
    };
    let fixes = [
        Fix::Available,
        Fix::Held,
        Fix::NotInSources,
        Fix::NotReleased,
        Fix::Refused,
    ];
    let finding = |place: usize| {
        let finding = Evaluated {
            severity,
            score: place.is_multiple_of(2).then_some(7.8),
            is_exploited: false,
            fix: fixes[place % 5],
            state: FindingState::Open,
            since: SINCE.to_owned(),
            came_back: false,
            is_closed_by_data: false,
            lacks_answer: false,
            places: if place.is_multiple_of(2) {
                vec![1, 0]
            } else {
                vec![1]
            },
        };
        (format!("CVE-2024-{place:04}"), finding)
    };
    OfSource {
        packages: vec![named("b"), named("a")],
        findings: (0..number).map(finding).collect(),
    }
}

fn machine() -> Findings {
    let mut exploited = of_source(1, Severity::Critical);
    for finding in exploited.findings.values_mut() {
        finding.is_exploited = true;
    }
    Findings::from([
        ("bash".to_owned(), of_source(1, Severity::Unknown)),
        ("glibc".to_owned(), of_source(1, Severity::Low)),
        ("linux".to_owned(), of_source(11, Severity::High)),
        ("openssl".to_owned(), of_source(10, Severity::High)),
        ("sudo".to_owned(), exploited),
        ("tar".to_owned(), of_source(1, Severity::Negligible)),
        ("vim".to_owned(), of_source(1, Severity::Medium)),
        ("xz".to_owned(), of_source(1, Severity::Critical)),
    ])
}

/// Two old versions of one package are in use.
fn waiting() -> Findings {
    let package = ["libssl3t64", "3.0-3", "openssl"];
    let machine = planted::Machine::default().with(package, planted::assessed(&[]));
    let machine = machine.in_use("3.0-1", &["nginx.service"], planted::assessed(&["CVE-1"]));
    let machine = machine.in_use("3.0-2", &["tool"], planted::assessed(&["CVE-1", "CVE-2"]));
    machine.before()
}

fn update(name: &str, finding_count: usize, list_id: Option<i64>) -> SavedUpdate {
    SavedUpdate {
        name: name.to_owned(),
        architecture: "amd64".to_owned(),
        installed_versions: vec!["1-1".to_owned()],
        offered_version: "1-2".to_owned(),
        is_held: name == "openssl",
        is_assessed: list_id.is_some(),
        source_package: name.to_owned(),
        finding_count,
        list_id,
    }
}

fn lists(findings: &Findings) -> BTreeMap<i64, Vec<Entry>> {
    let list = |source: &str| {
        let findings = findings[source].findings.iter();
        findings.map(|(id, one)| Entry::of(id, one)).collect()
    };
    BTreeMap::from([(1, list("linux")), (2, list("openssl"))])
}

fn saved() -> Vec<SavedUpdate> {
    vec![
        update("linux", 11, Some(1)),
        update("openssl", 10, Some(2)),
        update("docker", 0, None),
    ]
}

pub fn answer_examples() -> Vec<(&'static str, Value)> {
    let findings = machine();
    let shown = || findings["linux"].shown(NOW);
    let known = || PackageLists {
        missing: None,
        lists_from: Some(SINCE.to_owned()),
        are_old: true,
    };
    let missing = |reason: &str| PackageLists {
        missing: Some(reason.to_owned()),
        ..PackageLists::default()
    };
    let saved = saved();
    let updates = |known| {
        json!(updates_answer(
            Some(&saved),
            &findings,
            &lists(&findings),
            known
        ))
    };
    let large = of_source(30, Severity::Low);
    vec![
        (
            "MachineFindings",
            json!(groups_answer(&findings, NOW, &Wait::default())),
        ),
        (
            "MachineFindings",
            json!(groups_answer(&Findings::new(), NOW, &Wait::default())),
        ),
        (
            "MachineFindings",
            json!(groups_answer(&waiting(), NOW, &Wait::default())),
        ),
        (
            "MachineFindings",
            json!(groups_answer(&ended(), &[FindingState::Fixed], &silent())),
        ),
        (
            "MachineFindings",
            json!(groups_answer(
                &ended(),
                &[FindingState::Closed],
                &Wait::default()
            )),
        ),
        (
            "FindingPage",
            json!(page_answer(shown(), None, &Wait::default())),
        ),
        (
            "FindingPage",
            json!(page_answer(large.shown(NOW), None, &Wait::default())),
        ),
        ("MachineUpdates", updates(known())),
        ("MachineUpdates", updates(PackageLists::default())),
        (
            "MachineUpdates",
            json!(updates_answer(
                None,
                &findings,
                &BTreeMap::new(),
                missing("no_package_lists")
            )),
        ),
    ]
}

#[test]
fn more_than_10_findings_of_a_package_are_one_row_and_each_one_counts() {
    let findings = machine();
    let answer = json!(groups_answer(&findings, NOW, &Wait::default()));
    let groups: Vec<_> = answer["groups"].as_array().unwrap().iter().collect();
    let shown: Vec<_> = groups
        .iter()
        .map(|one| {
            (
                one["group"].as_str().unwrap(),
                one["count"].as_u64().unwrap(),
            )
        })
        .collect();
    let expected = [
        ("exploited", 1),
        ("critical", 1),
        ("high", 21),
        ("medium", 1),
        ("low", 1),
        ("negligible", 1),
        ("unknown", 1),
    ];
    assert_eq!(shown, expected);
    let [linux, openssl] = [0, 1].map(|place| &groups[2]["packages"][place]);
    assert_eq!(
        (&linux["source_package"], &linux["count"]),
        (&json!("linux"), &json!(11))
    );
    assert_eq!(linux["findings"], json!(null));
    let fixes = json!({"installed": 0, "available": 3, "held": 2, "not_in_sources": 2, "not_released": 2, "refused": 2});
    assert_eq!(linux["fixes"], fixes);
    // Each package one time, in the order of the names.
    let names: Vec<_> = linux["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| &one["name"])
        .collect();
    assert_eq!(names, ["a", "b"]);
    assert_eq!(openssl["count"], 10);
    assert_eq!(openssl["findings"].as_array().unwrap().len(), 10);
    let second = &openssl["findings"][1];
    let expected = json!({"id": "CVE-2024-0001", "severity": "high", "score": null, "is_exploited": false, "fix": "held",
        "state": "open", "since": SINCE, "came_back": false, "confirmation": null, "closed_by": null, "removed_packages": [], "packages": [{"name": "a", "version": "1-1", "architecture": "amd64"}],
        "restart": null, "old_versions": []});
    assert_eq!(*second, expected);
}

#[test]
fn an_update_shows_the_findings_that_it_closes() {
    let findings = machine();
    let saved = saved();
    let answer = updates_answer(
        Some(&saved),
        &findings,
        &lists(&findings),
        PackageLists::default(),
    );
    let answer = json!(answer);
    let update = |place: usize| &answer["updates"][place];
    assert_eq!(
        (&update(0)["finding_count"], &update(0)["findings"]),
        (&json!(11), &json!(null))
    );
    assert_eq!(update(1)["findings"].as_array().unwrap().len(), 10);
    assert_eq!(
        (&update(2)["is_assessed"], &update(2)["findings"]),
        (&json!(false), &json!([]))
    );
    // Only the ones of its list.
    let list = &lists(&findings)[&1][3..5];
    let ids: Vec<_> = closed_by(&findings, &saved[0], list)
        .iter()
        .map(|one| one.id.to_owned())
        .collect();
    assert_eq!(ids, ["CVE-2024-0003", "CVE-2024-0004"]);
}

#[test]
fn a_finding_that_needs_a_restart_says_what_to_restart() {
    let answer = json!(groups_answer(&waiting(), NOW, &Wait::default()));
    let package = &answer["groups"][0]["packages"][0];
    assert_eq!(package["fixes"]["installed"], 2);
    let first = &package["findings"][0];
    assert_eq!(
        (&first["state"], &first["fix"]),
        (&json!("restart_needed"), &json!("installed"))
    );
    // The package is there one time, with the version that is installed.
    let installed = json!([{"name": "libssl3t64", "version": "3.0-3", "architecture": "amd64"}]);
    assert_eq!(first["packages"], installed);
    assert_eq!(package["packages"], installed);
    assert_eq!(first["old_versions"], json!(["3.0-1", "3.0-2"]));
    let both = json!({"needs": "no_safe_restart", "services": ["nginx"], "others": ["tool"], "is_old_kernel": false});
    assert_eq!(first["restart"], both);
    let second = &package["findings"][1];
    assert_eq!(second["old_versions"], json!(["3.0-2"]));
}
