//! One row for each Machine: its versions, the worst fix, the earliest date, and what is known about the new version.

mod ended;

use serde_json::{Value, json};

use super::super::returned::Cause;
use super::*;
use crate::inventory::{Needs, SystemRelease};
use crate::vulndata::Severity;
use ended::all_ended;

const EARLY: &str = "2026-12-02T00:00:00.000000Z";
const LATE: &str = "2026-12-23T00:00:00.000000Z";
/// The lists with the vulnerability. In the first one, all packages have it and it has an update.
const ALL: i64 = 1;
/// Only the second package has it, and somebody held it.
const SECOND: i64 = 2;
const NO_FIX: i64 = 3;
const INSTALLED: i64 = 4;

fn machine(id: u128, name: &str) -> Machine {
    Machine {
        id: Uuid::from_u128(id),
        name: name.to_owned(),
        release: (id != 9).then(|| SystemRelease {
            system: "ubuntu".to_owned(),
            release: "24.04".to_owned(),
        }),
        is_removed: false,
    }
}

fn found(machine: u128, since: &str, packages: &[[&str; 2]], list: i64) -> Found {
    let named = |[name, version]: &[&str; 2]| Place {
        installed: Named {
            name: (*name).to_owned(),
            version: (*version).to_owned(),
            architecture: "amd64".to_owned(),
        },
        // Only a row with this list needs a restart.
        in_use: (list == INSTALLED).then(|| InUse {
            version: Some("3.0-0".to_owned()),
            restart: Restart {
                services: ["nginx".to_owned()].into(),
                needs: Needs::ServiceRestart,
                others: BTreeSet::new(),
                is_old_kernel: false,
            },
        }),
        changed_from: None,
        is_removed: false,
    };
    Found {
        machine: Uuid::from_u128(machine),
        state: if list == INSTALLED {
            FindingState::RestartNeeded
        } else {
            FindingState::Open
        },
        since: since.to_owned(),
        packages: packages.iter().map(named).collect(),
        list,
    }
}

/// `offered` has the Machines whose updates somebody knows.
fn known(findings: Vec<Found>, offered: &[(u128, &[&str])]) -> Known {
    let entry = |fix, places| Entry {
        id: "CVE-1".to_owned(),
        severity: Severity::High,
        score: None,
        is_exploited: false,
        fix,
        came_back: false,
        is_closed_by_data: false,
        lacks_answer: false,
        places,
    };
    let offered = offered.iter().map(|(id, versions)| {
        let versions = versions.iter().map(|one| (*one).to_owned());
        (Uuid::from_u128(*id), versions.collect())
    });
    Known {
        findings,
        entries: HashMap::from([
            (ALL, entry(Fix::Available, Vec::new())),
            (SECOND, entry(Fix::Held, vec![1])),
            (NO_FIX, entry(Fix::NotReleased, Vec::new())),
            (INSTALLED, entry(Fix::Installed, Vec::new())),
        ]),
        offered: offered.collect(),
        waits: HashMap::new(),
        accepted: HashMap::new(),
        returned: HashMap::new(),
    }
}

fn shown(machines: &[Machine], known: &Known) -> Value {
    json!(Shown {
        machines: rows(machines, known)
    })
}

const OPENSSL: [[&str; 2]; 2] = [["openssl", "3.0-1"], ["libssl3t64", "3.0-1"]];

pub fn answer_examples() -> Vec<(&'static str, Value)> {
    let machines = [
        machine(1, "web-01"),
        machine(2, "web-02"),
        machine(9, "web-09"),
    ];
    let findings = vec![
        found(1, EARLY, &OPENSSL, ALL),
        found(2, LATE, &OPENSSL, INSTALLED),
        found(9, LATE, &OPENSSL, NO_FIX),
    ];
    let mut before = known(findings, &[(1, &["3.0-7"])]);
    let risk = AcceptedRisk {
        person: "local_account".to_owned(),
        reason: "Payment freeze".to_owned(),
        until: "2027-01-31".to_owned(),
    };
    before.accepted.insert(Uuid::from_u128(1), risk);
    let risk = ReturnedRisk {
        since: "2027-01-31".to_owned(),
        cause: Cause::Exploited,
    };
    before.returned.insert(Uuid::from_u128(2), risk);
    vec![
        ("VulnerabilityMachines", shown(&machines, &before)),
        ("VulnerabilityMachines", shown(&machines, &all_ended())),
    ]
}

#[test]
fn a_machine_with_two_source_packages_is_one_row() {
    let machines = [machine(1, "web-01")];
    let kernel = [["linux-image-1", "6.8-1"]];
    let aws = [["linux-image-aws", "6.9-1"]];
    // The worst word and the earliest date are not in the same Finding.
    let findings = vec![found(1, LATE, &kernel, NO_FIX), found(1, EARLY, &aws, ALL)];
    let answer = shown(&machines, &known(findings, &[(1, &["6.9-2"])]));
    let named = |name: &str, version: &str| json!({"name": name, "version": version, "architecture": "amd64"});
    let expected = json!({"machines": [{
        "id": Uuid::from_u128(1), "name": "web-01", "system": "ubuntu", "release": "24.04", "state": "open",
        "is_removed": false, "since": EARLY, "came_back": false, "confirmation": null, "closed_by": null, "removed_packages": [], "fix": "not_released", "offered_versions": ["6.9-2"],
        "installed": [named("linux-image-1", "6.8-1"), named("linux-image-aws", "6.9-1")],
        "restart": null, "old_versions": [], "accepted_risk": null, "returned_risk": null,
    }]});
    assert_eq!(answer, expected);
}

#[test]
fn only_the_packages_that_have_the_vulnerability_are_there() {
    let machines = [machine(1, "web-01")];
    let answer = |list| shown(&machines, &known(vec![found(1, LATE, &OPENSSL, list)], &[]));
    let names = |answer: Value| {
        let installed = answer["machines"][0]["installed"].as_array().cloned();
        let installed = installed.unwrap_or_default();
        let names = installed
            .iter()
            .map(|one| one["name"].as_str().unwrap().to_owned());
        names.collect::<Vec<_>>()
    };
    assert_eq!(names(answer(ALL)), ["libssl3t64", "openssl"]);
    assert_eq!(names(answer(SECOND)), ["libssl3t64"]);
}

#[test]
fn no_update_and_an_unknown_one_are_different() {
    let machines = [machine(1, "web-01")];
    for (list, offered, expected, why) in [
        (
            ALL,
            Some(&["2", "1"][..]),
            json!(["1", "2"]),
            "both close it",
        ),
        (SECOND, Some(&["2"]), json!(["2"]), "a held one closes it"),
        (NO_FIX, Some(&[]), json!([]), "no update closes it"),
        (NO_FIX, None, json!(null), "nobody knows the updates"),
        (ALL, Some(&[]), json!(null), "a newer kernel is installed"),
    ] {
        let offered: Vec<_> = offered.into_iter().map(|versions| (1, versions)).collect();
        let known = known(vec![found(1, LATE, &OPENSSL, list)], &offered);
        let answer = shown(&machines, &known);
        assert_eq!(answer["machines"][0]["offered_versions"], expected, "{why}");
    }
    // The newer kernel is there, and another source package has a worse word.
    let both = vec![
        found(1, LATE, &OPENSSL, ALL),
        found(1, LATE, &OPENSSL, NO_FIX),
    ];
    let answer = shown(&machines, &known(both, &[(1, &[])]));
    let row = &answer["machines"][0];
    assert_eq!(
        (&row["fix"], &row["offered_versions"]),
        (&json!("not_released"), &json!(null))
    );
}

#[test]
fn the_name_and_then_the_id_decide_the_order() {
    let machines = [
        machine(3, "web"),
        machine(1, "web"),
        machine(2, "db"),
        machine(4, "app"),
    ];
    let findings = [1, 2, 3].map(|id| found(id, LATE, &OPENSSL, ALL));
    let known = known(findings.into(), &[]);
    let ids: Vec<_> = rows(&machines, &known)
        .iter()
        .map(|one| one.id.as_u128())
        .collect();
    // The Machine `app` does not have it.
    assert_eq!(ids, [2, 1, 3]);
}

#[test]
fn a_machine_that_only_needs_a_restart_has_no_other_step() {
    let machines = [machine(1, "web-01")];
    let row = |findings, offered: &[(u128, &[&str])]| {
        shown(&machines, &known(findings, offered))["machines"][0].clone()
    };
    let waiting = || found(1, EARLY, &OPENSSL, INSTALLED);
    // Also when nobody knows the updates.
    for offered in [&[][..], &[(1, &["3.0-7"][..])]] {
        let row = row(vec![waiting()], offered);
        assert_eq!(
            (&row["state"], &row["fix"]),
            (&json!("restart_needed"), &json!("installed"))
        );
        assert_eq!(row["offered_versions"], json!([]));
        let restart = json!({"needs": "service_restart", "services": ["nginx"], "others": [], "is_old_kernel": false});
        assert_eq!(row["restart"], restart);
        assert_eq!(row["old_versions"], json!(["3.0-0"]));
    }
    // Another source package is open, so a restart alone changes nothing.
    let kernel = found(1, LATE, &[["linux-image-1", "6.8-1"]], NO_FIX);
    let row = row(vec![waiting(), kernel], &[(1, &[])]);
    assert_eq!(
        (&row["state"], &row["fix"]),
        (&json!("open"), &json!("not_released"))
    );
    assert_eq!(
        (&row["restart"], &row["old_versions"]),
        (&json!(null), &json!([]))
    );
    assert_eq!(row["installed"].as_array().unwrap().len(), 1);
    assert_eq!(row["since"], EARLY);
}
