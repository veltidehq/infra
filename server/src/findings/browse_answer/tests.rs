//! The answers for planted Machines: the numbers for each filter, the vendors, and each form for the comparison with the contract.

mod ended;

use std::sync::Arc;

use serde_json::{Value, json};
use uuid::Uuid;

use super::super::filter::ListState;
use super::super::fix::Fix;
use super::super::groups::Group;
use super::super::moment::Machine;
use super::super::overview::Pair;
use super::super::overview::tests::{KERNEL, LINUX, entry, in_state, pair};
use super::super::state::FindingState;
use super::*;
use crate::vulndata::Severity;
use ended::with_ended;

/// `CVE-2024-0` is High on Ubuntu, Medium on Debian and Low on Rocky Linux, and the last Machine has no saved system.
fn moment() -> Moment {
    let systems = [
        Some(("ubuntu", "24.04")),
        Some(("debian", "13")),
        Some(("rocky", "10")),
        Some(("rocky", "9")),
        None,
    ];
    let machine = |(place, system): (usize, Option<(&str, &str)>)| Machine {
        id: Uuid::from_u128(place as u128),
        name: format!("web-{place}"),
        release: system.map(|(system, release)| SystemRelease {
            system: system.to_owned(),
            release: release.to_owned(),
        }),
        is_removed: false,
    };
    let mut on_ubuntu = entry(0, Severity::High, Fix::Available);
    on_ubuntu.score = Some(7.8.into());
    let mut exploited = entry(20, Severity::High, Fix::Held);
    exploited.is_exploited = true;
    let many: Vec<_> = (1..12)
        .map(|id| entry(id, Severity::Medium, Fix::Refused))
        .collect();
    Moment {
        machines: systems.into_iter().enumerate().map(machine).collect(),
        not_assessed: 1,
        waiting: 0,
        pairs: vec![
            pair(LINUX, &[0], &[on_ubuntu]),
            pair(LINUX, &[1, 4], &[entry(0, Severity::Medium, Fix::Held)]),
            pair(
                KERNEL,
                &[2, 3],
                &[entry(0, Severity::Low, Fix::NotReleased)],
            ),
            pair(LINUX, &[1], &many),
            pair(KERNEL, &[2], &[exploited]),
        ],
        sources: ["kernel", "linux"].map(str::to_owned).to_vec(),
        ids: (0..21)
            .map(|one| Arc::from(format!("CVE-2024-{one}")))
            .collect(),
    }
}

fn first() -> Filter {
    Filter {
        page: 1,
        ..Filter::default()
    }
}

fn with_state(state: ListState) -> Filter {
    Filter { state, ..first() }
}

fn read(answer: Answer) -> Value {
    answer.unwrap().0
}

pub fn answer_examples() -> Vec<(&'static str, Value)> {
    let moment = moment();
    let nothing = Moment {
        machines: Vec::new(),
        pairs: Vec::<Pair>::new(),
        ..self::moment()
    };
    vec![
        (
            "FindingsByVulnerability",
            read(moment.by_vulnerability(&first())),
        ),
        (
            "FindingsByVulnerability",
            read(nothing.by_vulnerability(&first())),
        ),
        ("FindingsByMachine", read(moment.by_machine(&first()))),
        ("FindingsByMachine", read(nothing.by_machine(&first()))),
        (
            "VulnerabilityDetail",
            read(moment.vulnerability("CVE-2024-0")),
        ),
        (
            "VulnerabilityDetail",
            read(moment.vulnerability("CVE-2024-3")),
        ),
        (
            "VulnerabilityDetail",
            read(with_ended().vulnerability("CVE-2024-0")),
        ),
        (
            "FindingsByMachine",
            read(with_ended().by_machine(&with_state(ListState::Closed))),
        ),
    ]
}

#[test]
fn the_numbers_count_what_fits_the_filter() {
    let moment = moment();
    let answer = read(moment.by_vulnerability(&first()));
    let counts = json!({"vulnerabilities": 13, "findings": 17, "machines": 5, "need_attention": 1});
    assert_eq!(answer["counts"], counts);
    assert_eq!(
        answer["machines"],
        json!({"all": 5, "not_assessed": 1, "waiting": 0})
    );
    let systems: Vec<_> = answer["systems"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| &one["id"])
        .collect();
    assert_eq!(
        systems,
        ["debian-13", "rocky-9", "rocky-10", "ubuntu-24.04"]
    );
    let many = &answer["groups"][2]["rows"][0];
    assert_eq!(
        (&many["source_package"], &many["many"]["count"]),
        (&json!("linux"), &json!(11))
    );
    assert_eq!(many["many"]["fixes"]["refused"], 11);
    let high = &answer["groups"][1]["rows"][0]["vulnerability"];
    let expected = json!({"id": "CVE-2024-0", "severity": "high", "score": 7.8, "is_exploited": false,
        "source_packages": ["linux", "kernel"], "machine_count": 5,
        "fixes": {"installed": 0, "available": 1, "held": 2, "not_in_sources": 0, "not_released": 2, "refused": 0}});
    assert_eq!(*high, expected);

    let numbers = |filter: Filter| {
        let answer = read(moment.by_vulnerability(&filter));
        let counts = &answer["counts"];
        [&counts["vulnerabilities"], &counts["machines"]].map(|one| one.as_u64().unwrap())
    };
    let of_system = |system: &str| Filter {
        system: Some(system.to_owned()),
        ..first()
    };
    assert_eq!(numbers(of_system("debian-13")), [12, 1]);
    assert_eq!(numbers(of_system("debian-12")), [0, 0]);
    let opened = |package: &str| Filter {
        source_package: Some(package.to_owned()),
        group: Some(Group::Medium),
        ..first()
    };
    assert_eq!(numbers(opened("linux")), [11, 1]);
    assert_eq!(numbers(opened("kernel")), [0, 0]);
    assert_eq!(
        numbers(opened("bash")),
        [0, 0],
        "a package that no Machine has"
    );
}

#[test]
fn a_search_also_fits_a_part_of_the_id() {
    let mut moment = moment();
    for pair in &mut moment.pairs {
        pair.is_found = false;
    }
    let found = |search: &str| {
        let filter = Filter {
            search: Some(search.to_owned()),
            ..first()
        };
        read(moment.by_vulnerability(&filter))["counts"]["vulnerabilities"].clone()
    };
    // 1, 10 and 11.
    assert_eq!(found("024-1"), 3);
    assert_eq!(found("24-20"), 1);
    // A whole ID is not a part of 10 and 11.
    assert_eq!(found("cve-2024-1"), 1);
    assert_eq!(found("libssl"), 0);
    // An ID that no Machine has any more is no whole one.
    moment.ids[12] = "CVE-2024".into();
    let filter = Filter {
        search: Some("cve-2024".to_owned()),
        ..first()
    };
    let answer = read(moment.by_vulnerability(&filter));
    assert_eq!(answer["counts"]["vulnerabilities"], 13);
}

#[test]
fn the_machine_with_the_most_serious_findings_is_first() {
    let moment = moment();
    let rows = |filter: &Filter| {
        let answer = read(moment.by_machine(filter));
        let rows = answer["rows"].as_array().unwrap().iter();
        let rows = rows.map(|one| {
            format!(
                "{} {} {}",
                one["name"], one["attention_count"], one["finding_count"]
            )
        });
        let rows = rows.collect::<Vec<_>>().join(", ").replace('"', "");
        let counts = ["vulnerabilities", "findings", "machines", "need_attention"];
        let counts = counts.map(|name| answer["counts"][name].as_u64().unwrap());
        (rows, counts)
    };
    let expected = "web-2 1 2, web-1 0 12, web-0 0 1, web-3 0 1, web-4 0 1";
    assert_eq!(rows(&first()), (expected.to_owned(), [13, 17, 5, 1]));
    let high = Filter {
        severity: Some(Severity::High),
        ..first()
    };
    let expected = "web-2 1 1, web-0 0 1";
    assert_eq!(rows(&high), (expected.to_owned(), [2, 2, 2, 1]));
    let needs_attention = Filter {
        state: ListState::NeedsAttention,
        ..first()
    };
    let expected = ("web-2 1 1".to_owned(), [1, 1, 1, 1]);
    assert_eq!(rows(&needs_attention), expected);
}

#[test]
fn the_detail_names_each_vendor() {
    let moment = moment();
    let detail = read(moment.vulnerability("CVE-2024-0"));
    assert_eq!(
        (&detail["severity"], &detail["machine_count"]),
        (&json!("high"), &json!(5))
    );
    let expected = json!([
        {"vendor": "ubuntu", "severity": "high", "score": 7.8, "machine_count": 1},
        {"vendor": "debian", "severity": "medium", "score": null, "machine_count": 1},
        {"vendor": "red_hat", "severity": "low", "score": null, "machine_count": 2},
    ]);
    assert_eq!(detail["vendors"], expected);
    for id in ["CVE-2024-19", "CVE-1", "cve-2024-0"] {
        assert!(
            matches!(moment.vulnerability(id), Err(Error::NoVulnerability)),
            "{id}"
        );
    }
}

/// One Machine has the vulnerability in an installed version, and two of them only need a restart.
#[test]
fn the_state_restart_needed_selects_findings() {
    let high = |fix| [entry(0, Severity::High, fix)];
    let moment = Moment {
        pairs: vec![
            pair(LINUX, &[0], &high(Fix::Available)),
            pair(LINUX, &[1, 2], &high(Fix::Installed)),
            pair(KERNEL, &[2], &[entry(3, Severity::High, Fix::Held)]),
        ],
        ..moment()
    };
    let restart = Filter {
        state: ListState::RestartNeeded,
        ..first()
    };
    let answer = read(moment.by_vulnerability(&restart));
    let counts = json!({"vulnerabilities": 1, "findings": 2, "machines": 2, "need_attention": 0});
    assert_eq!(answer["counts"], counts);
    let fixes = &answer["groups"][0]["rows"][0]["vulnerability"]["fixes"];
    assert_eq!(
        (&fixes["installed"], &fixes["available"]),
        (&json!(2), &json!(0))
    );
    let machines = read(moment.by_machine(&restart));
    let machines: Vec<_> = machines["rows"].as_array().unwrap().iter().collect();
    let numbers = machines
        .iter()
        .map(|one| (one["name"].clone(), one["finding_count"].clone()));
    let expected = ["web-1", "web-2"].map(|name| (json!(name), json!(1)));
    assert_eq!(numbers.collect::<Vec<_>>(), expected);
    // The main list has both states.
    let all = read(moment.by_vulnerability(&first()));
    assert_eq!(all["counts"]["findings"], 4);
}
