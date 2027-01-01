//! The lists, the numbers and the detail when somebody accepted the risk of some Findings.

use super::super::super::accepted::{AcceptedRisk, Decision};
use super::*;

fn decision(number: u128, reason: &str, until: &str, machines: &[usize]) -> Decision {
    let risk = AcceptedRisk {
        person: "local_account".to_owned(),
        reason: reason.to_owned(),
        until: until.to_owned(),
    };
    Decision {
        id: Uuid::from_u128(number),
        risk,
        machines: machines.iter().copied().collect(),
    }
}

/// `CVE-2024-0` is accepted in `linux` on the Machines 0 and 1, by two decisions, and 1 of the 11 other ones on Machine 1.
pub fn with_accepted() -> Moment {
    let set = |machines: &[usize]| machines.iter().copied().collect();
    let of_linux = Arc::new(HashMap::from([
        (0, vec![(0, set(&[1])), (1, set(&[0]))]),
        (5, vec![(2, set(&[1]))]),
    ]));
    let mut moment = moment();
    for pair in &mut moment.pairs {
        pair.accepted = (pair.source == LINUX).then(|| Arc::clone(&of_linux));
    }
    moment.decisions = vec![
        decision(1, "Payment freeze", "2027-01-31", &[1]),
        decision(2, "Only inside", "2027-02-28", &[0]),
        decision(3, "Nobody uses it", "2027-03-31", &[1]),
    ];
    moment
}

fn numbers(answer: &Value) -> [u64; 3] {
    let counts = &answer["counts"];
    let numbers = [
        &counts["vulnerabilities"],
        &counts["findings"],
        &counts["machines"],
    ];
    numbers.map(|one| one.as_u64().unwrap())
}

#[test]
fn the_number_of_the_accepted_ones_is_the_number_of_their_list() {
    let moment = with_accepted();
    let filters = [
        first(),
        with_state(ListState::NeedsAttention),
        with_state(ListState::RestartNeeded),
        Filter {
            severity: Some(Severity::High),
            ..first()
        },
        Filter {
            is_exploited: Some(true),
            ..first()
        },
        Filter {
            system: Some("debian-13".to_owned()),
            ..first()
        },
        Filter {
            group: Some(Group::Medium),
            ..first()
        },
        Filter {
            group: Some(Group::Medium),
            source_package: Some("linux".to_owned()),
            ..first()
        },
    ];
    let expected = [3, 3, 3, 1, 0, 2, 1, 1];
    for (filter, expected) in filters.into_iter().zip(expected) {
        let accepted = Filter {
            state: ListState::Accepted,
            ..filter.clone()
        };
        let list = read(moment.by_vulnerability(&filter));
        let own = read(moment.by_vulnerability(&accepted));
        assert_eq!(list["accepted_count"], expected, "{filter:?}");
        assert_eq!(own["counts"]["findings"], expected, "{filter:?}");
        assert_eq!(own["accepted_count"], json!(null));
        if filter.group.is_none() {
            let list = read(moment.by_machine(&filter));
            let own = read(moment.by_machine(&accepted));
            assert_eq!(list["accepted_count"], expected, "{filter:?}");
            assert_eq!(own["counts"]["findings"], expected, "{filter:?}");
        }
    }
    let fixed = read(moment.by_machine(&with_state(ListState::Fixed)));
    assert_eq!(fixed["accepted_count"], json!(null));
}

#[test]
fn an_accepted_finding_is_only_in_the_list_of_the_accepted_ones() {
    let moment = with_accepted();
    let main = read(moment.by_vulnerability(&first()));
    // Before, there were 13, 17 and 5. Machine 0 had nothing else.
    assert_eq!(numbers(&main), [12, 14, 4]);
    let medium = Filter {
        group: Some(Group::Medium),
        ..first()
    };
    // The ten that stay are no collapsed row any more, and `CVE-2024-0` has the Medium of Machine 4.
    let medium = read(moment.by_vulnerability(&medium));
    let rows = medium["groups"][0]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 11, "{medium}");

    let accepted = read(moment.by_vulnerability(&with_state(ListState::Accepted)));
    assert_eq!(numbers(&accepted), [2, 3, 2]);
    let row = &accepted["groups"][0]["rows"][0]["vulnerability"];
    assert_eq!(
        (&row["id"], &row["severity"]),
        (&json!("CVE-2024-0"), &json!("high"))
    );
    // The one that ends first, and how many there are.
    assert_eq!(row["accepted_risk"]["reason"], "Payment freeze");
    assert_eq!(row["accepted_risk_count"], 2);

    let machines = read(moment.by_machine(&with_state(ListState::Accepted)));
    let rows = machines["rows"].as_array().unwrap().iter();
    let rows: Vec<_> = rows
        .map(|one| {
            (
                one["name"].as_str().unwrap(),
                one["finding_count"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(rows, [("web-1", 2), ("web-0", 1)]);
}

#[test]
fn the_detail_keeps_each_machine_and_its_state() {
    let detail = read(with_accepted().vulnerability("CVE-2024-0"));
    let before = read(moment().vulnerability("CVE-2024-0"));
    for part in ["states", "machine_count", "fixes", "vendors", "severity"] {
        assert_eq!(detail[part], before[part], "{part}");
    }
    assert_eq!(detail["accepted_risk_count"], 2);
    assert_eq!(before["accepted_risk"], json!(null));
}
