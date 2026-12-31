//! The answer for the ended Findings of a Machine, and what a fixed one waits for.

use super::*;

/// The Findings of `waiting` after their end, and one that new data closed.
pub fn ended() -> Findings {
    let mut findings = waiting();
    let of_source = findings.get_mut("openssl").unwrap();
    of_source.packages.push(Place::of(Named {
        name: "libssl3t64".to_owned(),
        version: "3.0-1".to_owned(),
        architecture: "amd64".to_owned(),
    }));
    let last = of_source.packages.len() - 1;
    let third = of_source.findings["CVE-2"].clone();
    of_source.findings.insert("CVE-3".to_owned(), third);
    let states = [
        FindingState::Fixed,
        FindingState::Confirmed,
        FindingState::Closed,
    ];
    for (finding, state) in of_source.findings.values_mut().zip(states) {
        (finding.state, finding.places) = (state, vec![last]);
        finding.since = SINCE.to_owned();
        finding.is_closed_by_data = state == FindingState::Closed;
    }
    findings
}

pub fn silent() -> Wait {
    Wait {
        reporting_since: Some("2026-12-24T00:00:00.000000Z".to_owned()),
        stopped_by: Some("not_reporting".to_owned()),
    }
}

#[test]
fn a_fixed_finding_says_what_it_waits_for() {
    let findings = ended();
    let answer = |states| {
        json!(groups_answer(
            &findings,
            &nothing(),
            Wanted::all(states),
            &silent()
        ))
    };
    let fixed = answer(&[FindingState::Fixed]);
    assert_eq!(
        (&fixed["fixed_count"], &fixed["confirmed_count"]),
        (&json!(1), &json!(1))
    );
    let package = &fixed["groups"][0]["packages"][0];
    // No word of a fix counts for it.
    let words = package["fixes"].as_object().unwrap().values();
    assert_eq!(words.filter_map(Value::as_u64).sum::<u64>(), 0);
    let finding = &package["findings"][0];
    assert_eq!(
        (&finding["id"], &finding["fix"]),
        (&json!("CVE-1"), &json!(null))
    );
    let confirmation =
        json!({"waits_since": "2026-12-24T00:00:00.000000Z", "stopped_by": "not_reporting"});
    assert_eq!(finding["confirmation"], confirmation);
    assert_eq!(finding["packages"][0]["version"], "3.0-1");
    let confirmed = answer(&[FindingState::Confirmed]);
    let finding = &confirmed["groups"][0]["packages"][0]["findings"][0];
    assert_eq!(
        (&finding["id"], &finding["confirmation"]),
        (&json!("CVE-2"), &json!(null))
    );
    let closed = answer(&[FindingState::Closed]);
    assert_eq!(closed["closed_count"], 1);
    let finding = &closed["groups"][0]["packages"][0]["findings"][0];
    assert_eq!(
        (&finding["id"], &finding["closed_by"]),
        (&json!("CVE-3"), &json!("new_data"))
    );
    let now = answer(NOW);
    assert_eq!(
        (&now["groups"], &now["fixed_count"]),
        (&json!([]), &json!(1))
    );
}
