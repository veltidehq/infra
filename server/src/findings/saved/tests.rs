//! The order of the updates of a Machine.

use super::super::finding::Finding;
use super::super::fix::Fix;
use super::super::state::FindingState;
use super::*;

#[test]
fn the_update_for_the_most_serious_finding_is_first() {
    let kinds = [
        ("CVE-1", Severity::Critical, false),
        ("CVE-2", Severity::Medium, false),
        ("CVE-3", Severity::Low, true),
        ("CVE-4", Severity::High, false),
    ];
    let findings = kinds.map(|(id, severity, is_exploited)| {
        let finding = Finding {
            severity,
            score: None,
            is_exploited,
            fix: Fix::Available,
            state: FindingState::Open,
            since: String::new(),
            came_back: false,
            is_closed_by_data: false,
            lacks_answer: false,
            places: Vec::new(),
        };
        (id.to_owned(), finding)
    });
    let of_source = super::super::finding::OfSource {
        packages: Vec::new(),
        findings: findings.into(),
    };
    let findings = Findings::from([("a".to_owned(), of_source)]);
    let update = |name: &str, closes: &[&str]| Update {
        name: name.to_owned(),
        architecture: "amd64".to_owned(),
        installed_versions: Vec::new(),
        offered_version: String::new(),
        is_held: false,
        is_assessed: true,
        source: "a".to_owned(),
        closes: closes.iter().map(|&id| id.to_owned()).collect(),
    };
    let updates = [
        update("a", &[]),
        update("b", &["CVE-2"]),
        update("c", &["CVE-1"]),
        update("d", &["CVE-2", "CVE-4"]),
        update("e", &["CVE-2"]),
        update("f", &["CVE-3"]),
    ];
    let saved = with_lists(&updates, &findings, &mut Lists::default()).unwrap();
    let names: Vec<_> = saved.iter().map(|(one, _)| one.name.as_str()).collect();
    // An exploited one is before each severity.
    assert_eq!(names, ["f", "c", "d", "b", "e", "a"]);
}
