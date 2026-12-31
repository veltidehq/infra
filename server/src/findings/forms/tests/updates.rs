//! Planted updates, and the Findings that each one closes.

use super::super::super::lists::Entry;
use super::super::super::saved::SavedUpdate;
use super::super::super::update_forms::closed_by;
use super::*;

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

pub fn lists(findings: &Findings) -> BTreeMap<i64, Vec<Entry>> {
    let list = |source: &str| {
        let findings = findings[source].findings.iter();
        findings.map(|(id, one)| Entry::of(id, one)).collect()
    };
    BTreeMap::from([(1, list("linux")), (2, list("openssl"))])
}

pub fn saved() -> Vec<SavedUpdate> {
    vec![
        update("linux", 11, Some(1)),
        update("openssl", 10, Some(2)),
        update("docker", 0, None),
    ]
}

#[test]
fn an_update_shows_the_findings_that_it_closes() {
    let findings = machine();
    let (saved, accepted) = (saved(), accepted());
    let answer = updates_answer(
        Some(&saved),
        &findings,
        &accepted,
        &lists(&findings),
        PackageLists::default(),
    );
    let answer = json!(answer);
    let update = |place: usize| &answer["updates"][place];
    assert_eq!(
        (&update(0)["finding_count"], &update(0)["findings"]),
        (&json!(11), &json!(null))
    );
    // Also the one with an accepted risk, because the update closes it too.
    let closed = update(1)["findings"].as_array().unwrap();
    let risks: Vec<_> = closed
        .iter()
        .map(|one| !one["accepted_risk"].is_null())
        .collect();
    assert_eq!(
        (closed.len(), risks.iter().position(|one| *one)),
        (10, Some(3))
    );
    assert_eq!(
        (&update(2)["is_assessed"], &update(2)["findings"]),
        (&json!(false), &json!([]))
    );
    // Only the ones of its list.
    let list = &lists(&findings)[&1][3..5];
    let ids: Vec<_> = closed_by(&findings, &accepted, &saved[0], list)
        .iter()
        .map(|one| one.id.to_owned())
        .collect();
    assert_eq!(ids, ["CVE-2024-0003", "CVE-2024-0004"]);
}
