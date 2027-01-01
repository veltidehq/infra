//! The page of a Machine when somebody accepted the risk of some Findings.

use super::super::super::returned::Cause;
use super::*;

pub const ACCEPTED: Wanted = Wanted {
    states: NOW,
    which: Which::Accepted,
};

/// Of `openssl` one Finding, and each one of `vim`. The one of `xz` is back.
pub fn accepted() -> accepted::OfMachine {
    let risk = |reason: &str| {
        Risk::Accepted(AcceptedRisk {
            person: "local_account".to_owned(),
            reason: reason.to_owned(),
            until: "2027-01-31".to_owned(),
        })
    };
    let of = |id: &str, reason: &str| BTreeMap::from([(id.to_owned(), risk(reason))]);
    BTreeMap::from([
        ("openssl".to_owned(), of("CVE-2024-0003", "Payment freeze")),
        ("vim".to_owned(), of("CVE-2024-0000", "Nobody uses it")),
        ("xz".to_owned(), returned()),
    ])
}

fn returned() -> BTreeMap<String, Risk> {
    let risk = Risk::Returned(ReturnedRisk {
        since: "2027-01-31".to_owned(),
        cause: Cause::Severity,
    });
    BTreeMap::from([("CVE-2024-0000".to_owned(), risk)])
}

#[test]
fn a_finding_that_is_back_is_in_the_main_list_with_its_reason() {
    let (findings, risks) = (machine(), accepted());
    let which = Which::NotAccepted;
    let main_list = Wanted { states: NOW, which };
    let answer = json!(groups_answer(
        &findings,
        &risks,
        main_list,
        &Wait::default()
    ));
    let one = &answer["groups"][1]["packages"][0]["findings"][0];
    let expected = json!({"since": "2027-01-31", "cause": "severity"});
    assert_eq!(
        (&one["returned_risk"], &one["accepted_risk"]),
        (&expected, &json!(null))
    );
    // Without a decision, and after the end of the Finding.
    let first = &answer["groups"][0]["packages"][0]["findings"][0];
    assert_eq!(first["returned_risk"], json!(null));
    let mut ended = machine();
    let finding = ended.get_mut("xz").unwrap().findings.values_mut();
    finding.for_each(|one| one.state = FindingState::Fixed);
    let fixed = Wanted::all(&[FindingState::Fixed]);
    let answer = json!(groups_answer(&ended, &risks, fixed, &Wait::default()));
    let one = &answer["groups"][0]["packages"][0]["findings"][0];
    assert_eq!(one["returned_risk"], json!(null));
}

#[test]
fn an_accepted_finding_is_only_in_its_own_list() {
    let (findings, accepted) = (machine(), accepted());
    let which = Which::NotAccepted;
    let main_list = Wanted { states: NOW, which };
    let count = |wanted| {
        let answer = json!(groups_answer(
            &findings,
            &accepted,
            wanted,
            &Wait::default()
        ));
        let groups = answer["groups"].as_array().unwrap().iter();
        let counts = groups.map(|one| one["count"].as_u64().unwrap());
        (counts.collect::<Vec<_>>(), answer["accepted_count"].clone())
    };
    // The only Finding with the severity Medium is accepted.
    assert_eq!(count(main_list), (vec![1, 1, 20, 1, 1, 1], json!(2)));
    assert_eq!(count(ACCEPTED), (vec![1, 1], json!(2)));
    let answer = json!(groups_answer(
        &findings,
        &accepted,
        ACCEPTED,
        &Wait::default()
    ));
    let one = &answer["groups"][0]["packages"][0]["findings"][0];
    let risk =
        json!({"person": "local_account", "reason": "Payment freeze", "until": "2027-01-31"});
    assert_eq!(
        (&one["state"], &one["accepted_risk"], &one["returned_risk"]),
        (&json!("open"), &risk, &json!(null))
    );
}
