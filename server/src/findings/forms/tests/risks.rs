//! The page of a Machine when somebody accepted the risk of some Findings.

use super::*;

pub const ACCEPTED: Wanted = Wanted {
    states: NOW,
    which: Which::Accepted,
};

/// Of `openssl` one Finding, and each one of `vim`.
pub fn accepted() -> accepted::OfMachine {
    let risk = |reason: &str| AcceptedRisk {
        person: "local_account".to_owned(),
        reason: reason.to_owned(),
        until: "2027-01-31".to_owned(),
    };
    let of = |id: &str, reason: &str| BTreeMap::from([(id.to_owned(), risk(reason))]);
    BTreeMap::from([
        ("openssl".to_owned(), of("CVE-2024-0003", "Payment freeze")),
        ("vim".to_owned(), of("CVE-2024-0000", "Nobody uses it")),
    ])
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
        (&one["state"], &one["accepted_risk"]),
        (&json!("open"), &risk)
    );
}
