//! The Machines that do not have the vulnerability any more, beside the ones that have it.

use super::*;

/// Machine 1 is Closed, 2 Confirmed, and 9 Fixed while it does not report.
pub fn all_ended() -> Known {
    let states = [
        (1, FindingState::Closed),
        (2, FindingState::Confirmed),
        (9, FindingState::Fixed),
    ];
    let findings = states.map(|(id, state)| in_state(state, found(id, EARLY, &OPENSSL, ALL)));
    let wait = Wait {
        reporting_since: Some(LATE.to_owned()),
        stopped_by: Some("not_reporting".to_owned()),
    };
    Known {
        waits: HashMap::from([(Uuid::from_u128(9), wait)]),
        ..known(findings.into(), &[])
    }
}

fn in_state(state: FindingState, found: Found) -> Found {
    Found { state, ..found }
}

#[test]
fn an_open_machine_comes_before_each_one_that_ended() {
    let mut machines = [
        machine(1, "a"),
        machine(2, "b"),
        machine(9, "c"),
        machine(4, "z"),
    ];
    machines[0].is_removed = true;
    let mut known = all_ended();
    known.findings.push(found(4, LATE, &OPENSSL, ALL));
    let answer = shown(&machines, &known);
    let rows = answer["machines"].as_array().unwrap();
    let states: Vec<_> = rows.iter().map(|one| &one["state"]).collect();
    assert_eq!(states, ["open", "fixed", "confirmed", "closed"]);
    let fixed = &rows[1];
    let confirmation = json!({"waits_since": LATE, "stopped_by": "not_reporting"});
    assert_eq!(fixed["confirmation"], confirmation);
    assert_eq!(
        (&fixed["fix"], &fixed["offered_versions"]),
        (&json!(null), &json!([]))
    );
    assert_eq!(rows[2]["confirmation"], json!(null));
    let removed: Vec<_> = rows.iter().map(|one| &one["is_removed"]).collect();
    assert_eq!(removed, [false, false, false, true]);
}

#[test]
fn one_open_source_package_makes_the_machine_open() {
    let machines = [machine(1, "web-01")];
    let row = |all: Vec<Found>| shown(&machines, &known(all, &[]))["machines"][0].clone();
    let fixed = |since| in_state(FindingState::Fixed, found(1, since, &OPENSSL, INSTALLED));
    let open = found(1, LATE, &[["linux-image-1", "6.8-1"]], NO_FIX);
    let both = row(vec![fixed(EARLY), open]);
    assert_eq!(
        (&both["state"], &both["since"]),
        (&json!("open"), &json!(LATE))
    );
    assert_eq!(both["installed"].as_array().unwrap().len(), 1);
    // The Machine is fixed since the last one of them.
    let both = row(vec![fixed(EARLY), fixed(LATE)]);
    assert_eq!(
        (&both["state"], &both["since"]),
        (&json!("fixed"), &json!(LATE))
    );
}

#[test]
fn a_closed_machine_says_why_and_a_fixed_one_why_nothing_confirms_it() {
    let machines = [machine(1, "web-01")];
    let row = |known: &Known| shown(&machines, known)["machines"][0].clone();
    // Its end closed the Finding of the first source package later, so this is the reason of the Machine.
    let closed = |since, list| in_state(FindingState::Closed, found(1, since, &OPENSSL, list));
    for (by_data, by_removal, expected) in
        [(LATE, EARLY, "new_data"), (EARLY, LATE, "machine_removed")]
    {
        let all = vec![closed(by_data, SECOND), closed(by_removal, ALL)];
        let mut known = known(all, &[]);
        known.entries.get_mut(&SECOND).unwrap().is_closed_by_data = true;
        assert_eq!(row(&known)["closed_by"], expected);
    }
    let fixed = in_state(FindingState::Fixed, found(1, LATE, &OPENSSL, ALL));
    let mut known = known(vec![fixed], &[]);
    known.entries.get_mut(&ALL).unwrap().lacks_answer = true;
    known.waits = HashMap::from([(Uuid::from_u128(1), Wait::default())]);
    let one = row(&known);
    assert_eq!(one["confirmation"]["stopped_by"], "not_assessed");
    assert_eq!(one["closed_by"], json!(null));
}

/// Only the oldest one says if the vulnerability came back to the Machine.
#[test]
fn a_machine_that_always_had_it_did_not_get_it_back() {
    let machines = [machine(1, "web-01")];
    for (since, expected) in [(EARLY, true), (LATE, false)] {
        let other = if since == EARLY { LATE } else { EARLY };
        let all = vec![
            found(1, since, &OPENSSL, SECOND),
            found(1, other, &OPENSSL, ALL),
        ];
        let mut known = known(all, &[]);
        known.entries.get_mut(&SECOND).unwrap().came_back = true;
        let answer = shown(&machines, &known);
        assert_eq!(answer["machines"][0]["came_back"], expected, "{since}");
    }
}
