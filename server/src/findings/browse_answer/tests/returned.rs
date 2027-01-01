//! The rows and the detail when the acceptance of some Findings ended.

use super::super::super::returned::{Cause, Returned, ReturnedRisk};
use super::*;

/// Besides the accepted ones, `CVE-2024-0` is back in `linux` on Machine 4, and in `kernel` on the Machines 2 and 3.
pub fn with_returned() -> Moment {
    let returned = |source, since: &str, cause, machines: &[usize]| Returned {
        source,
        risk: ReturnedRisk {
            since: since.to_owned(),
            cause,
        },
        machines: machines.iter().copied().collect(),
    };
    let mut moment = with_accepted();
    let of_first = vec![
        returned(LINUX, "2027-01-30", Cause::Exploited, &[4]),
        returned(KERNEL, "2027-01-31", Cause::Person, &[2, 3]),
    ];
    moment.returned = HashMap::from([(0, of_first)]);
    moment
}

/// The day, the cause and the number of the first row of `CVE-2024-0`.
fn shown(answer: &Value) -> [Value; 2] {
    let groups = answer["groups"].as_array().unwrap().iter();
    let mut rows = groups.flat_map(|one| one["rows"].as_array().unwrap());
    let is_own = |one: &&Value| one["vulnerability"]["id"] == "CVE-2024-0";
    let row = &rows.find(is_own).unwrap()["vulnerability"];
    ["returned_risk", "returned_machine_count"].map(|name| row[name].clone())
}

#[test]
fn a_row_counts_only_the_findings_of_its_list() {
    let moment = with_returned();
    let list = |filter: &Filter| shown(&read(moment.by_vulnerability(filter)));
    let newest = json!({"since": "2027-01-31", "cause": "person"});
    assert_eq!(list(&first()), [newest, json!(2)]);
    // Only Machine 4 has it as Medium without an accepted risk.
    let medium = Filter {
        severity: Some(Severity::Medium),
        source_package: Some("linux".to_owned()),
        ..first()
    };
    let older = json!({"since": "2027-01-30", "cause": "exploited"});
    assert_eq!(list(&medium), [older, json!(1)]);
    let accepted = list(&with_state(ListState::Accepted));
    assert_eq!(accepted, [json!(null), json!(0)]);
}

#[test]
fn the_detail_has_what_is_back_and_each_decision_that_counts() {
    let mut moment = with_returned();
    moment.decisions.truncate(2);
    moment.decisions[1].machines = [0, 3].into_iter().collect();
    let detail = read(moment.vulnerability("CVE-2024-0"));
    let newest = json!({"since": "2027-01-31", "cause": "person"});
    assert_eq!(
        (&detail["returned_risk"], &detail["returned_machine_count"]),
        (&newest, &json!(2))
    );
    let decision = |number, reason: &str, until: &str, machine_count: u64| {
        json!({"id": Uuid::from_u128(number), "person": "local_account", "reason": reason, "until": until,
            "machine_count": machine_count})
    };
    let expected = json!([
        decision(1, "Payment freeze", "2027-01-31", 1),
        decision(2, "Only inside", "2027-02-28", 2),
    ]);
    assert_eq!(detail["acceptances"], expected);
    // No decision about Machines that nobody knows.
    moment.decisions[0].machines = Default::default();
    let detail = read(moment.vulnerability("CVE-2024-0"));
    assert_eq!(detail["acceptances"].as_array().map(Vec::len), Some(1));
}
