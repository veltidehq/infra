//! The lists and the detail when Machines have different states, also after their end.

use super::*;

/// `CVE-2024-0` is Open on Machine 0, Fixed on 1 and 2, and Closed on the last one, which somebody removed.
pub fn with_ended() -> Moment {
    let high = |fix| [entry(0, Severity::High, fix)];
    let ended =
        |state, machines: &[usize]| in_state(state, pair(LINUX, machines, &high(Fix::Installed)));
    let mut moment = Moment {
        pairs: vec![
            pair(LINUX, &[0], &high(Fix::Available)),
            // Machine 0 has it in two source packages, and one of them is fixed.
            in_state(
                FindingState::Fixed,
                pair(KERNEL, &[0], &high(Fix::Installed)),
            ),
            ended(FindingState::Fixed, &[1, 2]),
            ended(FindingState::Closed, &[4]),
        ],
        ..moment()
    };
    moment.machines[4].is_removed = true;
    moment
}

#[test]
fn each_state_has_a_list_of_its_own() {
    let moment = with_ended();
    for (state, machines, names) in [
        (ListState::MainList, 1, vec!["web-0"]),
        (ListState::Fixed, 3, vec!["web-0", "web-1", "web-2"]),
        (ListState::Confirmed, 0, vec![]),
        (ListState::Closed, 1, vec!["web-4"]),
    ] {
        let filter = with_state(state);
        let answer = read(moment.by_vulnerability(&filter));
        assert_eq!(answer["counts"]["machines"], machines, "{state:?}");
        assert_eq!(answer["counts"]["need_attention"], 0, "{state:?}");
        // The removed one counts nowhere else.
        assert_eq!(answer["machines"]["all"], 4, "{state:?}");
        let rows = read(moment.by_machine(&filter));
        let rows = rows["rows"].as_array().unwrap();
        let shown: Vec<_> = rows
            .iter()
            .map(|one| one["name"].as_str().unwrap())
            .collect();
        assert_eq!(shown, names, "{state:?}");
        let is_removed = |one: &Value| one["is_removed"] == (state == ListState::Closed);
        assert!(rows.iter().all(is_removed), "{state:?}");
    }
}

#[test]
fn the_detail_counts_each_machine_in_its_first_state() {
    let detail = read(with_ended().vulnerability("CVE-2024-0"));
    let states = json!({"open": 1, "restart_needed": 0, "fixed": 2, "confirmed": 0, "closed": 1});
    assert_eq!(
        (&detail["states"], &detail["machine_count"]),
        (&states, &json!(1))
    );
    // Without an open one, it is still there with its last severity.
    let mut moment = with_ended();
    moment.pairs.remove(0);
    let detail = read(moment.vulnerability("CVE-2024-0"));
    assert_eq!(
        (&detail["severity"], &detail["machine_count"]),
        (&json!("high"), &json!(0))
    );
    assert_eq!(detail["states"]["fixed"], 3);
    let vendors = detail["vendors"].as_array().unwrap();
    assert_eq!(vendors.len(), 3);
    assert!(vendors.iter().all(|one| one["machine_count"] == 0));
}
