//! Which day and which cause a row shows, and for how many Machines.

use super::super::fix::Fix;
use super::super::overview::tests::{KERNEL, LINUX, entry, in_state, pair};
use super::super::state::FindingState;
use super::*;
use crate::vulndata::Severity;

fn risk(since: &str, cause: Cause) -> ReturnedRisk {
    ReturnedRisk {
        since: since.to_owned(),
        cause,
    }
}

fn returned(source: u32, since: &str, cause: Cause, machines: &[usize]) -> Returned {
    Returned {
        source,
        risk: risk(since, cause),
        machines: machines.iter().copied().collect(),
    }
}

const EARLY: &str = "2027-01-30";
const LATE: &str = "2027-01-31";

#[test]
fn the_newest_day_and_then_the_first_cause_count() {
    let all = [
        returned(LINUX, EARLY, Cause::Exploited, &[0]),
        returned(LINUX, LATE, Cause::Time, &[1, 2]),
        returned(LINUX, LATE, Cause::Severity, &[3]),
        returned(KERNEL, LATE, Cause::Severity, &[3, 4, 9]),
    ];
    let set = |machines: &[usize]| -> MachineSet { machines.iter().copied().collect() };
    let newest = |linux: &[usize], kernel: &[usize]| {
        let parts = [(LINUX, set(linux)), (KERNEL, set(kernel))];
        let parts = parts.iter().map(|(source, machines)| (*source, machines));
        newest(&all, parts).map(|(risk, count)| (risk.clone(), count))
    };
    // A Machine with two source packages counts one time, and the one with the place 9 is not in this list.
    let worst = (risk(LATE, Cause::Severity), 2);
    assert_eq!(newest(&[0, 1, 2, 3], &[3, 4]), Some(worst));
    let by_time = (risk(LATE, Cause::Time), 2);
    assert_eq!(newest(&[0, 1, 2], &[]), Some(by_time));
    assert_eq!(newest(&[0], &[]), Some((risk(EARLY, Cause::Exploited), 1)));
    assert_eq!(newest(&[8], &[0, 1]), None);
}

#[test]
fn a_machine_has_the_newest_one_of_its_source_packages() {
    let of =
        |source, machines: &[usize]| pair(source, machines, &[entry(7, Severity::High, Fix::Held)]);
    let pairs = [
        of(LINUX, &[0, 1]),
        of(KERNEL, &[1]),
        in_state(FindingState::Fixed, of(KERNEL, &[2])),
    ];
    let all = [
        returned(KERNEL, LATE, Cause::Person, &[1, 2]),
        returned(LINUX, EARLY, Cause::Time, &[0, 1]),
    ];
    let found = of_machines(&all, &pairs, 7);
    let (early, late) = (risk(EARLY, Cause::Time), risk(LATE, Cause::Person));
    assert_eq!(found, BTreeMap::from([(0, &early), (1, &late)]));
    assert!(of_machines(&all, &pairs, 8).is_empty());
}

#[test]
fn each_row_gets_its_numbers() {
    let web = Uuid::from_u128(10);
    let row = |vulnerability: &str, source: &str| Row {
        vulnerability: vulnerability.to_owned(),
        source: source.to_owned(),
        risk: risk(EARLY, Cause::Time),
        machines: vec![web, Uuid::from_u128(11)],
    };
    let sources = ["kernel", "linux"].map(str::to_owned);
    let sources: BTreeMap<_, _> = sources.iter().zip(0..).collect();
    let ids = ["CVE-1", "CVE-2"].map(Arc::from);
    let places = HashMap::from([(web, 3)]);
    let rows = vec![
        row("CVE-2", "linux"),
        // Nobody has this package or this ID any more.
        row("CVE-2", "bash"),
        row("CVE-9", "linux"),
    ];
    let all = by_number(rows, &sources, &ids, &places);
    assert_eq!(all.len(), 1);
    let [one] = &all[&1][..] else {
        panic!("not one row");
    };
    assert_eq!((one.source, &one.risk), (LINUX, &risk(EARLY, Cause::Time)));
    assert_eq!(one.machines.places().collect::<Vec<_>>(), [3]);
}

#[test]
fn each_cause_has_one_word_for_the_database_and_the_answer() {
    for cause in Cause::ALL {
        assert_eq!(serde_json::json!(cause), cause.word());
        let read = read(EARLY.to_owned(), cause.word()).unwrap();
        assert_eq!(read, risk(EARLY, cause));
    }
    assert!(read(EARLY.to_owned(), "unknown").is_err());
}
