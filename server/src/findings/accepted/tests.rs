//! Which Machines are accepted as a whole, and when an acceptance ends with its Finding.

use super::super::evaluate::tests::planted::{Machine, OPENSSL, assessed};
use super::super::fix::Fix;
use super::super::overview::tests::{KERNEL, LINUX, entry, in_state, pair};
use super::super::state::FindingState;
use super::*;
use crate::vulndata::Severity;

fn risk(until: &str) -> AcceptedRisk {
    AcceptedRisk {
        person: "local_account".to_owned(),
        reason: "Payment freeze".to_owned(),
        until: until.to_owned(),
    }
}

fn accepted(decisions: &[(usize, &[usize])]) -> Option<Arc<OfSource>> {
    let decisions = decisions.iter();
    let own = decisions.map(|(place, machines)| (*place, machines.iter().copied().collect()));
    Some(Arc::new(HashMap::from([(7, own.collect())])))
}

#[test]
fn a_machine_is_accepted_only_with_each_source_package() {
    let of = |source, machines: &[usize], accepted| Pair {
        accepted,
        ..pair(source, machines, &[entry(7, Severity::High, Fix::Held)])
    };
    let fixed = in_state(FindingState::Fixed, of(5, &[1, 4], None));
    let pairs = [
        of(
            LINUX,
            &[0, 1, 2, 3],
            accepted(&[(0, &[3]), (1, &[0, 1, 2, 9])]),
        ),
        // Machine 2 has it here too, and nobody accepted that.
        of(KERNEL, &[1, 2, 3], accepted(&[(0, &[1]), (2, &[3])])),
        fixed,
    ];
    let expected = BTreeMap::from([(0, 1), (1, 0), (3, 0)]);
    assert_eq!(whole_machines(&pairs, 7), expected);
    assert_eq!(whole_machines(&pairs, 8), BTreeMap::new());
}

#[test]
fn a_decision_has_one_place_for_all_its_source_packages() {
    let (first, second) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let web = Uuid::from_u128(10);
    let row = |vulnerability: &str, source: &str, acceptance, machine| Row {
        vulnerability: vulnerability.to_owned(),
        source: source.to_owned(),
        risk: risk(if acceptance == first {
            "2027-01-31"
        } else {
            "2027-02-28"
        }),
        acceptance,
        machines: vec![machine],
    };
    let sources = ["kernel", "linux"].map(str::to_owned);
    let sources: BTreeMap<_, _> = sources.iter().zip(0..).collect();
    let ids = ["CVE-1", "CVE-2"].map(Arc::from);
    let places = HashMap::from([(web, 3)]);
    let rows = vec![
        row("CVE-2", "kernel", first, web),
        row("CVE-2", "linux", first, web),
        // Nobody has this package or this ID any more.
        row("CVE-2", "bash", second, web),
        row("CVE-9", "linux", second, web),
        row("CVE-1", "linux", second, Uuid::from_u128(11)),
    ];
    let (risks, of_sources) = by_source(rows, &sources, &ids, &places);
    assert_eq!(risks, [risk("2027-01-31"), risk("2027-02-28")]);
    let web: MachineSet = [3].into_iter().collect();
    assert_eq!(of_sources[&KERNEL][&1], [(0, web.clone())]);
    assert_eq!(of_sources[&LINUX][&1], [(0, web)]);
    assert_eq!(of_sources[&LINUX][&0], [(1, MachineSet::default())]);
    let nothing = by_source(Vec::new(), &sources, &ids, &places);
    assert!(nothing.0.is_empty() && nothing.1.is_empty());
}

#[test]
fn only_an_open_finding_keeps_its_acceptance() {
    let open = Machine::default()
        .with(OPENSSL, assessed(&["CVE-1"]))
        .before();
    assert!(is_there(&open, "openssl", "CVE-1"));
    assert!(!is_there(&open, "openssl", "CVE-2"));
    assert!(!is_there(&open, "linux", "CVE-1"));
    let closed = super::super::closing::closed(&open, "2026-12-23T00:00:00.000000Z");
    assert!(!is_there(&closed, "openssl", "CVE-1"));
    // New data closed it, and the report of the same evaluation opened it again.
    let stays = |steps: &[&Findings]| stays(steps, "openssl", "CVE-1");
    assert!(stays(&[&open]) && stays(&[&open, &open]));
    assert!(!stays(&[&closed, &open]) && !stays(&[&open, &closed]));
}
