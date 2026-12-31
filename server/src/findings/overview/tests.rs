//! Which Findings count, what one row says about several Machines and packages, and the numbers of each Machine.

use super::*;
use crate::findings::short_lists::Short;

pub const LINUX: u32 = 1;
pub const KERNEL: u32 = 0;

/// An entry with the number of its vulnerability.
pub fn entry(vulnerability: u32, severity: Severity, fix: Fix) -> Short {
    Short {
        vulnerability,
        severity,
        fix,
        is_exploited: false,
        score: None,
    }
}

pub fn pair(source: u32, machines: &[usize], list: &[Short]) -> Pair {
    Pair {
        source,
        list_id: 0,
        list: list.into(),
        state: list
            .first()
            .map_or(FindingState::Open, |one| one.fix.state()),
        is_found: true,
        machines: machines.iter().copied().collect(),
        accepted: None,
    }
}

pub fn in_state(state: FindingState, pair: Pair) -> Pair {
    Pair { state, ..pair }
}

fn fixes(numbers: &[(Fix, usize)]) -> Fixes {
    let mut fixes = Fixes::default();
    for (fix, number) in numbers {
        fixes.add(*fix, *number);
    }
    fixes
}

/// High on two Machines, and Medium on two other ones.
fn two_severities() -> Vec<Pair> {
    vec![
        pair(LINUX, &[0, 1], &[entry(7, Severity::High, Fix::Available)]),
        pair(LINUX, &[2, 3], &[entry(7, Severity::Medium, Fix::Held)]),
    ]
}

#[test]
fn a_row_has_the_highest_severity_of_the_machines_that_fit() {
    let pairs = two_severities();
    let all = overview(&pairs, &Choice::default()).vulnerabilities;
    let [one] = &all[..] else {
        panic!("not one row: {all:?}");
    };
    assert_eq!((one.severity, one.machine_count), (Severity::High, 4));
    assert_eq!(one.fixes, fixes(&[(Fix::Available, 2), (Fix::Held, 2)]));

    let on_debian = Choice {
        machines: Some([2].into_iter().collect()),
        ..Choice::default()
    };
    let medium = Choice {
        severity: Some(Severity::Medium),
        ..Choice::default()
    };
    for (choice, number) in [(on_debian, 1), (medium, 2)] {
        let all = overview(&pairs, &choice).vulnerabilities;
        assert_eq!(all.len(), 1);
        assert_eq!(
            (all[0].group(), all[0].machine_count),
            (Group::Medium, number)
        );
        assert_eq!(all[0].fixes, fixes(&[(Fix::Held, number)]));
    }
    let low = Choice {
        severity: Some(Severity::Low),
        ..Choice::default()
    };
    assert!(overview(&pairs, &low).vulnerabilities.is_empty());
}

#[test]
fn a_machine_with_two_packages_counts_one_time_with_its_worst_word() {
    let aws = 2;
    let pairs = [
        pair(LINUX, &[0, 1], &[entry(7, Severity::High, Fix::Available)]),
        pair(aws, &[0], &[entry(7, Severity::High, Fix::NotReleased)]),
    ];
    let overview = overview(&pairs, &Choice::default());
    let one = &overview.vulnerabilities[0];
    assert_eq!((one.machine_count, one.finding_count), (2, 3));
    assert_eq!(one.sources, [LINUX, aws]);
    let expected = fixes(&[(Fix::NotReleased, 1), (Fix::Available, 1)]);
    assert_eq!(one.fixes, expected);
    assert_eq!(
        one.fixes.most_frequent(),
        Fix::Available,
        "the first of a tie"
    );
}

#[test]
fn a_vulnerability_is_below_the_package_on_the_most_machines() {
    let high = |fix| [entry(7, Severity::High, fix)];
    let first = |linux: &[usize], kernel: &[usize]| {
        // Two lists of one package count together.
        let (one, others) = linux.split_at(1);
        let pairs = [
            pair(LINUX, one, &high(Fix::Held)),
            pair(KERNEL, kernel, &high(Fix::Available)),
            pair(LINUX, others, &high(Fix::Available)),
        ];
        overview(&pairs, &Choice::default()).vulnerabilities[0]
            .sources
            .clone()
    };
    assert_eq!(first(&[0, 1, 2], &[3, 4]), [LINUX, KERNEL]);
    assert_eq!(first(&[0, 1], &[3, 4]), [KERNEL, LINUX], "the name decides");
}

#[test]
fn a_search_fits_a_package_or_an_id() {
    let list = [
        entry(0, Severity::High, Fix::Held),
        entry(1, Severity::High, Fix::Held),
    ];
    let mut pairs = vec![pair(LINUX, &[0], &list), pair(KERNEL, &[1], &list)];
    pairs[0].is_found = false;
    pairs[1].is_found = false;
    let ids = |pairs: &[Pair], fits: &[bool]| {
        let choice = Choice {
            fits: fits.to_vec(),
            ..Choice::default()
        };
        let all = overview(pairs, &choice).vulnerabilities;
        let all = all.iter().map(|one| (one.id, one.machine_count));
        all.collect::<Vec<_>>()
    };
    assert_eq!(ids(&pairs, &[false, false]), []);
    assert_eq!(ids(&pairs, &[false, true]), [(1, 2)]);
    pairs[0].is_found = true;
    assert_eq!(ids(&pairs, &[false, true]), [(0, 1), (1, 2)]);
}

#[test]
fn a_vulnerability_needs_attention_when_it_is_critical_or_exploited() {
    let mut exploited = entry(1, Severity::Low, Fix::Refused);
    exploited.is_exploited = true;
    let pairs = [
        pair(
            LINUX,
            &[0],
            &[entry(0, Severity::Critical, Fix::Held), exploited],
        ),
        pair(LINUX, &[1], &[entry(0, Severity::High, Fix::Held)]),
        pair(KERNEL, &[1], &[entry(2, Severity::High, Fix::Held)]),
    ];
    let all = overview(&pairs, &Choice::default());
    let attention: Vec<_> = all
        .vulnerabilities
        .iter()
        .map(Vulnerability::needs_attention)
        .collect();
    assert_eq!(attention, [true, true, false]);

    // The Machine counts its own Findings, each with its own word.
    let numbers = |attention, findings| Numbers {
        attention,
        findings,
    };
    let of_all = all.of_machines(3, |_| true);
    assert_eq!(of_all, [numbers(2, 2), numbers(0, 2), numbers(0, 0)]);
    let of_some = all.of_machines(3, Vulnerability::needs_attention);
    assert_eq!(of_some, [numbers(2, 2), numbers(0, 1), numbers(0, 0)]);

    let not_exploited = Choice {
        is_exploited: Some(false),
        ..Choice::default()
    };
    let ids = overview(&pairs, &not_exploited).vulnerabilities;
    assert_eq!(ids.iter().map(|one| one.id).collect::<Vec<_>>(), [0, 2]);
}

#[test]
fn the_highest_score_counts() {
    let list = |score: Option<f64>| {
        let mut one = entry(0, Severity::High, Fix::Held);
        one.score = score.map(Score::from);
        [one]
    };
    let pairs = [
        pair(LINUX, &[0], &list(None)),
        pair(LINUX, &[1], &list(Some(9.8))),
        pair(LINUX, &[2], &list(Some(7.8))),
    ];
    let all = overview(&pairs, &Choice::default()).vulnerabilities;
    assert_eq!(all[0].score.map(f64::from), Some(9.8));
}

#[test]
fn an_ended_finding_needs_no_attention_and_has_no_fix() {
    let critical = [entry(7, Severity::Critical, Fix::Installed)];
    let fixed =
        |machines: &[usize]| in_state(FindingState::Fixed, pair(LINUX, machines, &critical));
    let pairs = [fixed(&[0, 1]), pair(KERNEL, &[1], &critical)];
    let of = |states: &'static [FindingState]| {
        let choice = Choice {
            states: Some(states),
            ..Choice::default()
        };
        overview(&pairs, &choice)
    };
    let ended = of(&[FindingState::Fixed]);
    let one = &ended.vulnerabilities[0];
    assert_eq!((one.machine_count, one.has_ended), (2, true));
    assert!(!one.needs_attention());
    assert_eq!(one.fixes, Fixes::default());
    let numbers = ended.of_machines(2, |_| true);
    assert!(
        numbers
            .iter()
            .all(|one| (one.attention, one.findings) == (0, 1))
    );
    let now = of(crate::findings::state::NOW);
    let one = &now.vulnerabilities[0];
    assert_eq!((one.machine_count, one.needs_attention()), (1, true));
}
