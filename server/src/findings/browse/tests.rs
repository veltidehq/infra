//! The groups, the order, the row for many vulnerabilities of a package, and the pages.

use super::super::fix::Fix;
use super::super::overview::tests::{KERNEL, LINUX, entry, pair};
use super::super::overview::{Choice, Pair, overview};
use super::*;

const BASH: u32 = 5;

/// `CVE-100` for the number 0, so that the order of the numbers is the one of the texts.
fn ids(number: usize) -> Vec<Arc<str>> {
    (0..number)
        .map(|one| format!("CVE-{}", 100 + one).into())
        .collect()
}

fn all_of(pairs: &[Pair]) -> Vec<Vulnerability> {
    overview(pairs, &Choice::default()).vulnerabilities
}

/// `number` vulnerabilities of a package from this one on.
fn some(source: u32, first: u32, number: u32, severity: Severity) -> Pair {
    let list = (first..first + number).map(|id| entry(id, severity, Fix::Available));
    pair(source, &[0], &list.collect::<Vec<_>>())
}

/// Each group as `group count more: rows`.
fn short(groups: &[OfGroup]) -> Vec<String> {
    let row = |row: &Row| match row {
        Row::One(one) => format!("{}", one.id),
        Row::Many { source, count, .. } => format!("{source}x{count}"),
    };
    let group = |one: &OfGroup| {
        let rows: Vec<_> = one.rows.iter().map(row).collect();
        format!(
            "{:?} {} {}: {}",
            one.group,
            one.count,
            one.more,
            rows.join(" ")
        )
    };
    groups.iter().map(group).collect()
}

fn first_page(pairs: &[Pair], filter: &Filter) -> Vec<String> {
    let all = all_of(pairs);
    short(&page(&chosen(&all, filter, None), &ids(200), false, 1).1)
}

#[test]
fn a_higher_severity_and_then_more_machines_are_first() {
    use Severity::{Critical, High, Low, Medium, Negligible, Unknown};
    let exploited = |id, severity| {
        let mut one = entry(id, severity, Fix::Held);
        one.is_exploited = true;
        one
    };
    let own = |id, severity| entry(id, severity, Fix::Held);
    let pairs = [
        pair(
            LINUX,
            &[0],
            &[
                own(0, Unknown),
                own(1, Negligible),
                own(2, Low),
                own(3, Medium),
                own(4, High),
                own(9, High),
                own(5, Critical),
                exploited(6, Low),
            ],
        ),
        pair(BASH, &[1, 2], &[own(7, High), exploited(8, Critical)]),
        pair(KERNEL, &[3], &[own(10, High)]),
    ];
    let expected = [
        "Exploited 2 0: 8 6",
        "Critical 1 0: 5",
        // More Machines, then the name of the package, then the ID.
        "High 4 0: 7 10 4 9",
        "Medium 1 0: 3",
        "Low 1 0: 2",
        "Negligible 1 0: 1",
        "Unknown 1 0: 0",
    ];
    assert_eq!(first_page(&pairs, &Filter::default()), expected);
    let counts = Counts {
        vulnerabilities: 11,
        findings: 13,
        machines: 4,
        need_attention: 3,
    };
    let all = all_of(&pairs);
    assert_eq!(Counts::of(&all.iter().collect::<Vec<_>>()), counts);

    let needs_attention = Filter {
        state: ListState::NeedsAttention,
        ..Filter::default()
    };
    assert_eq!(first_page(&pairs, &needs_attention), expected[..2]);
    let group = Filter {
        group: Some(Group::Low),
        ..Filter::default()
    };
    assert_eq!(first_page(&pairs, &group), expected[4..5]);
}

#[test]
fn more_than_10_vulnerabilities_of_a_package_are_one_row() {
    let ten = [some(LINUX, 0, 10, Severity::Medium)];
    let expected = ["Medium 10 0: 0 1 2 3 4 5 6 7 8 9"];
    assert_eq!(first_page(&ten, &Filter::default()), expected);

    let held = |id| entry(id, Severity::Medium, Fix::Held);
    let pairs = [
        some(LINUX, 0, 9, Severity::Medium),
        pair(LINUX, &[1, 2], &[held(9), held(10), held(0)]),
        some(BASH, 11, 2, Severity::Medium),
        // Another group, so it is not in the row.
        some(LINUX, 13, 1, Severity::High),
    ];
    let expected = ["High 1 0: 13", "Medium 13 0: 1x11 11 12"];
    assert_eq!(first_page(&pairs, &Filter::default()), expected);
    let all = all_of(&pairs);
    let everything = chosen(&all, &Filter::default(), None);
    let (_, groups) = page(&everything, &ids(20), false, 1);
    let Row::Many {
        machine_count,
        fixes,
        ..
    } = &groups[1].rows[0]
    else {
        panic!("not one row");
    };
    let mut expected = Fixes::default();
    expected.add(Fix::Available, 8);
    expected.add(Fix::Held, 3);
    assert_eq!((*machine_count, *fixes), (3, expected));

    // The open package has each one as its own row.
    let filter = Filter {
        group: Some(Group::Medium),
        source_package: Some("linux".to_owned()),
        ..Filter::default()
    };
    let of_linux = chosen(&all, &filter, Some(LINUX));
    let (place, groups) = page(&of_linux, &ids(20), true, 1);
    assert_eq!(place.row_count, 11);
    assert_eq!(short(&groups), ["Medium 11 0: 0 9 10 1 2 3 4 5 6 7 8"]);
}

#[test]
fn a_page_has_25_rows_and_says_what_is_left_of_its_group() {
    // 26 rows of High from three packages, with a row for 11 as the last one of High.
    let pairs = [
        some(KERNEL, 0, 10, Severity::High),
        some(LINUX, 10, 10, Severity::High),
        some(2, 20, 5, Severity::High),
        some(BASH, 30, 11, Severity::High),
        some(BASH, 50, 1, Severity::Low),
    ];
    let all = all_of(&pairs);
    let everything = chosen(&all, &Filter::default(), None);
    let ids = ids(60);
    let read = |asked| {
        let (place, groups) = page(&everything, &ids, false, asked);
        let rows: usize = groups.iter().map(|one| one.rows.len()).sum();
        let shown: Vec<_> = groups
            .iter()
            .map(|one| (one.group, one.count, one.more))
            .collect();
        (place, rows, shown)
    };
    let (place, rows, shown) = read(1);
    let expected = Place {
        page: 1,
        page_count: 2,
        row_count: 27,
        first_row: 1,
    };
    assert_eq!((place, rows), (expected, 25));
    assert_eq!(shown, [(Group::High, 36, 11)]);
    let last = read(2);
    let expected = Place {
        page: 2,
        first_row: 26,
        ..expected
    };
    assert_eq!((last.0, last.1), (expected, 2));
    assert_eq!(last.2, [(Group::High, 36, 0), (Group::Low, 1, 0)]);
    assert_eq!(read(99), last);

    let (place, groups) = page(&[], &ids, false, 3);
    let expected = Place {
        page: 1,
        page_count: 1,
        row_count: 0,
        first_row: 0,
    };
    assert_eq!((place, groups.len()), (expected, 0));
}
