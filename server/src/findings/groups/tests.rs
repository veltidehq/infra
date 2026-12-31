//! The groups of a Machine, their order, and the pages of one source package.

use super::super::fix::Fix;
use super::super::state::NOW;
use super::*;

fn finding(severity: Severity, is_exploited: bool) -> Finding {
    Finding {
        severity,
        score: None,
        is_exploited,
        fix: Fix::NotReleased,
        state: FindingState::Open,
        since: "2026-12-23T00:00:00.000000Z".to_owned(),
        came_back: false,
        is_closed_by_data: false,
        lacks_answer: false,
        places: Vec::new(),
    }
}

fn of_source(all: &[(&str, Severity, bool)]) -> OfSource {
    let findings = all.iter();
    OfSource {
        packages: Vec::new(),
        findings: findings
            .map(|&(id, severity, is_exploited)| (id.to_owned(), finding(severity, is_exploited)))
            .collect(),
    }
}

#[test]
fn an_exploited_finding_is_only_in_the_first_group() {
    use Severity::{Critical, High, Low, Negligible, Unknown};
    let findings = Findings::from([
        (
            "openssl".to_owned(),
            of_source(&[("CVE-1", Low, true), ("CVE-2", High, false)]),
        ),
        (
            "bash".to_owned(),
            of_source(&[("CVE-3", High, false), ("CVE-9", Unknown, false)]),
        ),
        (
            "nginx".to_owned(),
            of_source(&[("CVE-4", Critical, true), ("CVE-5", High, true)]),
        ),
        (
            "zlib".to_owned(),
            of_source(&[("CVE-6", Negligible, false)]),
        ),
    ]);
    let shown: Vec<_> = groups(&findings, &BTreeMap::new(), Wanted::all(NOW))
        .into_iter()
        .map(|one| {
            let packages = one.packages.iter().map(|(source, shown)| {
                let ids: Vec<_> = shown.iter().map(|one| one.id).collect();
                format!("{source} {}", ids.join(" "))
            });
            (one.group, packages.collect::<Vec<_>>().join(", "))
        })
        .collect();
    let expected = [
        // The package with the highest severity is first.
        (Group::Exploited, "nginx CVE-4 CVE-5, openssl CVE-1"),
        (Group::High, "bash CVE-3, openssl CVE-2"),
        (Group::Negligible, "zlib CVE-6"),
        (Group::Unknown, "bash CVE-9"),
    ];
    let expected = expected.map(|(group, packages)| (group, packages.to_owned()));
    assert_eq!(shown, expected);
}

#[test]
fn the_pages_have_each_finding_one_time_also_when_the_list_changes() {
    let ids: Vec<_> = (100..160).map(|number| format!("CVE-{number}")).collect();
    let all: Vec<_> = ids
        .iter()
        .enumerate()
        .map(|(place, id)| {
            let is_low = place % 2 == 0;
            (
                id.as_str(),
                if is_low {
                    Severity::Low
                } else {
                    Severity::High
                },
                true,
            )
        })
        .collect();
    let mut of_source = of_source(&all);
    let mut seen = Vec::new();
    let mut cursor: Option<Cursor> = None;
    for size in [25, 25, 9] {
        let nothing = BTreeMap::new();
        let shown = of_source.shown("", &nothing, Wanted::all(NOW));
        let (page, next) = page(shown, cursor.as_ref());
        assert_eq!(page.len(), size);
        let ids: Vec<_> = page.iter().map(|one| one.id.to_owned()).collect();
        assert_eq!(next.is_some(), size == 25);
        cursor = next.map(|next| Cursor::read(&next).unwrap());
        // The last one of the first page goes away, and also one that no page had yet.
        if seen.is_empty() {
            of_source.findings.remove(ids.last().unwrap());
            of_source.findings.remove("CVE-158");
        }
        seen.extend(ids);
    }
    assert_eq!(seen.len(), 59);
    let severities: Vec<_> = seen.iter().map(|id| id.as_bytes()[6] % 2).collect();
    assert!(
        severities.is_sorted_by(|one, next| one >= next),
        "High, and then Low"
    );
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 59);
}

#[test]
fn a_cursor_that_infra_did_not_make_is_refused() {
    assert!(Cursor::read("5.CVE-2024-1").is_ok());
    assert!(Cursor::read("0.ALAS2023-2023-181").is_ok());
    let wrong = [
        "", ".", "5", "5.", ".CVE-1", "6.CVE-1", "05.CVE-1", "+5.CVE-1", "a.CVE-1", "5.CVE 1",
        "5.\u{0}",
    ];
    for text in wrong {
        assert!(
            matches!(Cursor::read(text), Err(Error::InvalidRequest)),
            "{text}"
        );
    }
}
