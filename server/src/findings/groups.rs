//! The Findings of a Machine as the page shows them: the groups, one row for a package with many of them, and the pages.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::Error;
use super::finding::{Finding, Findings, OfSource};
use super::state::FindingState;
use crate::vulndata::{Severity, is_id};

/// A package with more Findings than this in one group is one row, which opens pages of them.
pub const MOST_ROWS: usize = 10;
pub const PAGE_SIZE: usize = 25;

/// In the order of the page.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    Exploited,
    Critical,
    High,
    Medium,
    Low,
    Negligible,
    Unknown,
}

/// A Finding with its ID and its source package.
#[derive(Clone, Copy)]
pub struct Shown<'a> {
    pub id: &'a str,
    pub finding: &'a Finding,
    pub of_source: &'a OfSource,
}

pub struct OfGroup<'a> {
    pub group: Group,
    /// Each source package with its Findings. The one with the highest severity is first, and then the names decide.
    pub packages: Vec<(&'a str, Vec<Shown<'a>>)>,
}

impl Group {
    /// An exploited vulnerability is only in the first group.
    pub fn of(finding: &Finding) -> Self {
        Self::with(finding.severity, finding.is_exploited)
    }

    pub fn with(severity: Severity, is_exploited: bool) -> Self {
        if is_exploited {
            return Self::Exploited;
        }
        match severity {
            Severity::Critical => Self::Critical,
            Severity::High => Self::High,
            Severity::Medium => Self::Medium,
            Severity::Low => Self::Low,
            Severity::Negligible => Self::Negligible,
            Severity::Unknown => Self::Unknown,
        }
    }
}

impl OfSource {
    /// The Findings with one of these states: the highest severity first, and then the IDs.
    pub fn shown(&self, states: &[FindingState]) -> Vec<Shown<'_>> {
        let own = self.findings.iter();
        let own = own.filter(|(_, one)| states.contains(&one.state));
        let shown = own.map(|(id, finding)| Shown {
            id,
            finding,
            of_source: self,
        });
        let mut shown: Vec<_> = shown.collect();
        shown.sort_by_key(|one| Reverse(one.finding.severity));
        shown
    }
}

/// Each group that has a Finding with one of these states.
pub fn groups<'a>(findings: &'a Findings, states: &[FindingState]) -> Vec<OfGroup<'a>> {
    let mut groups: BTreeMap<Group, BTreeMap<&str, Vec<Shown>>> = BTreeMap::new();
    for (source, of_source) in findings {
        for one in of_source.shown(states) {
            let packages = groups.entry(Group::of(one.finding)).or_default();
            packages.entry(source).or_default().push(one);
        }
    }
    let groups = groups.into_iter().map(|(group, packages)| {
        let mut packages: Vec<_> = packages.into_iter().collect();
        packages.sort_by_key(|(_, shown)| Reverse(shown.first().map(|one| one.finding.severity)));
        OfGroup { group, packages }
    });
    groups.collect()
}

/// The last Finding of the page before: the number of its severity, and its ID.
/// NOTE: no place in the list, so a list that changes between two pages breaks nothing.
pub struct Cursor {
    severity: u8,
    id: String,
}

const fn number_of(severity: Severity) -> u8 {
    severity as u8
}

impl Cursor {
    pub fn read(text: &str) -> Result<Self, Error> {
        let (severity, id) = text.split_once('.').ok_or(Error::InvalidRequest)?;
        let is_number = severity.len() == 1;
        let severity = severity.parse().map_err(|_| Error::InvalidRequest)?;
        let is_good = is_number && severity <= number_of(Severity::Critical) && is_id(id);
        let id = id.to_owned();
        is_good
            .then_some(Self { severity, id })
            .ok_or(Error::InvalidRequest)
    }
}

/// The next Findings after the cursor, and the cursor of the page after this one. `all` has the order of `shown`.
pub fn page<'a>(
    all: impl IntoIterator<Item = Shown<'a>>,
    cursor: Option<&Cursor>,
) -> (Vec<Shown<'a>>, Option<String>) {
    let is_after = |one: &Shown| {
        cursor.is_none_or(|last| {
            let place = (Reverse(number_of(one.finding.severity)), one.id);
            place > (Reverse(last.severity), last.id.as_str())
        })
    };
    let mut rest = all.into_iter().filter(is_after);
    let page: Vec<_> = rest.by_ref().take(PAGE_SIZE).collect();
    let last = page.last().filter(|_| rest.next().is_some());
    let next = last.map(|one| format!("{}.{}", number_of(one.finding.severity), one.id));
    (page, next)
}

#[cfg(test)]
mod tests {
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
                .map(|&(id, severity, is_exploited)| {
                    (id.to_owned(), finding(severity, is_exploited))
                })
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
        let shown: Vec<_> = groups(&findings, NOW)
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
            let (page, next) = page(of_source.shown(NOW), cursor.as_ref());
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
}
