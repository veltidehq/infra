//! The Findings of a Machine as the page shows them: the groups, one row for a package with many of them, and the pages.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::Error;
use super::accepted::{self, AcceptedRisk, Which};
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
    /// `None` also for one that ended.
    pub accepted: Option<&'a AcceptedRisk>,
}

/// Which Findings of a Machine a page shows.
#[derive(Clone, Copy)]
pub struct Wanted {
    pub states: &'static [FindingState],
    pub which: Which,
}

impl Wanted {
    pub const fn all(states: &'static [FindingState]) -> Self {
        let which = Which::All;
        Self { states, which }
    }

    fn takes(self, one: &Shown) -> bool {
        let is_accepted = one.accepted.is_some();
        self.states.contains(&one.finding.state)
            && match self.which {
                Which::All => true,
                Which::NotAccepted => !is_accepted,
                Which::Accepted => is_accepted,
            }
    }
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
    /// The Findings that a page wants: the highest severity first, and then the IDs. `accepted` has the risks of all sources.
    pub fn shown<'a>(
        &'a self,
        source: &str,
        accepted: &'a accepted::OfMachine,
        wanted: Wanted,
    ) -> Vec<Shown<'a>> {
        let accepted = accepted.get(source);
        let shown = self.findings.iter().map(|(id, finding)| Shown {
            id,
            finding,
            of_source: self,
            accepted: accepted
                .and_then(|all| all.get(id))
                .filter(|_| !finding.state.has_ended()),
        });
        let mut shown: Vec<_> = shown.filter(|one| wanted.takes(one)).collect();
        shown.sort_by_key(|one| Reverse(one.finding.severity));
        shown
    }
}

/// Each group that has a Finding that the page wants.
pub fn groups<'a>(
    findings: &'a Findings,
    accepted: &'a accepted::OfMachine,
    wanted: Wanted,
) -> Vec<OfGroup<'a>> {
    let mut groups: BTreeMap<Group, BTreeMap<&str, Vec<Shown>>> = BTreeMap::new();
    for (source, of_source) in findings {
        for one in of_source.shown(source, accepted, wanted) {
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
mod tests;
