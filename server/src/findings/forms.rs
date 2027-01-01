//! The forms of the answers, as the contract has them, and how the Findings and the updates get them.

use std::cmp::Reverse;
use std::collections::BTreeSet;

use serde::Serialize;

use super::accepted::{self, AcceptedRisk, Risk, Which};
use super::confirmation::Confirmation;
use super::finding::{Findings, Named};
use super::fix::Fix;
use super::groups::{Cursor, Group, MOST_ROWS, OfGroup, Shown, Wanted, groups, page};
use super::returned::ReturnedRisk;
use super::state::{FindingState, NOW};
use crate::inventory::Restart;
use crate::machines::Wait;
use crate::vulndata::Severity;

#[derive(Serialize)]
pub struct Finding<'a> {
    id: &'a str,
    severity: &'static str,
    score: Option<f64>,
    is_exploited: bool,
    /// `None` for a Finding that ended.
    fix: Option<Fix>,
    state: &'static str,
    since: &'a str,
    came_back: bool,
    /// `None` for each Finding that is not Fixed.
    confirmation: Option<Confirmation>,
    /// `None` for each Finding that is not Closed.
    closed_by: Option<&'static str>,
    packages: Vec<&'a Named>,
    removed_packages: BTreeSet<&'a Named>,
    /// `None` for a Finding that is open.
    restart: Option<Restart>,
    /// The ones that somebody knows.
    old_versions: BTreeSet<&'a str>,
    accepted_risk: Option<&'a AcceptedRisk>,
    returned_risk: Option<&'a ReturnedRisk>,
}

#[derive(Serialize)]
pub struct Groups<'a> {
    accepted_count: usize,
    fixed_count: usize,
    confirmed_count: usize,
    closed_count: usize,
    groups: Vec<ShownGroup<'a>>,
}

#[derive(Serialize)]
pub struct ShownGroup<'a> {
    group: Group,
    count: usize,
    packages: Vec<OfPackage<'a>>,
}

#[derive(Serialize)]
pub struct OfPackage<'a> {
    source_package: &'a str,
    count: usize,
    fixes: Fixes,
    packages: Vec<&'a Named>,
    /// `None` when there are more than `MOST_ROWS`.
    findings: Option<Vec<Finding<'a>>>,
}

/// How many Findings have each of the six words.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Fixes {
    installed: usize,
    available: usize,
    held: usize,
    not_in_sources: usize,
    not_released: usize,
    refused: usize,
}

#[derive(Serialize)]
pub struct FindingPage<'a> {
    findings: Vec<Finding<'a>>,
    next_cursor: Option<String>,
}

impl Fixes {
    fn of(shown: &[Shown]) -> Self {
        let mut fixes = Self::default();
        for one in shown.iter().filter(|one| !one.finding.state.has_ended()) {
            fixes.add(one.finding.fix, 1);
        }
        fixes
    }

    pub fn add(&mut self, fix: Fix, number: usize) {
        *match fix {
            Fix::Installed => &mut self.installed,
            Fix::Available => &mut self.available,
            Fix::Held => &mut self.held,
            Fix::NotInSources => &mut self.not_in_sources,
            Fix::NotReleased => &mut self.not_released,
            Fix::Refused => &mut self.refused,
        } += number;
    }

    /// The most frequent word. The first of the six decides a tie.
    pub fn most_frequent(&self) -> Fix {
        let all = [
            (self.installed, Fix::Installed),
            (self.available, Fix::Available),
            (self.held, Fix::Held),
            (self.not_in_sources, Fix::NotInSources),
            (self.not_released, Fix::NotReleased),
            (self.refused, Fix::Refused),
        ];
        let most = all
            .into_iter()
            .max_by_key(|(number, fix)| (*number, Reverse(*fix)));
        most.map_or(Fix::Available, |(_, fix)| fix)
    }
}

pub const fn word_of(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Negligible => "negligible",
        Severity::Unknown => "unknown",
    }
}

impl<'a> Finding<'a> {
    fn of(
        Shown {
            id,
            finding,
            of_source,
            risk,
        }: Shown<'a>,
        wait: &Wait,
    ) -> Self {
        let (accepted_risk, returned_risk) = match risk {
            Some(Risk::Accepted(one)) => (Some(one), None),
            Some(Risk::Returned(one)) => (None, Some(one)),
            None => (None, None),
        };
        // A package with two old versions in use is there two times.
        let packages: BTreeSet<_> = of_source.installed_of(finding).collect();
        Self {
            id,
            severity: word_of(finding.severity),
            score: finding.score,
            is_exploited: finding.is_exploited,
            fix: (!finding.state.has_ended()).then_some(finding.fix),
            state: finding.state.word(),
            since: &finding.since,
            came_back: finding.came_back,
            confirmation: Confirmation::of(finding, wait),
            closed_by: finding.state.closed_by(finding.is_closed_by_data),
            packages: packages.into_iter().collect(),
            removed_packages: of_source.removed_of(finding).collect(),
            restart: of_source.restart_of(finding),
            old_versions: of_source.old_versions_of(finding).collect(),
            accepted_risk,
            returned_risk,
        }
    }
}

/// All of them, or nothing when they are pages of their own.
pub fn few<'a>(shown: Vec<Shown<'a>>, wait: &Wait) -> Option<Vec<Finding<'a>>> {
    let are_few = shown.len() <= MOST_ROWS;
    let shown = shown.into_iter();
    are_few.then(|| shown.map(|one| Finding::of(one, wait)).collect())
}

impl<'a> ShownGroup<'a> {
    fn of(OfGroup { group, packages }: OfGroup<'a>, wait: &Wait) -> Self {
        let of_package = |(source_package, shown): (&'a str, Vec<Shown<'a>>)| {
            let mut packages: Vec<&Named> = Vec::new();
            for one in &shown {
                packages.extend(one.of_source.installed_of(one.finding));
            }
            packages.sort();
            packages.dedup();
            OfPackage {
                source_package,
                count: shown.len(),
                fixes: Fixes::of(&shown),
                packages,
                findings: few(shown, wait),
            }
        };
        Self {
            group,
            count: packages.iter().map(|(_, shown)| shown.len()).sum(),
            packages: packages.into_iter().map(of_package).collect(),
        }
    }
}

/// `wait` is how far the Machine is with the 24 hours after a fix.
pub fn groups_answer<'a>(
    findings: &'a Findings,
    risks: &'a accepted::OfMachine,
    wanted: Wanted,
    wait: &Wait,
) -> Groups<'a> {
    let groups = groups(findings, risks, wanted).into_iter();
    let which = Which::Accepted;
    let left_out = Wanted { states: NOW, which };
    let accepted_count = findings
        .iter()
        .map(|(source, one)| one.shown(source, risks, left_out).len());
    let count = |state| {
        let all = findings.values().flat_map(|one| one.findings.values());
        all.filter(|one| one.state == state).count()
    };
    Groups {
        accepted_count: accepted_count.sum(),
        fixed_count: count(FindingState::Fixed),
        confirmed_count: count(FindingState::Confirmed),
        closed_count: count(FindingState::Closed),
        groups: groups.map(|one| ShownGroup::of(one, wait)).collect(),
    }
}

pub fn page_answer<'a>(
    shown: impl IntoIterator<Item = Shown<'a>>,
    cursor: Option<&Cursor>,
    wait: &Wait,
) -> FindingPage<'a> {
    let (page, next_cursor) = page(shown, cursor);
    FindingPage {
        findings: page.into_iter().map(|one| Finding::of(one, wait)).collect(),
        next_cursor,
    }
}

#[cfg(test)]
pub mod tests;
