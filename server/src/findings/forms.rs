//! The forms of the answers, as the contract has them, and how the Findings and the updates get them.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::evaluate::{Findings, Named};
use super::fix::Fix;
use super::groups::{Cursor, Group, MOST_ROWS, OfGroup, Shown, groups, page};
use super::lists::Entry;
use super::saved::SavedUpdate;
use crate::inventory::{PackageLists, Restart};
use crate::vulndata::Severity;

#[derive(Serialize)]
pub struct Finding<'a> {
    id: &'a str,
    severity: &'static str,
    score: Option<f64>,
    is_exploited: bool,
    fix: Fix,
    state: &'static str,
    open_since: &'a str,
    packages: Vec<&'a Named>,
    /// `None` for a Finding that is open.
    restart: Option<Restart>,
    /// The ones that somebody knows.
    old_versions: BTreeSet<&'a str>,
}

#[derive(Serialize)]
pub struct Groups<'a> {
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

#[derive(Serialize)]
pub struct Updates<'a> {
    updates: Option<Vec<Update<'a>>>,
    missing: Option<String>,
    lists_from: Option<String>,
    are_lists_old: bool,
}

#[derive(Serialize)]
pub struct Update<'a> {
    name: &'a str,
    architecture: &'a str,
    installed_versions: &'a [String],
    offered_version: &'a str,
    is_held: bool,
    is_assessed: bool,
    finding_count: usize,
    /// `None` when there are more than `MOST_ROWS`.
    findings: Option<Vec<Finding<'a>>>,
}

impl Fixes {
    fn of(shown: &[Shown]) -> Self {
        let mut fixes = Self::default();
        for one in shown {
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

impl<'a> From<Shown<'a>> for Finding<'a> {
    fn from(
        Shown {
            id,
            finding,
            of_source,
        }: Shown<'a>,
    ) -> Self {
        // A package with two old versions in use is there two times.
        let packages: BTreeSet<_> = of_source.installed_of(finding).collect();
        Self {
            id,
            severity: word_of(finding.severity),
            score: finding.score,
            is_exploited: finding.is_exploited,
            fix: finding.fix,
            state: finding.fix.state().word(),
            open_since: &finding.open_since,
            packages: packages.into_iter().collect(),
            restart: of_source.restart_of(finding),
            old_versions: of_source.old_versions_of(finding).collect(),
        }
    }
}

/// All of them, or nothing when they are pages of their own.
fn few<'a>(shown: Vec<Shown<'a>>) -> Option<Vec<Finding<'a>>> {
    let are_few = shown.len() <= MOST_ROWS;
    are_few.then(|| shown.into_iter().map(Finding::from).collect())
}

impl<'a> From<OfGroup<'a>> for ShownGroup<'a> {
    fn from(OfGroup { group, packages }: OfGroup<'a>) -> Self {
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
                findings: few(shown),
            }
        };
        Self {
            group,
            count: packages.iter().map(|(_, shown)| shown.len()).sum(),
            packages: packages.into_iter().map(of_package).collect(),
        }
    }
}

pub fn groups_answer(findings: &Findings) -> Groups<'_> {
    let groups = groups(findings).into_iter().map(ShownGroup::from);
    Groups {
        groups: groups.collect(),
    }
}

pub fn page_answer<'a>(
    shown: impl IntoIterator<Item = Shown<'a>>,
    cursor: Option<&Cursor>,
) -> FindingPage<'a> {
    let (page, next_cursor) = page(shown, cursor);
    FindingPage {
        findings: page.into_iter().map(Finding::from).collect(),
        next_cursor,
    }
}

/// The Findings of a source package that an update closes, in the order of the page.
pub fn closed_by<'a>(
    findings: &'a Findings,
    update: &SavedUpdate,
    list: &[Entry],
) -> Vec<Shown<'a>> {
    let of_source = findings.get(&update.source_package);
    let shown = of_source.into_iter().flat_map(|one| one.shown());
    // The lists are in the order of the IDs.
    let is_closed = |id: &str| list.binary_search_by(|one| one.id.as_str().cmp(id)).is_ok();
    shown.filter(|one| is_closed(one.id)).collect()
}

pub fn updates_answer<'a>(
    updates: Option<&'a [SavedUpdate]>,
    findings: &'a Findings,
    lists: &BTreeMap<i64, Vec<Entry>>,
    known: PackageLists,
) -> Updates<'a> {
    let update = |one: &'a SavedUpdate| {
        let list = one.list_id.and_then(|id| lists.get(&id));
        let closed = || closed_by(findings, one, list.map_or(&[][..], Vec::as_slice));
        Update {
            name: &one.name,
            architecture: &one.architecture,
            installed_versions: &one.installed_versions,
            offered_version: &one.offered_version,
            is_held: one.is_held,
            is_assessed: one.is_assessed,
            finding_count: one.finding_count,
            findings: if one.finding_count > MOST_ROWS {
                None
            } else {
                few(closed())
            },
        }
    };
    Updates {
        updates: updates.map(|updates| updates.iter().map(update).collect()),
        missing: known.missing,
        lists_from: known.lists_from,
        are_lists_old: known.are_old,
    }
}

#[cfg(test)]
pub mod tests;
