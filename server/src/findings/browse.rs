//! The list by CVE: which vulnerabilities it has, their groups and order, one row for a package with many of them, and the pages.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Serialize;

use super::filter::{Filter, ListState};
use super::forms::Fixes;
use super::groups::{Group, MOST_ROWS, PAGE_SIZE};
use super::machine_set::MachineSet;
use super::overview::Vulnerability;
use crate::vulndata::Severity;

/// How many things the whole list has, not only this page.
#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Counts {
    vulnerabilities: usize,
    pub findings: usize,
    machines: usize,
    need_attention: usize,
}

/// Where a page is in its list.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Place {
    page: usize,
    page_count: usize,
    row_count: usize,
    /// From 1, and 0 without a row.
    first_row: usize,
}

pub enum Row<'a> {
    One(&'a Vulnerability),
    /// More than `MOST_ROWS` vulnerabilities below one source package in one group.
    Many {
        source: u32,
        severity: Severity,
        count: usize,
        machine_count: usize,
        /// How many vulnerabilities have each word as their most frequent one.
        fixes: Fixes,
    },
}

pub struct OfGroup<'a> {
    pub group: Group,
    /// All vulnerabilities of the group, not only the ones of this page.
    pub count: usize,
    /// The ones after this page.
    pub more: usize,
    pub rows: Vec<Row<'a>>,
}

impl Counts {
    pub fn of(chosen: &[&Vulnerability]) -> Self {
        let mut machines = MachineSet::default();
        for one in chosen {
            machines.add(&one.machines);
        }
        Self {
            vulnerabilities: chosen.len(),
            findings: chosen.iter().map(|one| one.finding_count).sum(),
            machines: machines.len(),
            need_attention: chosen.iter().filter(|one| one.needs_attention()).count(),
        }
    }
}

impl Place {
    /// The page after the last one is the last one.
    pub fn new(asked: usize, row_count: usize) -> Self {
        let page_count = row_count.div_ceil(PAGE_SIZE).max(1);
        let page = asked.clamp(1, page_count);
        Self {
            page,
            page_count,
            row_count,
            first_row: if row_count == 0 {
                0
            } else {
                (page - 1) * PAGE_SIZE + 1
            },
        }
    }

    pub fn rows<T>(&self, all: impl IntoIterator<Item = T>) -> Vec<T> {
        let start = (self.page - 1) * PAGE_SIZE;
        all.into_iter().skip(start).take(PAGE_SIZE).collect()
    }
}

impl Row<'_> {
    fn count(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Many { count, .. } => *count,
        }
    }
}

/// Whether the state permits it. The filter of the Findings is done already.
pub fn has_state(one: &Vulnerability, state: ListState) -> bool {
    match state {
        ListState::NeedsAttention => one.needs_attention(),
        // The choice of the Findings is done.
        ListState::MainList
        | ListState::RestartNeeded
        | ListState::Accepted
        | ListState::Fixed
        | ListState::Confirmed
        | ListState::Closed => true,
    }
}

/// The vulnerabilities of the list. `source` is the number of the source package in the filter.
pub fn chosen<'a>(
    all: &'a [Vulnerability],
    filter: &Filter,
    source: Option<u32>,
) -> Vec<&'a Vulnerability> {
    let is_chosen = |one: &&Vulnerability| {
        has_state(one, filter.state)
            && filter.group.is_none_or(|group| one.group() == group)
            && (filter.source_package.is_none() || one.sources.first().copied() == source)
    };
    all.iter().filter(is_chosen).collect()
}

/// `are_single`: the rows of an open package are never one row again.
pub fn page<'a>(
    chosen: &[&'a Vulnerability],
    ids: &[Arc<str>],
    are_single: bool,
    asked: usize,
) -> (Place, Vec<OfGroup<'a>>) {
    let mut of_packages: BTreeMap<(Group, u32), Vec<&Vulnerability>> = BTreeMap::new();
    for one in chosen {
        let source = one.sources.first().copied().unwrap_or_default();
        of_packages
            .entry((one.group(), source))
            .or_default()
            .push(one);
    }
    let mut rows: Vec<(Group, u32, Row)> = Vec::new();
    for ((group, source), all) in of_packages {
        if are_single || all.len() <= MOST_ROWS {
            rows.extend(all.into_iter().map(|one| (group, source, Row::One(one))));
        } else {
            rows.push((group, source, many(source, &all)));
        }
    }
    let id_of = |number: u32| ids.get(number as usize).map_or("", |id| &**id);
    rows.sort_by_cached_key(|(group, source, row)| {
        let (severity, machines, id) = match row {
            Row::One(one) => (one.severity, one.machine_count, id_of(one.id)),
            Row::Many {
                severity,
                machine_count,
                ..
            } => (*severity, *machine_count, ""),
        };
        (*group, Reverse(severity), Reverse(machines), *source, id)
    });
    let mut counts: BTreeMap<Group, usize> = BTreeMap::new();
    for one in chosen {
        *counts.entry(one.group()).or_default() += 1;
    }
    let place = Place::new(asked, rows.len());
    let end = (place.page * PAGE_SIZE).min(rows.len());
    let mut after: BTreeMap<Group, usize> = BTreeMap::new();
    for (group, _, row) in &rows[end..] {
        *after.entry(*group).or_default() += row.count();
    }
    let mut groups: Vec<OfGroup> = Vec::new();
    for (group, _, row) in place.rows(rows) {
        match groups.last_mut().filter(|last| last.group == group) {
            Some(last) => last.rows.push(row),
            None => groups.push(OfGroup {
                group,
                count: counts.get(&group).copied().unwrap_or_default(),
                more: after.get(&group).copied().unwrap_or_default(),
                rows: vec![row],
            }),
        }
    }
    (place, groups)
}

fn many<'a>(source: u32, all: &[&Vulnerability]) -> Row<'a> {
    let mut machines = MachineSet::default();
    let mut fixes = Fixes::default();
    for one in all {
        machines.add(&one.machines);
        if !one.has_ended {
            fixes.add(one.fixes.most_frequent(), 1);
        }
    }
    let severity = all.iter().map(|one| one.severity).max();
    Row::Many {
        source,
        severity: severity.unwrap_or(Severity::Unknown),
        count: all.len(),
        machine_count: machines.len(),
        fixes,
    }
}

#[cfg(test)]
mod tests;
