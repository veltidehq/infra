//! The one pure function for the page Findings: from each list with its Machines to the vulnerabilities, and to the numbers of
//! each Machine. ponytail: calculated at each request, for 1,000 Machines. More of them need a saved table.

use std::cmp::Reverse;

use super::fix::Fix;
use super::forms::Fixes;
use super::groups::Group;
use super::machine_set::MachineSet;
use super::short_lists::{List, Score};
use super::state::FindingState;
use crate::vulndata::Severity;

/// A list below a source package, with the Machines that have it.
pub struct Pair {
    /// The number of the source package.
    pub source: u32,
    pub list_id: i64,
    pub state: FindingState,
    pub list: List,
    /// The search fits the source package or an installed one, so it fits each Finding here.
    pub is_found: bool,
    pub machines: MachineSet,
}

impl Pair {
    pub fn has(&self, vulnerability: u32) -> bool {
        let mut entries = self.list.iter();
        entries.any(|one| one.vulnerability == vulnerability)
    }
}

/// Which Findings count.
#[derive(Default)]
pub struct Choice {
    pub severity: Option<Severity>,
    pub is_exploited: Option<bool>,
    /// Only these states. `None` for all of them.
    pub states: Option<&'static [FindingState]>,
    /// Whether the ID with each number fits the search. It has a use only without `is_found`.
    pub fits: Vec<bool>,
    pub machines: Option<MachineSet>,
    /// The number of the only vulnerability that counts.
    pub only: Option<u32>,
}

/// The Findings of one vulnerability below one source package with the same answer.
struct Same {
    vulnerability: u32,
    source: u32,
    /// The place of its Machines.
    pair: usize,
    state: FindingState,
    severity: Severity,
    fix: Fix,
    is_exploited: bool,
    score: Option<Score>,
}

/// All Findings of one vulnerability that count.
#[derive(Debug)]
pub struct Vulnerability {
    /// The number of its ID.
    pub id: u32,
    pub severity: Severity,
    pub score: Option<Score>,
    pub is_exploited: bool,
    /// The number of each source package. The one on the most Machines is first, and then the name decides.
    pub sources: Vec<u32>,
    pub machines: MachineSet,
    pub machine_count: usize,
    pub finding_count: usize,
    /// Each Machine counts one time, with its worst word. A Finding that ended has none.
    pub fixes: Fixes,
    /// No Machine has it any more, among the Findings that count.
    pub has_ended: bool,
}

/// The Findings of one Machine that count.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Numbers {
    /// Critical or actively exploited.
    pub attention: usize,
    pub findings: usize,
}

pub struct Overview {
    /// The Machines of each pair that count.
    machines: Vec<MachineSet>,
    /// In the order of `vulnerabilities`.
    findings: Vec<Same>,
    pub vulnerabilities: Vec<Vulnerability>,
}

impl Vulnerability {
    pub fn group(&self) -> Group {
        Group::with(self.severity, self.is_exploited)
    }

    pub fn needs_attention(&self) -> bool {
        !self.has_ended && self.group() <= Group::Critical
    }
}

pub fn overview(pairs: &[Pair], choice: &Choice) -> Overview {
    let mut machines = Vec::with_capacity(pairs.len());
    let mut findings = Vec::new();
    for (place, pair) in pairs.iter().enumerate() {
        let is_asked = choice.states.is_none_or(|all| all.contains(&pair.state));
        let own = match &choice.machines {
            _ if !is_asked => MachineSet::default(),
            Some(some) => pair.machines.both(some),
            None => pair.machines.clone(),
        };
        if !own.is_empty() {
            let entries = pair.list.iter().filter(|one| {
                let is_found = || choice.fits.get(one.vulnerability as usize) == Some(&true);
                choice.only.is_none_or(|only| only == one.vulnerability)
                    && choice.severity.is_none_or(|asked| asked == one.severity)
                    && choice
                        .is_exploited
                        .is_none_or(|asked| asked == one.is_exploited)
                    && (pair.is_found || is_found())
            });
            findings.extend(entries.map(|one| Same {
                vulnerability: one.vulnerability,
                source: pair.source,
                pair: place,
                state: pair.state,
                severity: one.severity,
                fix: one.fix,
                is_exploited: one.is_exploited,
                score: one.score,
            }));
        }
        machines.push(own);
    }
    // The worst word first, so that a Machine counts with it.
    findings.sort_unstable_by_key(|one| (one.vulnerability, Reverse(one.fix), one.source));
    let vulnerabilities = findings.chunk_by(|one, next| one.vulnerability == next.vulnerability);
    Overview {
        vulnerabilities: vulnerabilities
            .filter_map(|findings| fold(findings, &machines))
            .collect(),
        findings,
        machines,
    }
}

fn fold(findings: &[Same], of_pairs: &[MachineSet]) -> Option<Vulnerability> {
    let mut machines = MachineSet::default();
    let mut fixes = Fixes::default();
    let mut sources: Vec<(u32, usize)> = Vec::new();
    for one in findings {
        let own = &of_pairs[one.pair];
        let new = machines.add(own);
        if !one.state.has_ended() {
            fixes.add(one.fix, new);
        }
        // A Machine has a vulnerability one time below each source package, so the numbers add up.
        let number = own.len();
        match sources.iter_mut().find(|(source, _)| *source == one.source) {
            Some((_, all)) => *all += number,
            None => sources.push((one.source, number)),
        }
    }
    sources.sort_unstable_by_key(|&(source, number)| (Reverse(number), source));
    Some(Vulnerability {
        id: findings.first()?.vulnerability,
        severity: findings.iter().map(|one| one.severity).max()?,
        score: findings.iter().filter_map(|one| one.score).max(),
        is_exploited: findings.iter().any(|one| one.is_exploited),
        has_ended: findings.iter().all(|one| one.state.has_ended()),
        finding_count: sources.iter().map(|(_, number)| number).sum(),
        sources: sources.into_iter().map(|(source, _)| source).collect(),
        machine_count: machines.len(),
        machines,
        fixes,
    })
}

impl Overview {
    /// The numbers of each Machine, by its place, from the vulnerabilities that `is_chosen` takes.
    pub fn of_machines(
        &self,
        number: usize,
        is_chosen: impl Fn(&Vulnerability) -> bool,
    ) -> Vec<Numbers> {
        let mut all = vec![Numbers::default(); number];
        let same = |one: &Same, next: &Same| one.vulnerability == next.vulnerability;
        let parts = self
            .vulnerabilities
            .iter()
            .zip(self.findings.chunk_by(same));
        for (_, findings) in parts.filter(|(vulnerability, _)| is_chosen(vulnerability)) {
            for one in findings {
                let needs_attention = !one.state.has_ended()
                    && Group::with(one.severity, one.is_exploited) <= Group::Critical;
                for place in self.machines[one.pair].places() {
                    all[place].findings += 1;
                    all[place].attention += usize::from(needs_attention);
                }
            }
        }
        all
    }
}

#[cfg(test)]
pub mod tests;
