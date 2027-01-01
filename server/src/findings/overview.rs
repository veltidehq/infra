//! The one pure function for the page Findings: from each list with its Machines to the vulnerabilities, and to the numbers of
//! each Machine. ponytail: calculated at each request, for 1,000 Machines. More of them need a saved table.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::sync::Arc;

use super::accepted::{OfSource, Which};
use super::fix::Fix;
use super::forms::Fixes;
use super::groups::Group;
use super::machine_set::MachineSet;
use super::short_lists::{List, Score, Short};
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
    /// The accepted risks of the source package, also of Machines that do not have this list.
    pub accepted: Option<Arc<OfSource>>,
}

impl Pair {
    pub fn has(&self, vulnerability: u32) -> bool {
        let mut entries = self.list.iter();
        entries.any(|one| one.vulnerability == vulnerability)
    }

    /// Each decision with its Machines. An ended Finding has none.
    pub fn accepted_of(&self, vulnerability: u32) -> &[(usize, MachineSet)] {
        let of_source = self.accepted.as_ref().filter(|_| !self.state.has_ended());
        let own = of_source.and_then(|all| all.get(&vulnerability));
        own.map_or(&[], Vec::as_slice)
    }
}

/// Which Findings count.
#[derive(Default)]
pub struct Choice {
    pub severity: Option<Severity>,
    pub is_exploited: Option<bool>,
    /// Only these states. `None` for all of them.
    pub states: Option<&'static [FindingState]>,
    pub which: Which,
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
    machines: usize,
    state: FindingState,
    severity: Severity,
    fix: Fix,
    is_exploited: bool,
    score: Option<Score>,
    /// The places of the decisions that accept it.
    risks: Vec<usize>,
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
    /// The places of the decisions about them. The one that ends first is first.
    pub risks: Vec<usize>,
}

/// The Findings of one Machine that count.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Numbers {
    /// Critical or actively exploited.
    pub attention: usize,
    pub findings: usize,
}

pub struct Overview {
    /// The Machines of each pair that count, and the ones of each Finding with an accepted risk.
    machines: Vec<MachineSet>,
    /// In the order of `vulnerabilities`.
    findings: Vec<Same>,
    pub vulnerabilities: Vec<Vulnerability>,
    /// What a list without the accepted ones leaves out, in each state of now. Empty for another list.
    pub left_out: Vec<Vulnerability>,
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
    let (mut findings, mut left_out) = (Vec::new(), Vec::new());
    for pair in pairs {
        let is_asked = choice.states.is_none_or(|all| all.contains(&pair.state));
        // Most source packages have none, and the list of a kernel is long.
        let has_accepted = pair.accepted.is_some() && !pair.state.has_ended();
        let own = match &choice.machines {
            _ if !is_asked && !has_accepted => continue,
            Some(some) => pair.machines.both(some),
            None => pair.machines.clone(),
        };
        if own.is_empty() {
            continue;
        }
        let place = machines.len();
        machines.push(own);
        for one in pair.list.iter().filter(|one| fits(pair, one, choice)) {
            let same = |machines, risks| Same {
                vulnerability: one.vulnerability,
                source: pair.source,
                machines,
                state: pair.state,
                severity: one.severity,
                fix: one.fix,
                is_exploited: one.is_exploited,
                score: one.score,
                risks,
            };
            let decisions = if has_accepted {
                pair.accepted_of(one.vulnerability)
            } else {
                &[]
            };
            if decisions.is_empty() {
                if is_asked && choice.which != Which::Accepted {
                    findings.push(same(place, Vec::new()));
                }
                continue;
            }
            let (accepted, risks) = split(&machines[place], decisions);
            let rest = machines[place].without(&accepted);
            if !accepted.is_empty() {
                let one = same(machines.len(), risks);
                match choice.which {
                    Which::NotAccepted => left_out.push(one),
                    _ if is_asked => findings.push(one),
                    _ => {}
                }
                machines.push(accepted);
            }
            if is_asked && choice.which != Which::Accepted && !rest.is_empty() {
                findings.push(same(machines.len(), Vec::new()));
                machines.push(rest);
            }
        }
    }
    let left_out = vulnerabilities(&mut left_out, &machines);
    Overview {
        vulnerabilities: vulnerabilities(&mut findings, &machines),
        findings,
        machines,
        left_out,
    }
}

fn fits(pair: &Pair, one: &Short, choice: &Choice) -> bool {
    let is_found = || choice.fits.get(one.vulnerability as usize) == Some(&true);
    choice.only.is_none_or(|only| only == one.vulnerability)
        && choice.severity.is_none_or(|asked| asked == one.severity)
        && choice
            .is_exploited
            .is_none_or(|asked| asked == one.is_exploited)
        && (pair.is_found || is_found())
}

/// The Machines whose Finding is accepted, and the decisions about them.
fn split(own: &MachineSet, decisions: &[(usize, MachineSet)]) -> (MachineSet, Vec<usize>) {
    let (mut accepted, mut risks) = (MachineSet::default(), Vec::new());
    for (decision, machines) in decisions {
        if accepted.add(&own.both(machines)) > 0 {
            risks.push(*decision);
        }
    }
    (accepted, risks)
}

/// Sorts the Findings, and joins the ones of each vulnerability in the same order.
fn vulnerabilities(findings: &mut [Same], machines: &[MachineSet]) -> Vec<Vulnerability> {
    // The worst word first, so that a Machine counts with it.
    findings.sort_unstable_by_key(|one| (one.vulnerability, Reverse(one.fix), one.source));
    let vulnerabilities = findings.chunk_by(|one, next| one.vulnerability == next.vulnerability);
    vulnerabilities
        .filter_map(|findings| fold(findings, machines))
        .collect()
}

fn fold(findings: &[Same], all: &[MachineSet]) -> Option<Vulnerability> {
    let mut machines = MachineSet::default();
    let mut fixes = Fixes::default();
    let mut sources: Vec<(u32, usize)> = Vec::new();
    for one in findings {
        let own = &all[one.machines];
        let new = machines.add(own);
        if !one.state.has_ended() {
            fixes.add(one.fix, new);
        }
        // A Machine has a vulnerability one time below each source package, so the numbers add up.
        let number = own.len();
        match sources.iter_mut().find(|(source, _)| *source == one.source) {
            Some((_, sum)) => *sum += number,
            None => sources.push((one.source, number)),
        }
    }
    let risks: BTreeSet<_> = findings
        .iter()
        .flat_map(|one| &one.risks)
        .copied()
        .collect();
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
        risks: risks.into_iter().collect(),
    })
}

impl Overview {
    /// The Machines that have the vulnerability now without an accepted risk, for each source package.
    pub fn not_accepted(&self, vulnerability: u32) -> impl Iterator<Item = (u32, &MachineSet)> {
        let is_before = |one: &Same| one.vulnerability < vulnerability;
        let start = self.findings.partition_point(is_before);
        let own = self.findings[start..].iter();
        own.take_while(move |one| one.vulnerability == vulnerability)
            .filter(|one| !one.state.has_ended() && one.risks.is_empty())
            .map(|one| (one.source, &self.machines[one.machines]))
    }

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
                for place in self.machines[one.machines].places() {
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
