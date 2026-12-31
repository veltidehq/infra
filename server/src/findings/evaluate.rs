//! The one function that makes the Findings of a Machine, from the earlier ones, its Inventory and the results of its
//! packages.

use std::collections::BTreeMap;

use infra_protocol::Package;

use super::ended::present;
use super::finding::{Finding, Findings, Named, OfSource, Place};
use super::fix::{Known, OldVersion, Update, fix, updates};
use crate::inventory::{Kernel, Restart, Software};
use crate::machines::Proof;
use crate::vulndata::{PackageAnswer, SourceInData, Vulnerability};

/// Of the Machine, not of a Finding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Assessed,
    /// No installed package has an answer.
    NoData,
    /// The Agent could not read the packages.
    NoPackages,
}

/// Packages of the vendor without an answer. The Inventory counts the other ones.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NotAssessed {
    pub no_data: usize,
    pub match_failed: usize,
}

#[derive(Debug, PartialEq)]
pub struct Evaluation {
    pub state: State,
    pub not_assessed: NotAssessed,
    pub findings: Findings,
    /// `None` when the Agent does not know them.
    pub updates: Option<Vec<Update>>,
    /// What the whole Machine needs, also without a Finding. `None` when nothing must start again.
    pub restart: Option<Restart>,
}

/// Why a Machine is evaluated. One evaluation has only one new input.
#[derive(Clone, Copy)]
pub enum News<'a> {
    /// New Vulnerability Data, with the last evaluated Inventory. It proves no fix.
    Data,
    /// A report, with what it proves. `None` for one that an evaluation used before, because it proves nothing new.
    Report(Option<&'a Proof>),
}

/// `answers` belongs to `Software::of_vendor`, in the same order. `now` is the date of each new Finding and of each new state.
/// NOTE: only an answer or the end of the package ends a Finding, so an earlier one stays while a package that had it has none.
pub fn evaluate(
    earlier: &Findings,
    software: &Software,
    answers: &[PackageAnswer],
    source_of: impl Fn(&Package) -> SourceInData,
    news: News,
    now: &str,
) -> Evaluation {
    let Some(installed) = &software.installed else {
        return Evaluation {
            state: State::NoPackages,
            not_assessed: NotAssessed::default(),
            findings: earlier.clone(),
            updates: None,
            restart: restart_of(software, earlier),
        };
    };
    let mut answers = answers.iter();
    let mut not_assessed = NotAssessed::default();
    let known = installed.iter().map(|one| {
        let own = one.gap.is_none().then(|| answers.next()).flatten();
        match own {
            Some(PackageAnswer::NoData) => not_assessed.no_data += 1,
            Some(PackageAnswer::MatchFailed) => not_assessed.match_failed += 1,
            _ => {}
        }
        let offered = one.offer_of_vendor().and_then(|_| answers.next());
        let old = one.old_versions.iter().map(|old| OldVersion {
            in_use: old,
            vulnerabilities: old
                .package
                .as_ref()
                .and_then(|_| answers.next())
                .and_then(list_of),
        });
        let old_versions = old.collect();
        Known {
            installed: one,
            source: source_of(&one.package),
            vulnerabilities: own.and_then(list_of),
            offered: offered.and_then(list_of),
            old_versions,
            is_next_answered: false,
        }
    });
    let mut known: Vec<_> = known.collect();
    let is_next = |one: &&Known| one.source.is_kernel && one.installed.kernel == Some(Kernel::Next);
    let mut next = known.iter().filter(is_next);
    let is_next_answered = next.all(|one| one.vulnerabilities.is_some());
    for one in &mut known {
        one.is_next_answered = is_next_answered;
    }
    let mut by_source: BTreeMap<&str, Vec<&Known>> = BTreeMap::new();
    for one in &known {
        by_source.entry(&one.source.name).or_default().push(one);
    }
    // A source can have no installed package any more, and its earlier Findings still have an end.
    for source in earlier.keys() {
        by_source.entry(source).or_default();
    }
    let nothing = OfSource::default();
    let present = present(&known);
    let findings = by_source.into_iter().map(|(source, own)| {
        let earlier = earlier.get(source).unwrap_or(&nothing);
        let still = earlier.without_ended();
        let mut found = of_source(&own, &still, software.are_updates_known, now);
        found.keep_removed(&still, source, &known, software);
        found.conclude(earlier, &own, &present, news, now);
        (source.to_owned(), found)
    });
    let findings: Findings = findings
        .filter(|(_, found)| !found.findings.is_empty())
        .collect();
    let updates = software
        .are_updates_known
        .then(|| updates(&known, &findings));
    let is_assessed = known.iter().any(|one| one.vulnerabilities.is_some());
    Evaluation {
        state: if is_assessed {
            State::Assessed
        } else {
            State::NoData
        },
        not_assessed,
        restart: restart_of(software, &findings),
        findings,
        updates,
    }
}

fn restart_of(software: &Software, findings: &Findings) -> Option<Restart> {
    let places = findings.values().flat_map(|one| &one.packages);
    let in_use = places.filter_map(|place| place.in_use.as_ref());
    Restart::union(
        software
            .restart
            .iter()
            .chain(in_use.map(|one| &one.restart)),
    )
}

fn list_of(answer: &PackageAnswer) -> Option<&[Vulnerability]> {
    match answer {
        PackageAnswer::Assessed(list) => Some(list),
        PackageAnswer::NoData | PackageAnswer::MatchFailed => None,
    }
}

/// What the Machine has now. `known` are all installed packages of one source, and `earlier` has no Finding that ended.
fn of_source(known: &[&Known], earlier: &OfSource, are_updates_known: bool, now: &str) -> OfSource {
    let are_offers_known = are_updates_known && known.iter().all(|one| one.is_offer_answered());
    // The worst answer for each vulnerability, and the packages that have it.
    let mut worst: BTreeMap<&str, (Vulnerability, Vec<usize>)> = BTreeMap::new();
    for (place, one) in known.iter().enumerate() {
        let own = one.vulnerabilities.into_iter().flatten();
        for vulnerability in own.filter(|has| one.counts(known, &has.id)) {
            let (worst, places) = worst
                .entry(&vulnerability.id)
                .or_insert_with(|| (vulnerability.clone(), Vec::new()));
            worst.severity = worst.severity.max(vulnerability.severity);
            let scores = [worst.score, vulnerability.score].into_iter().flatten();
            worst.score = scores.max_by(f64::total_cmp);
            worst.fix = worst.fix.max(vulnerability.fix);
            worst.is_exploited |= vulnerability.is_exploited;
            places.push(place);
        }
    }
    let findings = worst.into_iter().map(|(id, (worst, places))| {
        let mut fix = fix(known, &places, id, worst.fix);
        if !are_offers_known {
            fix = earlier.last_known_fix(id, fix);
        }
        let finding = Finding {
            severity: worst.severity,
            score: worst.score,
            is_exploited: worst.is_exploited,
            fix,
            state: fix.state(),
            since: earlier.since(id, now).to_owned(),
            came_back: false,
            is_closed_by_data: false,
            lacks_answer: false,
            places,
        };
        (id.to_owned(), finding)
    });
    let mut found = OfSource {
        findings: findings.collect(),
        // In the order of `known`, so a place is the same in both.
        packages: known
            .iter()
            .map(|one| Place::of(Named::from(&one.installed.package)))
            .collect(),
    };
    found.keep(earlier, known);
    found.add_restarts(earlier, known, now);
    found
}

#[cfg(test)]
pub mod tests;
