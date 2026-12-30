//! The one function that makes the Findings of a Machine, from the earlier ones, its Inventory and the results of its
//! packages.

use std::collections::{BTreeMap, BTreeSet};

use infra_protocol::Package;
use serde::{Deserialize, Serialize};

use super::fix::{Fix, Known, Update, fix, updates};
use crate::inventory::Software;
use crate::vulndata::{PackageAnswer, Severity, SourceInData, Vulnerability};

/// The Findings of one Machine, by the source package in the data of the vendor.
pub type Findings = BTreeMap<String, OfSource>;

/// The Findings of one source package. Each one names its packages by their place in `packages`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OfSource {
    pub packages: Vec<Named>,
    /// By the ID of the vulnerability.
    pub findings: BTreeMap<String, Finding>,
}

/// An installed package, as the database and the contract have it.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Named {
    pub name: String,
    pub version: String,
    pub architecture: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub severity: Severity,
    pub score: Option<f64>,
    pub is_exploited: bool,
    pub fix: Fix,
    /// A time as the database gives it.
    pub open_since: String,
    pub places: Vec<usize>,
}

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
}

impl From<&Package> for Named {
    fn from(package: &Package) -> Self {
        Self {
            name: package.name.clone(),
            version: package.version.clone(),
            architecture: package.architecture.clone(),
        }
    }
}

/// `answers` belongs to `Software::of_vendor`, in the same order. `now` is the date of each new Finding.
/// NOTE: only an answer ends a Finding, so an earlier one of a source package stays when a package of it has none.
pub fn evaluate(
    earlier: &Findings,
    software: &Software,
    answers: &[PackageAnswer],
    source_of: impl Fn(&Package) -> SourceInData,
    now: &str,
) -> Evaluation {
    let Some(installed) = &software.installed else {
        return Evaluation {
            state: State::NoPackages,
            not_assessed: NotAssessed::default(),
            findings: earlier.clone(),
            updates: None,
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
        Known {
            installed: one,
            source: source_of(&one.package),
            vulnerabilities: own.and_then(list_of),
            offered: offered.and_then(list_of),
        }
    });
    let known: Vec<_> = known.collect();
    let mut by_source: BTreeMap<&str, Vec<&Known>> = BTreeMap::new();
    for one in &known {
        by_source.entry(&one.source.name).or_default().push(one);
    }
    let findings: Findings = by_source
        .into_iter()
        .map(|(source, known)| {
            (
                source.to_owned(),
                of_source(&known, earlier.get(source), now),
            )
        })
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
        findings,
        updates,
    }
}

fn list_of(answer: &PackageAnswer) -> Option<&[Vulnerability]> {
    match answer {
        PackageAnswer::Assessed(list) => Some(list),
        PackageAnswer::NoData | PackageAnswer::MatchFailed => None,
    }
}

/// `known` are all installed packages of one source.
fn of_source(known: &[&Known], earlier: Option<&OfSource>, now: &str) -> OfSource {
    // The worst answer for each vulnerability, and the packages that have it.
    let mut worst: BTreeMap<&str, (Vulnerability, Vec<usize>)> = BTreeMap::new();
    for (place, one) in known.iter().enumerate() {
        for vulnerability in one.vulnerabilities.into_iter().flatten() {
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
    let since = |id: &str| earlier.and_then(|earlier| earlier.findings.get(id));
    let findings = worst.into_iter().map(|(id, (worst, places))| {
        let finding = Finding {
            severity: worst.severity,
            score: worst.score,
            is_exploited: worst.is_exploited,
            fix: fix(known, &places, id, worst.fix),
            open_since: since(id).map_or(now, |one| &one.open_since).to_owned(),
            places,
        };
        (id.to_owned(), finding)
    });
    let mut found = OfSource {
        findings: findings.collect(),
        packages: known
            .iter()
            .map(|one| Named::from(&one.installed.package))
            .collect(),
    };
    let without_answer = known.iter().filter(|one| one.vulnerabilities.is_none());
    let without_answer: BTreeSet<_> = without_answer
        .map(|one| Named::from(&one.installed.package))
        .collect();
    if let Some(earlier) = earlier.filter(|_| !without_answer.is_empty()) {
        let is_kernel = known.iter().any(|one| one.source.is_kernel);
        found.keep(earlier, &without_answer, is_kernel);
    }
    found
}

impl OfSource {
    /// Each earlier Finding stays, because a package of this source has no answer now.
    fn keep(&mut self, earlier: &Self, without_answer: &BTreeSet<Named>, is_kernel: bool) {
        for (id, old) in &earlier.findings {
            let packages = old
                .places
                .iter()
                .filter_map(|place| earlier.packages.get(*place));
            if let Some(finding) = self.findings.get_mut(id) {
                // A package that had it and says nothing now has it still, and nobody knows a fix for it.
                let silent: Vec<_> = packages
                    .filter(|one| without_answer.contains(one))
                    .collect();
                if silent.is_empty() {
                    continue;
                }
                finding.places.extend(
                    silent
                        .into_iter()
                        .map(|one| place_of(&mut self.packages, one)),
                );
                if !is_kernel && matches!(finding.fix, Fix::Available | Fix::Held) {
                    finding.fix = old.fix.max(Fix::NotInSources);
                }
            } else {
                let places = packages
                    .map(|one| place_of(&mut self.packages, one))
                    .collect();
                self.findings.insert(
                    id.clone(),
                    Finding {
                        places,
                        ..old.clone()
                    },
                );
            }
        }
    }
}

fn place_of(packages: &mut Vec<Named>, package: &Named) -> usize {
    packages
        .iter()
        .position(|one| one == package)
        .unwrap_or_else(|| {
            packages.push(package.clone());
            packages.len() - 1
        })
}

#[cfg(test)]
pub mod tests;
