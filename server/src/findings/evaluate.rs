//! The one function that makes the Findings of a Machine, from the earlier ones, its Inventory and the results of its
//! packages.

use std::collections::BTreeMap;

use infra_protocol::Package;
use serde::{Deserialize, Serialize};

use super::fix::{Fix, Known, OldVersion, Update, fix, updates};
use crate::inventory::{Kernel, Restart, Software};
use crate::vulndata::{PackageAnswer, Severity, SourceInData, Vulnerability};

/// The Findings of one Machine, by the source package in the data of the vendor.
pub type Findings = BTreeMap<String, OfSource>;

/// The Findings of one source package. Each one names its packages by their place in `packages`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OfSource {
    pub packages: Vec<Place>,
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

/// A package of a Finding, as the database has it.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Place {
    #[serde(flatten)]
    pub installed: Named,
    /// Only for a Finding that needs a restart: the old version that has the vulnerability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_use: Option<InUse>,
    /// The version that had the vulnerability, when another one is installed now and has no answer yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_from: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct InUse {
    /// `None` when nobody knows it.
    pub version: Option<String>,
    pub restart: Restart,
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

impl Place {
    /// The version that had the vulnerability when somebody last knew it.
    pub fn vulnerable_version(&self) -> &str {
        self.changed_from
            .as_deref()
            .unwrap_or(&self.installed.version)
    }
}

impl InUse {
    pub fn known_version(&self) -> Option<&str> {
        self.version.as_deref()
    }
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
/// NOTE: only an answer ends a Finding, so an earlier one stays while a package that had it has none.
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

/// `known` are all installed packages of one source.
fn of_source(known: &[&Known], earlier: Option<&OfSource>, now: &str) -> OfSource {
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
        // In the order of `known`, so a place is the same in both.
        packages: known
            .iter()
            .map(|one| Place {
                installed: Named::from(&one.installed.package),
                in_use: None,
                changed_from: None,
            })
            .collect(),
    };
    if let Some(earlier) = earlier {
        found.keep(earlier, known);
    }
    found.add_restarts(earlier, known, now);
    found
}

impl OfSource {
    pub fn places_of<'a>(&'a self, finding: &'a Finding) -> impl Iterator<Item = &'a Place> {
        let places = finding.places.iter();
        places.filter_map(|place| self.packages.get(*place))
    }

    /// The installed packages of one of these Findings.
    pub fn installed_of<'a>(&'a self, finding: &'a Finding) -> impl Iterator<Item = &'a Named> {
        self.places_of(finding).map(|place| &place.installed)
    }
}

#[cfg(test)]
pub mod tests;
