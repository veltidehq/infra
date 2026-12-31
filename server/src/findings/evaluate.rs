//! The one function that makes the Findings of a Machine, from the earlier ones, its Inventory and the results of its
//! packages.

use std::collections::BTreeMap;

use infra_protocol::Package;
use serde::{Deserialize, Serialize};

use super::fix::{Fix, Known, OldVersion, Update, fix, updates};
use crate::inventory::{Gap, Restart, Software};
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
        // In the order of `known`, so a place is the same in both.
        packages: known
            .iter()
            .map(|one| Place {
                installed: Named::from(&one.installed.package),
                in_use: None,
            })
            .collect(),
    };
    if let Some(earlier) = earlier {
        found.keep(earlier, known);
    }
    found.add_restarts(earlier, known, now);
    found
}

/// Whether nobody can say that this package lost what an earlier one had.
fn is_silent_about(now: &Known, had: &Named) -> bool {
    let package = &now.installed.package;
    let is_same = package.name == had.name && package.architecture == had.architecture;
    // With another version from somebody else, the vulnerable one of the vendor is gone.
    let is_replaced = now.installed.gap == Some(Gap::OtherSource) && package.version != had.version;
    now.vulnerabilities.is_none() && is_same && !is_replaced
}

impl OfSource {
    /// The installed packages of one of these Findings.
    pub fn installed_of<'a>(&'a self, finding: &'a Finding) -> impl Iterator<Item = &'a Named> {
        let places = finding.places.iter();
        let places = places.filter_map(|place| self.packages.get(*place));
        places.map(|place| &place.installed)
    }

    /// An earlier Finding stays with each package that had it and has no answer now.
    fn keep(&mut self, earlier: &Self, known: &[&Known]) {
        let is_kernel = known.iter().any(|one| one.source.is_kernel);
        let is_installed = |had: &&Named| {
            let mut packages = known.iter().map(|one| &one.installed.package);
            packages.any(|one| one.name == had.name && one.architecture == had.architecture)
        };
        // The other ones have their own rule: the uses of an old version decide about them.
        let open = earlier.findings.iter();
        let open = open.filter(|(_, old)| old.fix != Fix::Installed);
        for (id, old) in open {
            let had: Vec<_> = earlier.installed_of(old).collect();
            // A new version of a kernel has another name, and it can have the vulnerability too.
            let is_new_kernel = is_kernel && !had.iter().any(is_installed);
            let is_silent = |one: &Known| {
                had.iter().any(|had| is_silent_about(one, had))
                    || (is_new_kernel
                        && one.vulnerabilities.is_none()
                        && one.installed.gap.is_none())
            };
            let silent = known.iter().enumerate().filter(|(_, one)| is_silent(one));
            let silent: Vec<_> = silent.map(|(place, _)| place).collect();
            if silent.is_empty() {
                continue;
            }
            if let Some(finding) = self.findings.get_mut(id) {
                finding.places.extend(silent);
                // Nobody knows a fix for the silent package.
                if !is_kernel && matches!(finding.fix, Fix::Available | Fix::Held) {
                    finding.fix = old.fix.max(Fix::NotInSources);
                }
            } else {
                let kept = Finding {
                    places: silent,
                    ..old.clone()
                };
                self.findings.insert(id.clone(), kept);
            }
        }
    }
}

#[cfg(test)]
pub mod tests;
