//! The Findings that only an old version has, which a process still uses: the fix is installed, and a restart ends them.

use std::collections::BTreeMap;

use super::evaluate::{Finding, InUse, Named, OfSource, Place};
use super::fix::{Fix, Known, OldVersion};
use crate::inventory::{Needs, Restart};
use crate::vulndata::Vulnerability;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FindingState {
    Open,
    RestartNeeded,
}

impl FindingState {
    /// As the database and the contract have it.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::RestartNeeded => "restart_needed",
        }
    }
}

impl Fix {
    /// NOTE: "the fix is installed" is true for each Finding that needs a restart, and for no other one.
    pub const fn state(self) -> FindingState {
        match self {
            Self::Installed => FindingState::RestartNeeded,
            _ => FindingState::Open,
        }
    }
}

impl OfSource {
    /// Adds each vulnerability that no installed package has, but an old version in use. `known` are all packages of the source.
    pub fn add_restarts(&mut self, earlier: Option<&Self>, known: &[&Known], now: &str) {
        let is_kernel = known.iter().any(|one| one.source.is_kernel);
        let mut found: BTreeMap<String, Finding> = BTreeMap::new();
        for one in known {
            let installed = Named::from(&one.installed.package);
            for old in &one.old_versions {
                let is_unknown = old.in_use.restart.needs == Needs::Unknown;
                // An old kernel can still run after an update, and no process says so.
                if is_kernel && is_unknown {
                    continue;
                }
                let own = of_old_version(old, &installed, earlier, now);
                let own = own
                    .into_iter()
                    .filter(|(id, _)| !self.findings.contains_key(id));
                let own: Vec<_> = own.collect();
                if own.is_empty() {
                    continue;
                }
                let place = self.packages.len();
                self.packages.push(Place {
                    installed: installed.clone(),
                    in_use: Some(InUse {
                        version: old.in_use.version.clone(),
                        restart: old.in_use.restart.clone(),
                    }),
                    changed_from: None,
                });
                for (id, finding) in own {
                    let all = found.entry(id).or_insert_with(|| finding.clone());
                    all.severity = all.severity.max(finding.severity);
                    let scores = [all.score, finding.score].into_iter().flatten();
                    all.score = scores.max_by(f64::total_cmp);
                    all.is_exploited |= finding.is_exploited;
                    all.places.push(place);
                }
            }
        }
        self.findings.extend(found);
    }

    /// What must start again to end this Finding. `None` for one that is open.
    pub fn restart_of(&self, finding: &Finding) -> Option<Restart> {
        Restart::union(self.in_use(finding).map(|one| &one.restart))
    }

    /// The old versions of this Finding that somebody knows.
    pub fn old_versions_of<'a>(&'a self, finding: &'a Finding) -> impl Iterator<Item = &'a str> {
        self.in_use(finding).filter_map(InUse::known_version)
    }

    fn in_use<'a>(&'a self, finding: &'a Finding) -> impl Iterator<Item = &'a InUse> {
        let places = self.places_of(finding);
        places.filter_map(|place| place.in_use.as_ref())
    }
}

/// The vulnerabilities of an old version of `installed`, still without a place.
fn of_old_version(
    old: &OldVersion,
    installed: &Named,
    earlier: Option<&OfSource>,
    now: &str,
) -> Vec<(String, Finding)> {
    let Some(list) = old.vulnerabilities else {
        return earlier.map_or_else(Vec::new, |earlier| closed_by_change(earlier, installed));
    };
    let since = |id: &str| earlier.and_then(|earlier| earlier.findings.get(id));
    let finding = |one: &Vulnerability| {
        let finding = Finding {
            severity: one.severity,
            score: one.score,
            is_exploited: one.is_exploited,
            fix: Fix::Installed,
            open_since: since(&one.id).map_or(now, |one| &one.open_since).to_owned(),
            places: Vec::new(),
        };
        (one.id.clone(), finding)
    };
    list.iter().map(finding).collect()
}

/// The earlier Findings that a change of this package closed, for an old version without an answer.
/// NOTE: with the same installed version as before, only new data can have closed a Finding, and then it ends.
fn closed_by_change(earlier: &OfSource, installed: &Named) -> Vec<(String, Finding)> {
    let stays = |old: &Finding| {
        earlier.places_of(old).any(|had| {
            let own = &had.installed;
            let is_same = own.name == installed.name && own.architecture == installed.architecture;
            let is_waiting = old.fix == Fix::Installed;
            is_same && (is_waiting || had.vulnerable_version() != installed.version)
        })
    };
    let closed = earlier.findings.iter().filter(|(_, old)| stays(old));
    let finding = |(id, old): (&String, &Finding)| {
        let finding = Finding {
            fix: Fix::Installed,
            places: Vec::new(),
            ..old.clone()
        };
        (id.clone(), finding)
    };
    closed.map(finding).collect()
}
