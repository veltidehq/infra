//! The Findings that only an old version has, which a process still uses: the fix is installed, and a restart ends them.

use std::collections::BTreeMap;

use super::finding::{Finding, InUse, Named, OfSource, Place};
use super::fix::{Fix, Known, fix};
use super::state::FindingState;
use crate::inventory::{Kernel, Needs, Restart};
use crate::vulndata::Vulnerability;

impl Fix {
    /// The state of a Finding that did not end. NOTE: "the fix is installed" is true for each one that needs a restart, and for no other one.
    pub const fn state(self) -> FindingState {
        match self {
            Self::Installed => FindingState::RestartNeeded,
            _ => FindingState::Open,
        }
    }
}

/// A version that a process or the Machine still uses, until it starts again.
struct Use<'a> {
    /// An installed package: this one, or the one that took its place.
    installed: Named,
    in_use: InUse,
    /// `None` without an answer.
    vulnerabilities: Option<&'a [Vulnerability]>,
    is_gone: bool,
}

/// The old versions of a package, and the package itself when it is the kernel that only runs until the reboot.
fn uses_of<'a>(one: &Known<'a>) -> Vec<Use<'a>> {
    let installed = Named::from(&one.installed.package);
    // Where nobody knows which kernel runs, no process says it, and only an answer decides.
    let is_no_guess = |restart: &Restart| !one.source.is_kernel || restart.needs != Needs::Unknown;
    let old = one.old_versions.iter();
    let old = old.filter(|old| is_no_guess(&old.in_use.restart));
    let mut uses: Vec<_> = old
        .map(|old| Use {
            installed: installed.clone(),
            in_use: InUse {
                version: old.in_use.version.clone(),
                restart: old.in_use.restart.clone(),
            },
            vulnerabilities: old.vulnerabilities,
            is_gone: true,
        })
        .collect();
    if let Some(Kernel::Old | Kernel::Running) = one.installed.kernel {
        uses.push(Use {
            in_use: InUse {
                version: Some(installed.version.clone()),
                restart: Restart::of_kernel(),
            },
            installed,
            vulnerabilities: one.vulnerabilities,
            is_gone: false,
        });
    }
    uses
}

impl Use<'_> {
    /// Its Findings, still without a place. One is open while nobody knows if the next kernel has the vulnerability too.
    fn findings(
        &self,
        one: &Known,
        known: &[&Known],
        earlier: &OfSource,
        now: &str,
    ) -> Vec<(String, Finding)> {
        let is_kernel = one.installed.kernel.is_some();
        let is_fixed = |id: &str| {
            !is_kernel
                || if self.is_gone {
                    one.is_fixed_for_replaced(known, id)
                } else {
                    one.is_fixed_by_reboot(known, id)
                }
        };
        let Some(list) = self.vulnerabilities else {
            // A new kernel often has another name, so each Finding of the source can be one of the kernel that runs.
            let stays =
                |old: &Finding| is_kernel || is_closed_by_change(earlier, old, &self.installed);
            let all = earlier.findings.iter().filter(|(_, old)| stays(old));
            let finding = |(id, old): (&String, &Finding)| {
                let finding = Finding {
                    fix: if is_fixed(id) {
                        Fix::Installed
                    } else {
                        old.fix
                    },
                    places: Vec::new(),
                    ..old.clone()
                };
                (id.clone(), finding)
            };
            return all.map(finding).collect();
        };
        let finding = |one: &Vulnerability| {
            let fix = if is_fixed(&one.id) {
                Fix::Installed
            } else {
                fix(known, &[], &one.id, one.fix)
            };
            let finding = Finding {
                severity: one.severity,
                score: one.score,
                is_exploited: one.is_exploited,
                fix,
                state: fix.state(),
                since: earlier.since(&one.id, now).to_owned(),
                came_back: false,
                is_closed_by_data: false,
                lacks_answer: false,
                places: Vec::new(),
            };
            (one.id.clone(), finding)
        };
        list.iter().map(finding).collect()
    }

    /// Its package below a Finding with this state.
    fn place(&self, state: FindingState) -> Place {
        let is_waiting = state == FindingState::RestartNeeded;
        let version = self.in_use.version.clone();
        Place {
            installed: self.installed.clone(),
            in_use: is_waiting.then(|| self.in_use.clone()),
            changed_from: version.filter(|_| self.is_gone && !is_waiting),
            is_removed: false,
        }
    }
}

impl OfSource {
    /// Adds each vulnerability that no installed package has, but an old version in use. `known` are all packages of the source.
    pub fn add_restarts(&mut self, earlier: &Self, known: &[&Known], now: &str) {
        let mut found: BTreeMap<(String, FindingState), Finding> = BTreeMap::new();
        for one in known {
            for old in uses_of(one) {
                let mut places = BTreeMap::new();
                for (id, finding) in old.findings(one, known, earlier, now) {
                    if self.findings.contains_key(&id) {
                        continue;
                    }
                    let state = finding.fix.state();
                    let place = *places.entry(state).or_insert_with(|| {
                        self.packages.push(old.place(state));
                        self.packages.len() - 1
                    });
                    let all = found.entry((id, state)).or_insert_with(|| finding.clone());
                    all.severity = all.severity.max(finding.severity);
                    let scores = [all.score, finding.score].into_iter().flatten();
                    all.score = scores.max_by(f64::total_cmp);
                    all.is_exploited |= finding.is_exploited;
                    all.fix = all.fix.max(finding.fix);
                    all.places.push(place);
                }
            }
        }
        // An open one comes first in the order of the states, and it is the one that stays.
        for ((id, _), finding) in found {
            self.findings.entry(id).or_insert(finding);
        }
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

/// The earlier Findings that a change of this package closed, for an old version without an answer.
/// NOTE: with the same installed version as before, only new data can have closed a Finding, and then it ends.
fn is_closed_by_change(earlier: &OfSource, old: &Finding, installed: &Named) -> bool {
    earlier.places_of(old).any(|had| {
        let own = &had.installed;
        let is_same = own.name == installed.name && own.architecture == installed.architecture;
        let is_waiting = old.fix == Fix::Installed;
        is_same && (is_waiting || had.vulnerable_version() != installed.version)
    })
}
