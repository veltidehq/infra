//! The end of a Finding and its way back. A Finding is Fixed only when the Machine shows that each version that had the vulnerability is
//! gone, and Confirmed only after 24 hours of reports.

use std::collections::BTreeSet;

use super::finding::{Finding, Findings, InUse, Named, OfSource, Place};
use super::fix::{Fix, Known};
use super::state::FindingState;
use crate::inventory::{Restart, Software, was_kernel};
use crate::machines::Proof;

/// The name, the architecture and the version of each package that counts now, installed or in use.
pub type Present<'a> = BTreeSet<(&'a str, &'a str, &'a str)>;

/// `known` are all packages of the Machine, because an update can come from another source. A kernel that only lies on the disk does not
/// count.
pub fn present<'a>(known: &'a [Known]) -> Present<'a> {
    let mut present = Present::new();
    for one in known {
        let package = &one.installed.package;
        let mut add = |version: &'a str| {
            present.insert((&package.name, &package.architecture, version));
        };
        if !one.installed.is_unused_kernel() {
            add(&package.version);
        }
        for version in one
            .old_versions
            .iter()
            .filter_map(|old| old.in_use.version.as_deref())
        {
            add(version);
        }
    }
    present
}

impl Place {
    /// The version that had the vulnerability. `None` when nobody ever knew it.
    fn had(&self) -> Option<&str> {
        let own = self.in_use.is_none().then_some(&*self.installed.version);
        let in_use = self.in_use.as_ref().and_then(InUse::known_version);
        self.changed_from.as_deref().or(in_use).or(own)
    }

    fn is_present(&self, present: &Present) -> bool {
        let Named {
            name, architecture, ..
        } = &self.installed;
        self.had()
            .is_some_and(|had| present.contains(&(name, architecture, had)))
    }

    /// The package that had the vulnerability, for a Finding that ended.
    fn last(&self) -> Option<Self> {
        let version = self.had()?.to_owned();
        let installed = Named {
            version,
            ..self.installed.clone()
        };
        Some(Self::of(installed))
    }
}

impl Finding {
    fn ended(&self, state: FindingState, now: &str, places: Vec<usize>) -> Self {
        Self {
            fix: Fix::Installed,
            state,
            since: now.to_owned(),
            came_back: false,
            places,
            ..self.clone()
        }
    }
}

impl OfSource {
    /// Only the Findings that did not end.
    pub fn without_ended(&self) -> Self {
        let findings = self.findings.iter();
        let findings = findings.filter(|(_, one)| !one.state.has_ended());
        Self {
            packages: self.packages.clone(),
            findings: findings
                .map(|(id, one)| (id.clone(), one.clone()))
                .collect(),
        }
    }

    fn add_places(&mut self, places: impl IntoIterator<Item = Place>) -> Vec<usize> {
        let mut all = BTreeSet::new();
        for place in places {
            let known = self.packages.iter().position(|one| *one == place);
            all.insert(known.unwrap_or_else(|| {
                self.packages.push(place);
                self.packages.len() - 1
            }));
        }
        all.into_iter().collect()
    }

    /// A package that this source lost keeps its Findings while a process uses it, and while nobody knows if one does. `all` are all
    /// packages of the Machine. NOTE: nobody knows the source of a removed package any more, so no answer says which version has what.
    pub fn keep_removed(
        &mut self,
        earlier: &Self,
        source: &str,
        all: &[Known],
        software: &Software,
    ) {
        let uses = |had: &Place| -> Vec<Place> {
            let Named {
                name, architecture, ..
            } = &had.installed;
            // The use of a kernel is known without a process.
            if was_kernel(&software.system, name, source) {
                return Vec::new();
            }
            let place = |version: Option<&String>, restart: &Restart| Place {
                in_use: Some(InUse {
                    version: version.cloned(),
                    restart: restart.clone(),
                }),
                changed_from: had.had().map(str::to_owned),
                is_removed: true,
                ..had.clone()
            };
            let mut same = all.iter().filter(|one| {
                let package = &one.installed.package;
                package.name == *name && package.architecture == *architecture
            });
            if let Some(now) = same.next() {
                // The rule of `restarts.rs` is for each package of this source.
                let is_moved = now.source.name != source;
                let old = now.old_versions.iter().filter(|_| is_moved);
                let old = old.filter(|old| {
                    let version = old.in_use.version.as_deref();
                    version.is_none() || version == had.had()
                });
                return old
                    .map(|old| Place {
                        installed: Named::from(&now.installed.package),
                        is_removed: false,
                        ..place(old.in_use.version.as_ref(), &old.in_use.restart)
                    })
                    .collect();
            }
            let key = (name.clone(), architecture.clone());
            if let Some(own) = software.removed_in_use.get(&key) {
                let own = own.iter();
                return own
                    .map(|one| place(one.version.as_ref(), &one.restart))
                    .collect();
            }
            if software.are_removed_packages_known {
                return Vec::new();
            }
            vec![place(None, &Restart::unknown())]
        };
        let of_places: Vec<_> = earlier.packages.iter().map(uses).collect();
        if of_places.iter().all(Vec::is_empty) {
            return;
        }
        for (id, old) in &earlier.findings {
            let own = old.places.iter().filter_map(|place| of_places.get(*place));
            let own: Vec<_> = own.flatten().cloned().collect();
            let known = self.findings.get(id);
            if own.is_empty() || known.is_some_and(|one| one.fix != Fix::Installed) {
                continue;
            }
            let own = self.add_places(own);
            let waiting = self.findings.entry(id.clone()).or_insert_with(|| Finding {
                fix: Fix::Installed,
                places: Vec::new(),
                ..old.clone()
            });
            waiting.places.extend(own);
        }
    }

    /// Without the version of an old one in use, its place gets the last one that somebody knew.
    fn remember(&mut self, earlier: &Self) {
        let is_unknown = |place: &Place| {
            let version = place.in_use.as_ref().map(InUse::known_version);
            version == Some(None) && place.changed_from.is_none()
        };
        let unknown: Vec<_> = self.packages.iter().map(is_unknown).collect();
        if !unknown.contains(&true) {
            return;
        }
        let mut findings = std::mem::take(&mut self.findings);
        for (id, finding) in &mut findings {
            let Some(old) = earlier.findings.get(id) else {
                continue;
            };
            for place in &mut finding.places {
                if unknown.get(*place) != Some(&true) {
                    continue;
                }
                let mut known = self.packages[*place].clone();
                let is_same = |had: &&Place| {
                    had.installed.name == known.installed.name
                        && had.installed.architecture == known.installed.architecture
                };
                let had = earlier.places_of(old).filter(is_same).find_map(Place::had);
                if let Some(had) = had.map(str::to_owned) {
                    known.changed_from = Some(had);
                    *place = self.add_places([known])[0];
                }
            }
        }
        self.findings = findings;
    }

    /// Decides about each earlier Finding, after the answers and the uses gave the ones that the Machine has now. `earlier` also has
    /// the ended ones, and `known` are all installed packages of this source.
    pub fn conclude(
        &mut self,
        earlier: &Self,
        known: &[&Known],
        present: &Present,
        proof: &Proof,
        now: &str,
    ) {
        self.remember(earlier);
        for finding in self.findings.values_mut() {
            finding.state = finding.fix.state();
        }
        let has_each_answer = known.iter().all(|one| one.vulnerabilities.is_some());
        let is_confirmed = |old: &Finding| {
            has_each_answer && !proof.is_in_conflict && proof.confirmed.contains(&old.since)
        };
        for (id, old) in &earlier.findings {
            if let Some(finding) = self.findings.get_mut(id) {
                finding.came_back = old.came_back || old.state.has_ended();
                continue;
            }
            let mut places = earlier.places_of(old);
            // The version is still there, so only the answer changed, and that proves no fix.
            if !old.state.has_ended() && places.any(|place| place.is_present(present)) {
                continue;
            }
            let places = earlier.places_of(old);
            let finding = match old.state {
                FindingState::Open | FindingState::RestartNeeded if !proof.is_in_conflict => {
                    let places = self.add_places(places.filter_map(Place::last));
                    old.ended(FindingState::Fixed, now, places)
                }
                FindingState::Fixed if is_confirmed(old) => {
                    let places = self.add_places(places.cloned());
                    old.ended(FindingState::Confirmed, now, places)
                }
                _ => Finding {
                    places: self.add_places(places.cloned()),
                    ..old.clone()
                },
            };
            self.findings.insert(id.clone(), finding);
        }
    }
}

/// The dates of the fixes that a report can confirm.
pub fn fixed_dates(findings: &Findings) -> BTreeSet<&str> {
    let all = findings.values().flat_map(|one| one.findings.values());
    let fixed = all.filter(|one| one.state == FindingState::Fixed);
    fixed.map(|one| one.since.as_str()).collect()
}

/// The Findings of a Machine after its end. Nothing proves a fix then, so an open one is never Fixed.
pub fn closed(earlier: &Findings, now: &str) -> Findings {
    let of_source = |(source, earlier): (&String, &OfSource)| {
        let mut closed = OfSource::default();
        for (id, old) in &earlier.findings {
            let places = earlier.places_of(old).filter_map(Place::last);
            let places = closed.add_places(places);
            let finding = if old.state == FindingState::Closed {
                Finding {
                    places,
                    ..old.clone()
                }
            } else {
                old.ended(FindingState::Closed, now, places)
            };
            closed.findings.insert(id.clone(), finding);
        }
        (source.clone(), closed)
    };
    earlier.iter().map(of_source).collect()
}
