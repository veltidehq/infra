//! The Findings of a package that has no answer now: they stay, because only an answer ends them. The same for a fix that was offered.

use super::finding::{Finding, Named, OfSource, Place};
use super::fix::{Fix, Known};
use crate::inventory::Gap;

/// Whether nobody can say that this package, which has no answer, lost what an earlier one had.
fn is_silent_about(now: &Known, had: &Named) -> bool {
    let package = &now.installed.package;
    let is_same = package.name == had.name && package.architecture == had.architecture;
    // With another version from somebody else, the vulnerable one of the vendor is gone.
    let is_replaced = now.installed.gap == Some(Gap::OtherSource) && package.version != had.version;
    is_same && !is_replaced
}

impl OfSource {
    /// While nobody knows each offer, a fix that was there stays, or the History would say that somebody took it away.
    pub fn last_known_fix(&self, id: &str, now: Fix) -> Fix {
        let was_offered = |fix: &Fix| matches!(fix, Fix::Available | Fix::Held);
        let had = self.findings.get(id).map(|one| one.fix);
        had.filter(|had| was_offered(had) && !was_offered(&now))
            .unwrap_or(now)
    }

    /// The place of a package without an answer, which remembers the version that had the vulnerability.
    fn silent_place(&mut self, place: usize, had: &[&Place]) -> usize {
        let now = &self.packages[place].installed;
        let is_same = |had: &&&Place| {
            had.installed.name == now.name && had.installed.architecture == now.architecture
        };
        let before = had.iter().find(is_same).map(|had| had.vulnerable_version());
        let Some(before) = before.filter(|before| *before != now.version) else {
            return place;
        };
        let changed = Place {
            changed_from: Some(before.to_owned()),
            ..Place::of(now.clone())
        };
        let known = self.packages.iter().position(|one| *one == changed);
        known.unwrap_or_else(|| {
            self.packages.push(changed);
            self.packages.len() - 1
        })
    }

    /// An earlier Finding stays with each package that had it and has no answer now.
    pub fn keep(&mut self, earlier: &Self, known: &[&Known]) {
        let is_kernel = known.iter().any(|one| one.source.is_kernel);
        // A kernel that only lies on the disk says nothing about the one that runs now.
        let in_use = known.iter().filter(|one| !one.installed.is_unused_kernel());
        let in_use: Vec<_> = in_use.map(|one| &one.installed.package).collect();
        let is_installed = |had: &&Named| {
            let mut packages = in_use.iter();
            packages.any(|one| one.name == had.name && one.architecture == had.architecture)
        };
        // The other ones have their own rule: the uses of an old version decide about them.
        let open = earlier.findings.iter();
        let open = open.filter(|(_, old)| old.fix != Fix::Installed);
        for (id, old) in open {
            let had: Vec<_> = earlier.places_of(old).collect();
            // A new version of a kernel has another name, and it can have the vulnerability too.
            let mut names = had.iter().map(|had| &had.installed);
            let is_new_kernel = is_kernel && !names.any(|had| is_installed(&had));
            let is_silent = |one: &Known| {
                let is_new = is_new_kernel && one.installed.gap.is_none();
                let had_it = || had.iter().any(|had| is_silent_about(one, &had.installed));
                one.vulnerabilities.is_none() && (is_new || had_it()) && one.counts(known, id)
            };
            let silent = known.iter().enumerate().filter(|(_, one)| is_silent(one));
            let silent: Vec<_> = silent.map(|(place, _)| place).collect();
            let silent = silent.into_iter();
            let silent: Vec<_> = silent.map(|place| self.silent_place(place, &had)).collect();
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
