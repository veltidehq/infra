//! Where the fix of a Finding is, in one of six words, and which Findings each offered update closes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::finding::Findings;
use crate::inventory::{Installed, OldInUse};
use crate::vulndata::{FixState, SourceInData, Vulnerability};

/// Where the fix is, for all packages of the Finding together.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Fix {
    /// Only a process still uses the old version. The first word, because each other one is worse.
    Installed,
    Available,
    Held,
    NotInSources,
    NotReleased,
    Refused,
}

impl Fix {
    /// As the database and the contract have it.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Available => "available",
            Self::Held => "held",
            Self::NotInSources => "not_in_sources",
            Self::NotReleased => "not_released",
            Self::Refused => "refused",
        }
    }
}

/// An offered version, for all installed versions of one package.
#[derive(Clone, Debug, PartialEq)]
pub struct Update {
    pub name: String,
    pub architecture: String,
    pub installed_versions: Vec<String>,
    pub offered_version: String,
    pub is_held: bool,
    pub is_assessed: bool,
    pub source: String,
    /// The IDs of the Findings of `source` that this version does not have any more.
    pub closes: Vec<String>,
}

/// An installed package with what the data says about it and about its offer.
pub struct Known<'a> {
    pub installed: &'a Installed,
    pub source: SourceInData,
    /// `None` without an answer.
    pub vulnerabilities: Option<&'a [Vulnerability]>,
    pub offered: Option<&'a [Vulnerability]>,
    pub old_versions: Vec<OldVersion<'a>>,
    /// Whether the kernel of the next start has an answer, also when it comes from another source.
    pub is_next_answered: bool,
}

/// An old version that a process still uses, with what the data says about it.
pub struct OldVersion<'a> {
    pub in_use: &'a OldInUse,
    /// `None` without an answer, for example when nobody knows the version.
    pub vulnerabilities: Option<&'a [Vulnerability]>,
}

impl Known<'_> {
    pub fn is_offer_answered(&self) -> bool {
        self.installed.offer_of_vendor().is_none() || self.offered.is_some()
    }

    fn is_fixed_by_offer(&self, id: &str) -> bool {
        self.offered.is_some_and(|list| !has(list, id))
    }
}

pub fn has(list: &[Vulnerability], id: &str) -> bool {
    list.binary_search_by(|one| one.id.as_str().cmp(id)).is_ok()
}

/// For a kernel, a new version is often another package, so one version without the vulnerability is sufficient.
/// NOTE: only of a package that brings the kernel. Another one of this source, for example a tool, can have an update alone.
pub fn fix(known: &[&Known], places: &[usize], id: &str, of_vendor: FixState) -> Fix {
    let offers = |one: &&&Known| one.is_fixed_by_offer(id);
    let is_free = |one: &&Known| !one.installed.package.is_held;
    let mut kernels = known.iter().filter(|one| one.source.is_kernel).peekable();
    let (is_fixed, is_available) = if kernels.peek().is_some() {
        let is_clean = |one: &&Known| one.vulnerabilities.is_some_and(|list| !has(list, id));
        let has_other = kernels.clone().any(is_clean);
        let mut fixes = kernels.filter(offers).copied();
        let is_offered = fixes.clone().next().is_some();
        (
            has_other || is_offered,
            has_other || fixes.any(|one| is_free(&one)),
        )
    } else {
        let mut own = places.iter().filter_map(|place| known.get(*place));
        (own.clone().all(|one| offers(&one)), own.all(is_free))
    };
    match (is_fixed, is_available, of_vendor) {
        (true, true, _) => Fix::Available,
        (true, false, _) => Fix::Held,
        (false, _, FixState::Fixed) => Fix::NotInSources,
        (false, _, FixState::WontFix) => Fix::Refused,
        (false, _, FixState::NotFixed | FixState::Unknown) => Fix::NotReleased,
    }
}

pub fn updates(known: &[Known], findings: &Findings) -> Vec<Update> {
    let mut by_package: BTreeMap<_, Vec<&Known>> = BTreeMap::new();
    for one in known.iter().filter(|one| one.installed.offer.is_some()) {
        let package = &one.installed.package;
        by_package
            .entry((&package.name, &package.architecture))
            .or_default()
            .push(one);
    }
    let update = |((name, architecture), installed): ((&String, &String), Vec<&Known>)| {
        // Several versions of a package can be installed, and only some of them are from the vendor.
        let assessed = installed.iter().find(|one| one.offered.is_some());
        let one = assessed.or(installed.first())?;
        let offer = one.installed.offer.as_ref()?;
        let of_source = findings.get(&one.source.name);
        let closes = of_source.into_iter().flat_map(|of_source| {
            let is_same = |place: &usize| {
                let package = of_source.packages.get(*place);
                let package = package.map(|has| &has.installed);
                package.is_some_and(|has| has.name == *name && has.architecture == *architecture)
            };
            let closed = of_source.findings.iter().filter(move |(id, finding)| {
                let is_reached = one.source.is_kernel || finding.places.iter().any(is_same);
                // Another package can have it too, and then this update alone closes nothing.
                let has_fix = matches!(finding.fix, Fix::Available | Fix::Held);
                is_reached && has_fix && one.is_fixed_by_offer(id)
            });
            closed.map(|(id, _)| id.clone())
        });
        let versions = installed
            .iter()
            .map(|one| one.installed.package.version.clone());
        Some(Update {
            name: name.clone(),
            architecture: architecture.clone(),
            installed_versions: versions.collect(),
            offered_version: offer.package.version.clone(),
            is_held: installed.iter().any(|one| one.installed.package.is_held),
            is_assessed: one.offered.is_some(),
            source: one.source.name.clone(),
            closes: closes.collect(),
        })
    };
    by_package.into_iter().filter_map(update).collect()
}

#[cfg(test)]
mod tests;
