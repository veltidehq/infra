//! What a Finding is: its vulnerability, its state and its packages. The database has the same parts in `rows.rs`.

use std::collections::BTreeMap;

use infra_protocol::Package;
use serde::{Deserialize, Serialize};

use super::fix::Fix;
use super::state::FindingState;
use crate::inventory::Restart;
use crate::vulndata::Severity;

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
    /// The version that had the vulnerability, when another one is installed now and has no answer yet, or when nobody knows the one in
    /// use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_from: Option<String>,
    /// Somebody removed the package, and a process still uses it, or nobody knows if one does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_removed: bool,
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
    /// `Installed` for each one that ended.
    pub fix: Fix,
    pub state: FindingState,
    /// The day when it opened, and after its end the day of the state. A time as the database gives it.
    pub since: String,
    /// It ended before and opened again.
    pub came_back: bool,
    /// Only for a Closed one: new data closed it, and not the end of its Machine.
    pub is_closed_by_data: bool,
    /// Only for a Fixed one: an installed package of its source has no answer, so nothing confirms it.
    pub lacks_answer: bool,
    pub places: Vec<usize>,
}

impl Place {
    pub const fn of(installed: Named) -> Self {
        Self {
            installed,
            in_use: None,
            changed_from: None,
            is_removed: false,
        }
    }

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

impl OfSource {
    /// The date of an earlier Finding, or `now` for a new one.
    pub fn since<'a>(&'a self, id: &str, now: &'a str) -> &'a str {
        self.findings.get(id).map_or(now, |one| &one.since)
    }

    pub fn places_of<'a>(&'a self, finding: &'a Finding) -> impl Iterator<Item = &'a Place> {
        let places = finding.places.iter();
        places.filter_map(|place| self.packages.get(*place))
    }

    /// The installed packages of one of these Findings. After its end, the last ones that had it.
    pub fn installed_of<'a>(&'a self, finding: &'a Finding) -> impl Iterator<Item = &'a Named> {
        let places = self.places_of(finding).filter(|place| !place.is_removed);
        places.map(|place| &place.installed)
    }

    /// The packages that somebody removed and that are still in use, or possibly are.
    pub fn removed_of<'a>(&'a self, finding: &'a Finding) -> impl Iterator<Item = &'a Named> {
        let places = self.places_of(finding).filter(|place| place.is_removed);
        places.map(|place| &place.installed)
    }
}
