//! The forms of the answers for the page Findings and for Home, as the contract has them.

use serde::Serialize;
use uuid::Uuid;

use super::accepted::AcceptedRisk;
use super::browse::{Counts, Place};
use super::forms::Fixes;
use super::groups::Group;
use super::moment::Machine;
use super::overview::Numbers;
use super::returned::ReturnedRisk;

#[derive(Serialize)]
pub struct ByVulnerability<'a> {
    pub counts: Counts,
    /// `None` for a list that leaves none out.
    pub accepted_count: Option<usize>,
    pub systems: Vec<ShownSystem<'a>>,
    pub machines: MachineCounts,
    #[serde(flatten)]
    pub place: Place,
    pub groups: Vec<ShownGroup<'a>>,
}

#[derive(Serialize)]
pub struct ByMachine<'a> {
    pub counts: Counts,
    pub accepted_count: Option<usize>,
    pub systems: Vec<ShownSystem<'a>>,
    pub machines: MachineCounts,
    #[serde(flatten)]
    pub place: Place,
    pub rows: Vec<MachineRow<'a>>,
}

#[derive(Serialize)]
pub struct Summary<'a> {
    pub counts: Counts,
    pub exploited_count: usize,
    pub severities: Vec<OfSeverity>,
    /// Always there, because the Main List leaves the accepted ones out.
    pub accepted_count: Option<usize>,
    pub machines: MachineCounts,
    pub groups: Vec<ShownGroup<'a>>,
}

#[derive(Serialize)]
pub struct OfSeverity {
    pub severity: &'static str,
    pub finding_count: usize,
}

/// A system that a Machine has, for the filter.
#[derive(Serialize)]
pub struct ShownSystem<'a> {
    pub id: String,
    pub system: &'a str,
    pub release: &'a str,
    pub machine_count: usize,
}

/// For the whole install, not for the filter.
#[derive(Serialize)]
pub struct MachineCounts {
    pub all: usize,
    pub not_assessed: usize,
    pub waiting: usize,
}

#[derive(Serialize)]
pub struct ShownGroup<'a> {
    pub group: Group,
    pub count: usize,
    pub more: usize,
    pub rows: Vec<ShownRow<'a>>,
}

/// One of the two parts is `None`.
#[derive(Serialize)]
pub struct ShownRow<'a> {
    pub source_package: &'a str,
    pub vulnerability: Option<ShownVulnerability<'a>>,
    pub many: Option<Many>,
}

#[derive(Serialize)]
pub struct Many {
    pub count: usize,
    pub machine_count: usize,
    pub fixes: Fixes,
}

#[derive(Serialize)]
pub struct ShownVulnerability<'a> {
    pub id: &'a str,
    pub severity: &'static str,
    pub score: Option<f64>,
    pub is_exploited: bool,
    pub source_packages: Vec<&'a str>,
    pub machine_count: usize,
    pub fixes: Fixes,
    /// The decision that ends first, among the Findings that count.
    pub accepted_risk: Option<&'a AcceptedRisk>,
    pub accepted_risk_count: usize,
    /// The newest one, among the Findings that count.
    pub returned_risk: Option<&'a ReturnedRisk>,
    /// The Machines with the same day and the same cause.
    pub returned_machine_count: usize,
}

#[derive(Serialize)]
pub struct MachineRow<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub system: Option<&'a str>,
    pub release: Option<&'a str>,
    /// Only for a closed Finding. Such a Machine has no page.
    pub is_removed: bool,
    pub finding_count: usize,
    pub attention_count: usize,
}

impl<'a> From<(&'a Machine, Numbers)> for MachineRow<'a> {
    fn from((machine, numbers): (&'a Machine, Numbers)) -> Self {
        let release = machine.release.as_ref();
        Self {
            id: machine.id,
            name: &machine.name,
            system: release.map(|one| &*one.system),
            release: release.map(|one| &*one.release),
            is_removed: machine.is_removed,
            finding_count: numbers.findings,
            attention_count: numbers.attention,
        }
    }
}
