//! The forms of the offered updates of a Machine, each one with the Findings that it closes.

use std::collections::BTreeMap;

use serde::Serialize;

use super::accepted;
use super::finding::Findings;
use super::forms::{Finding, few};
use super::groups::{MOST_ROWS, Shown, Wanted};
use super::lists::Entry;
use super::saved::SavedUpdate;
use super::state::NOW;
use crate::inventory::PackageLists;
use crate::machines::Wait;

#[derive(Serialize)]
pub struct Updates<'a> {
    updates: Option<Vec<Update<'a>>>,
    missing: Option<String>,
    lists_from: Option<String>,
    are_lists_old: bool,
}

#[derive(Serialize)]
pub struct Update<'a> {
    name: &'a str,
    architecture: &'a str,
    installed_versions: &'a [String],
    offered_version: &'a str,
    is_held: bool,
    is_assessed: bool,
    finding_count: usize,
    /// `None` when there are more than `MOST_ROWS`.
    findings: Option<Vec<Finding<'a>>>,
}

/// The Findings of a source package that an update closes, in the order of the page. Also the accepted ones, because
/// the update closes them too.
pub fn closed_by<'a>(
    findings: &'a Findings,
    accepted: &'a accepted::OfMachine,
    update: &SavedUpdate,
    list: &[Entry],
) -> Vec<Shown<'a>> {
    let source = &update.source_package;
    let of_source = findings.get(source);
    let shown = of_source
        .into_iter()
        .flat_map(|one| one.shown(source, accepted, Wanted::all(NOW)));
    // The lists are in the order of the IDs.
    let is_closed = |id: &str| list.binary_search_by(|one| one.id.as_str().cmp(id)).is_ok();
    shown.filter(|one| is_closed(one.id)).collect()
}

pub fn updates_answer<'a>(
    updates: Option<&'a [SavedUpdate]>,
    findings: &'a Findings,
    accepted: &'a accepted::OfMachine,
    lists: &BTreeMap<i64, Vec<Entry>>,
    known: PackageLists,
) -> Updates<'a> {
    let update = |one: &'a SavedUpdate| {
        let list = one.list_id.and_then(|id| lists.get(&id));
        let closed = || closed_by(findings, accepted, one, list.map_or(&[][..], Vec::as_slice));
        Update {
            name: &one.name,
            architecture: &one.architecture,
            installed_versions: &one.installed_versions,
            offered_version: &one.offered_version,
            is_held: one.is_held,
            is_assessed: one.is_assessed,
            finding_count: one.finding_count,
            findings: if one.finding_count > MOST_ROWS {
                None
            } else {
                few(closed(), &Wait::default())
            },
        }
    };
    Updates {
        updates: updates.map(|updates| updates.iter().map(update).collect()),
        missing: known.missing,
        lists_from: known.lists_from,
        are_lists_old: known.are_old,
    }
}
