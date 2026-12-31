//! What changed between two evaluations of a Machine: one group for each pair of states below a source package.

use std::collections::{BTreeMap, BTreeSet};

use super::Error;
use super::finding::{Finding, Findings};
use super::lists::{Digest, Entry, Lists};
use super::state::FindingState;

/// The Findings of one source package that changed their state in the same way together. `None` is no Finding.
#[derive(Debug, PartialEq)]
pub struct Change<'a> {
    pub source: &'a str,
    pub old_state: Option<FindingState>,
    pub new_state: Option<FindingState>,
    pub list: Digest,
}

pub fn changes<'a>(
    earlier: &'a Findings,
    now: &'a Findings,
    lists: &mut Lists,
) -> Result<Vec<Change<'a>>, Error> {
    let find = |all: &'a Findings, source: &str, id: &str| all.get(source)?.findings.get(id);
    let mut groups: BTreeMap<_, Vec<Entry>> = BTreeMap::new();
    let names = |all: &'a Findings| {
        all.iter()
            .flat_map(|(source, one)| one.findings.keys().map(move |id| (source, id)))
    };
    for (source, id) in names(earlier).chain(names(now)).collect::<BTreeSet<_>>() {
        let (old, new) = (find(earlier, source, id), find(now, source, id));
        let state = |one: Option<&Finding>| one.map(|one| one.state);
        if let Some(finding) = new.or(old).filter(|_| state(old) != state(new)) {
            let group = groups.entry((source, state(old), state(new))).or_default();
            group.push(Entry::of(id, finding));
        }
    }
    let change = |((source, old_state, new_state), entries): (_, Vec<Entry>)| {
        let source: &String = source;
        Ok(Change {
            source,
            old_state,
            new_state,
            list: lists.add(&entries)?,
        })
    };
    groups.into_iter().map(change).collect()
}

#[cfg(test)]
mod tests {
    use super::super::finding::OfSource;
    use super::super::fix::Fix;
    use super::*;

    #[test]
    fn each_pair_of_states_is_a_change_of_its_own() {
        let finding = |fix: Fix| Finding {
            severity: crate::vulndata::Severity::High,
            score: None,
            is_exploited: false,
            fix,
            state: fix.state(),
            since: String::new(),
            came_back: false,
            places: Vec::new(),
        };
        let findings = |all: &[(&str, Fix)]| {
            let findings = all
                .iter()
                .map(|(id, fix)| ((*id).to_owned(), finding(*fix)));
            let of_source = OfSource {
                packages: Vec::new(),
                findings: findings.collect(),
            };
            Findings::from([("a".to_owned(), of_source)])
        };
        let before = findings(&[
            ("CVE-1", Fix::Available),
            ("CVE-2", Fix::Available),
            ("CVE-3", Fix::Installed),
            ("CVE-4", Fix::Available),
            ("CVE-5", Fix::Installed),
        ]);
        let now = findings(&[
            ("CVE-1", Fix::Installed),
            ("CVE-2", Fix::Installed),
            ("CVE-4", Fix::Held),
            ("CVE-5", Fix::Available),
            ("CVE-6", Fix::Held),
        ]);
        let mut lists = Lists::default();
        let changes = changes(&before, &now, &mut lists).unwrap();
        let mut expected = Vec::new();
        let (open, restart) = (FindingState::Open, FindingState::RestartNeeded);
        for (old_state, new_state, all) in [
            (None, Some(open), &["CVE-6"][..]),
            (Some(open), Some(restart), &["CVE-1", "CVE-2"]),
            (Some(restart), None, &["CVE-3"]),
            (Some(restart), Some(open), &["CVE-5"]),
        ] {
            // The entry of a Finding that ended is the last one that Infra had.
            let from = if new_state.is_some() { &now } else { &before };
            let entries = all.iter().map(|id| Entry::of(id, &from["a"].findings[*id]));
            expected.push(Change {
                source: "a",
                old_state,
                new_state,
                list: lists.add(&entries.collect::<Vec<_>>()).unwrap(),
            });
        }
        assert_eq!(changes, expected);
    }
}
