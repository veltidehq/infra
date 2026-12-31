//! What changed in one step of an evaluation: one group below a source package for each pair of states with the same new values.

use std::collections::{BTreeMap, BTreeSet};

use super::Error;
use super::finding::{Finding, Findings};
use super::fix::Fix;
use super::lists::{Digest, Entry, Lists};
use super::state::FindingState;
use crate::vulndata::Severity;

/// The Findings of one source package that changed in the same way together. `None` is no Finding.
#[derive(Debug, PartialEq)]
pub struct Change<'a> {
    pub source: &'a str,
    pub old_state: Option<FindingState>,
    pub new_state: Option<FindingState>,
    pub values: Values,
    pub list: Digest,
}

/// The old and the new one of each value that is another one now. NOTE: a CVSS score that changes alone is no change.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct Values {
    pub fix: Option<(Fix, Fix)>,
    pub severity: Option<(Severity, Severity)>,
    pub is_exploited: Option<(bool, bool)>,
}

impl Values {
    fn between(old: &Finding, new: &Finding) -> Self {
        // An ended one has only the last values from before its end.
        if old.state.has_ended() || new.state.has_ended() {
            return Self::default();
        }
        // "Restart needed" always has the fix "installed", so there the states say it.
        let are_open = [old, new].map(|one| one.state) == [FindingState::Open; 2];
        Self {
            fix: other(old.fix, new.fix).filter(|_| are_open),
            severity: other(old.severity, new.severity),
            is_exploited: other(old.is_exploited, new.is_exploited),
        }
    }
}

fn other<T: PartialEq>(old: T, new: T) -> Option<(T, T)> {
    (old != new).then_some((old, new))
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
        let values = old
            .zip(new)
            .map_or_else(Values::default, |(old, new)| Values::between(old, new));
        let [old_state, new_state] = [old, new].map(|one| one.map(|one| one.state));
        let is_change = old_state != new_state || values != Values::default();
        if let Some(finding) = new.or(old).filter(|_| is_change) {
            let group = groups.entry((source, old_state, new_state, values));
            group.or_default().push(Entry::of(id, finding));
        }
    }
    let change = |((source, old_state, new_state, values), entries): (_, Vec<Entry>)| {
        let source: &String = source;
        Ok(Change {
            source,
            old_state,
            new_state,
            values,
            list: lists.add(&entries)?,
        })
    };
    groups.into_iter().map(change).collect()
}

#[cfg(test)]
mod tests {
    use super::super::finding::OfSource;
    use super::*;

    const OPEN: Option<FindingState> = Some(FindingState::Open);
    const RESTART: Option<FindingState> = Some(FindingState::RestartNeeded);
    const NOTHING: Values = Values {
        fix: None,
        severity: None,
        is_exploited: None,
    };

    fn finding(fix: Fix) -> Finding {
        Finding {
            severity: Severity::High,
            score: None,
            is_exploited: false,
            fix,
            state: fix.state(),
            since: String::new(),
            came_back: false,
            is_closed_by_data: false,
            lacks_answer: false,
            places: Vec::new(),
        }
    }

    fn findings(all: &[(&str, Finding)]) -> Findings {
        let findings = all.iter().map(|(id, one)| ((*id).to_owned(), one.clone()));
        let of_source = OfSource {
            packages: Vec::new(),
            findings: findings.collect(),
        };
        Findings::from([("a".to_owned(), of_source)])
    }

    type Expected<'a> = (
        Option<FindingState>,
        Option<FindingState>,
        Values,
        &'a [&'a str],
    );

    /// Each change as its states, its values and its IDs. An entry has the new values, or the last ones that Infra had.
    fn assert_changes(before: &Findings, now: &Findings, expected: &[Expected<'_>]) {
        let mut lists = Lists::default();
        let changes = changes(before, now, &mut lists).unwrap();
        let expected = expected.iter().map(|&(old_state, new_state, values, ids)| {
            let from = if new_state.is_some() { now } else { before };
            let entries = ids
                .iter()
                .map(|id| Entry::of(id, &from["a"].findings[*id]))
                .collect::<Vec<_>>();
            Change {
                source: "a",
                old_state,
                new_state,
                values,
                list: lists.add(&entries).unwrap(),
            }
        });
        assert_eq!(changes, expected.collect::<Vec<_>>());
    }

    #[test]
    fn each_pair_of_states_is_a_change_of_its_own() {
        let before = findings(&[
            ("CVE-1", finding(Fix::Available)),
            ("CVE-2", finding(Fix::Available)),
            ("CVE-3", finding(Fix::Installed)),
            ("CVE-4", finding(Fix::Held)),
            ("CVE-5", finding(Fix::Installed)),
        ]);
        let now = findings(&[
            ("CVE-1", finding(Fix::Installed)),
            ("CVE-2", finding(Fix::Installed)),
            ("CVE-4", finding(Fix::Held)),
            ("CVE-5", finding(Fix::Available)),
            ("CVE-6", finding(Fix::Held)),
        ]);
        let expected = [
            (None, OPEN, NOTHING, &["CVE-6"][..]),
            (OPEN, RESTART, NOTHING, &["CVE-1", "CVE-2"]),
            (RESTART, None, NOTHING, &["CVE-3"]),
            (RESTART, OPEN, NOTHING, &["CVE-5"]),
        ];
        assert_changes(&before, &now, &expected);
    }

    #[test]
    fn each_other_value_is_a_change_also_with_the_same_state() {
        let worse = |fix: Fix| Finding {
            severity: Severity::Critical,
            is_exploited: true,
            ..finding(fix)
        };
        let ended = |one: Finding| Finding {
            state: FindingState::Fixed,
            ..one
        };
        let before = findings(&[
            ("CVE-1", finding(Fix::NotReleased)),
            ("CVE-2", finding(Fix::NotReleased)),
            ("CVE-3", finding(Fix::NotReleased)),
            ("CVE-4", finding(Fix::NotReleased)),
            ("CVE-5", finding(Fix::NotReleased)),
            ("CVE-6", ended(finding(Fix::Installed))),
            ("CVE-7", ended(finding(Fix::Installed))),
        ]);
        let scored = Finding {
            score: Some(9.8),
            ..finding(Fix::NotReleased)
        };
        let now = findings(&[
            ("CVE-1", finding(Fix::Available)),
            ("CVE-2", finding(Fix::Available)),
            ("CVE-3", worse(Fix::NotReleased)),
            ("CVE-4", worse(Fix::Installed)),
            ("CVE-5", scored),
            ("CVE-6", ended(worse(Fix::Installed))),
            ("CVE-7", worse(Fix::Available)),
        ]);
        let fix = Values {
            fix: Some((Fix::NotReleased, Fix::Available)),
            ..NOTHING
        };
        let worse = Values {
            severity: Some((Severity::High, Severity::Critical)),
            is_exploited: Some((false, true)),
            ..NOTHING
        };
        let expected = [
            (OPEN, OPEN, worse, &["CVE-3"][..]),
            (OPEN, OPEN, fix, &["CVE-1", "CVE-2"]),
            // The state says that the fix is installed now.
            (OPEN, RESTART, worse, &["CVE-4"]),
            // It came back, so its old values are the ones from before its end.
            (Some(FindingState::Fixed), OPEN, NOTHING, &["CVE-7"]),
        ];
        assert_changes(&before, &now, &expected);
    }
}
