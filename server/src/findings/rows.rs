//! The form of the Findings in the database: one row for each source package, state and date, with its packages and a shared list.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::PgExecutor;
use sqlx::types::Json;
use uuid::Uuid;

use super::Error;
use super::finding::{Finding, Findings, OfSource, Place};
use super::lists::{Digest, Entry, Lists};
use super::state::FindingState;

const FINDINGS: &str = "SELECT finding.source_package, finding.state,
        to_char(finding.since AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
        finding.packages, list.digest, list.findings
    FROM findings.findings AS finding JOIN findings.lists AS list ON list.id = finding.list_id
    WHERE finding.machine_id = $1 ORDER BY finding.source_package, finding.since";

/// The source package of a row, its state in the word of the database, and its date.
pub type Key = (String, String, String);
pub type Rows = BTreeMap<Key, (Vec<Place>, Digest)>;

/// The rows of one source package by their state and their date.
type OwnRows<'a> = BTreeMap<(FindingState, &'a str), (Vec<Place>, Vec<Entry>)>;

/// The Findings of a Machine, and the rows from which they come.
pub async fn load(database: impl PgExecutor<'_>, machine: Uuid) -> Result<(Findings, Rows), Error> {
    type Row = (
        String,
        String,
        String,
        Json<Vec<Place>>,
        Digest,
        Json<Vec<Entry>>,
    );
    let saved: Vec<Row> = sqlx::query_as(FINDINGS)
        .bind(machine)
        .fetch_all(database)
        .await?;
    let (mut findings, mut rows) = (Findings::new(), Rows::new());
    for (source, state, since, Json(packages), digest, Json(entries)) in saved {
        let known = FindingState::read(&state)
            .ok_or_else(|| Error::Database("a saved row is not readable".to_owned()))?;
        let of_source = findings.entry(source.clone()).or_default();
        of_source.add(known, &since, &packages, entries);
        rows.insert((source, state, since), (packages, digest));
    }
    Ok((findings, rows))
}

impl OfSource {
    /// Adds the Findings of one row.
    fn add(&mut self, state: FindingState, since: &str, packages: &[Place], entries: Vec<Entry>) {
        let start = self.packages.len();
        self.packages.extend_from_slice(packages);
        for entry in entries {
            let places = if entry.places.is_empty() {
                (0..packages.len()).collect()
            } else {
                entry.places
            };
            let finding = Finding {
                severity: entry.severity,
                score: entry.score,
                is_exploited: entry.is_exploited,
                fix: entry.fix,
                state,
                since: since.to_owned(),
                came_back: entry.came_back,
                is_closed_by_data: entry.is_closed_by_data,
                lacks_answer: entry.lacks_answer,
                places: places.into_iter().map(|place| start + place).collect(),
            };
            self.findings.insert(entry.id, finding);
        }
    }

    /// The rows with their packages and their entries, by the state and the date.
    fn rows(&self) -> OwnRows<'_> {
        let mut of_dates: BTreeMap<_, Vec<(&String, &Finding)>> = BTreeMap::new();
        for (id, finding) in &self.findings {
            of_dates
                .entry((finding.state, finding.since.as_str()))
                .or_default()
                .push((id, finding));
        }
        let row = |(key, findings): (_, Vec<(&String, &Finding)>)| {
            let packages_of = |finding: &Finding| -> BTreeSet<_> {
                let places = finding.places.iter();
                places
                    .filter_map(|place| self.packages.get(*place))
                    .collect()
            };
            // In the order of their names, so that another order in a report changes no row.
            let used: BTreeSet<_> = findings
                .iter()
                .flat_map(|(_, one)| packages_of(one))
                .collect();
            let entry = |(id, finding): (&String, &Finding)| {
                let own = packages_of(finding);
                let places = used
                    .iter()
                    .enumerate()
                    .filter(|(_, one)| own.contains(*one));
                let places: Vec<_> = places.map(|(place, _)| place).collect();
                let has_all = places.len() == used.len();
                Entry {
                    places: if has_all { Vec::new() } else { places },
                    ..Entry::of(id, finding)
                }
            };
            let entries = findings.into_iter().map(entry).collect();
            (key, (used.into_iter().cloned().collect(), entries))
        };
        of_dates.into_iter().map(row).collect()
    }
}

pub fn rows_of(findings: &Findings, lists: &mut Lists) -> Result<Rows, Error> {
    let mut rows = Rows::new();
    for (source, of_source) in findings {
        for ((state, since), (packages, entries)) in of_source.rows() {
            let digest = lists.add(&entries)?;
            let key = (source.clone(), state.word().to_owned(), since.to_owned());
            rows.insert(key, (packages, digest));
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::super::evaluate::tests::planted::{BEFORE, LIBSSL, Machine, OPENSSL, assessed};
    use super::*;

    #[test]
    fn a_finding_that_needs_a_restart_has_a_row_of_its_own() {
        let machine = Machine::default()
            .with(["libssl3t64", "3.0-2", "openssl"], assessed(&["CVE-1"]))
            .in_use("3.0-1", &["nginx.service"], assessed(&["CVE-1", "CVE-2"]));
        let findings = machine.before();
        let rows = findings["openssl"].rows();
        let keys: Vec<_> = rows.keys().copied().collect();
        let states = [FindingState::Open, FindingState::RestartNeeded];
        assert_eq!(keys, states.map(|state| (state, BEFORE)));
        let mut again = OfSource::default();
        for ((state, since), (packages, entries)) in &rows {
            let packages = serde_json::to_string(packages).unwrap();
            again.add(
                *state,
                since,
                &serde_json::from_str::<Vec<Place>>(&packages).unwrap(),
                entries.clone(),
            );
        }
        assert_eq!(
            again.findings.keys().collect::<Vec<_>>(),
            ["CVE-1", "CVE-2"]
        );
        let waiting = &again.findings["CVE-2"];
        assert_eq!(waiting.fix, super::super::fix::Fix::Installed);
        let restart = again.restart_of(waiting).unwrap();
        assert_eq!(restart.services.iter().collect::<Vec<_>>(), ["nginx"]);
        assert_eq!(
            again.old_versions_of(waiting).collect::<Vec<_>>(),
            ["3.0-1"]
        );
        assert_eq!(again.restart_of(&again.findings["CVE-1"]), None);
    }

    /// Story 2.6 saved these rows, and a Machine that does not report keeps them.
    #[test]
    fn a_restart_from_before_the_kernels_is_still_readable() {
        let places = r#"[{"name": "libssl3t64", "version": "3.0-2", "architecture": "amd64", "in_use":
            {"version": "3.0-1", "restart": {"needs": "service_restart", "services": ["nginx"], "others": []}}}]"#;
        let places: Vec<Place> = serde_json::from_str(places).unwrap();
        assert!(!places[0].in_use.as_ref().unwrap().restart.is_old_kernel);
    }

    #[test]
    fn each_finding_has_its_own_packages_again_after_the_database() {
        let first = Machine::default()
            .with(OPENSSL, assessed(&["CVE-1", "CVE-2"]))
            .with(LIBSSL, assessed(&["CVE-2", "CVE-3"]));
        let before = first.before();
        // Another date is another row.
        let findings = Machine::default()
            .with(OPENSSL, assessed(&["CVE-1", "CVE-2", "CVE-4"]))
            .with(LIBSSL, assessed(&["CVE-2", "CVE-3"]))
            .evaluate(&before)
            .findings;
        let rows = findings["openssl"].rows();
        assert_eq!(rows.len(), 2);
        let mut again = OfSource::default();
        for ((state, since), (packages, entries)) in &rows {
            // As the database keeps it.
            let entries = serde_json::to_string(entries).unwrap();
            again.add(
                *state,
                since,
                packages,
                serde_json::from_str(&entries).unwrap(),
            );
        }
        assert_eq!(rows.keys().next(), Some(&(FindingState::Open, BEFORE)));
        let named = |of_source: &OfSource, id: &str| -> Vec<String> {
            let places = of_source.findings[id].places.iter();
            let mut names: Vec<_> = places
                .map(|&place| of_source.packages[place].installed.name.clone())
                .collect();
            names.sort();
            names
        };
        for (id, expected) in [
            ("CVE-1", &["openssl"][..]),
            ("CVE-2", &["libssl3t64", "openssl"]),
            ("CVE-3", &["libssl3t64"]),
            ("CVE-4", &["openssl"]),
        ] {
            assert_eq!(named(&again, id), expected, "{id}");
            let since = &findings["openssl"].findings[id].since;
            assert_eq!(&again.findings[id].since, since, "{id}");
        }
    }
}
