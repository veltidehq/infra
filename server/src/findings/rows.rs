//! The form of the Findings in the database: one row for each source package and date, with its packages and a shared list.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::PgExecutor;
use sqlx::types::Json;
use uuid::Uuid;

use super::Error;
use super::evaluate::{Finding, Findings, Named, OfSource};
use super::lists::{Digest, Entry, Lists};

const FINDINGS: &str = "SELECT finding.source_package,
        to_char(finding.open_since AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
        finding.packages, list.digest, list.findings
    FROM findings.findings AS finding JOIN findings.lists AS list ON list.id = finding.list_id
    WHERE finding.machine_id = $1 ORDER BY finding.source_package, finding.open_since";

/// A row by its source package and its date.
pub type Rows = BTreeMap<(String, String), (Vec<Named>, Digest)>;

/// The Findings of a Machine, and the rows from which they come.
pub async fn load(database: impl PgExecutor<'_>, machine: Uuid) -> Result<(Findings, Rows), Error> {
    type Row = (String, String, Json<Vec<Named>>, Digest, Json<Vec<Entry>>);
    let saved: Vec<Row> = sqlx::query_as(FINDINGS)
        .bind(machine)
        .fetch_all(database)
        .await?;
    let (mut findings, mut rows) = (Findings::new(), Rows::new());
    for (source, since, Json(packages), digest, Json(entries)) in saved {
        findings
            .entry(source.clone())
            .or_default()
            .add(&since, &packages, entries);
        rows.insert((source, since), (packages, digest));
    }
    Ok((findings, rows))
}

impl OfSource {
    /// Adds the Findings of one row.
    fn add(&mut self, since: &str, packages: &[Named], entries: Vec<Entry>) {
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
                open_since: since.to_owned(),
                places: places.into_iter().map(|place| start + place).collect(),
            };
            self.findings.insert(entry.id, finding);
        }
    }

    /// The rows with their packages and their entries, by the date.
    fn rows(&self) -> BTreeMap<&str, (Vec<Named>, Vec<Entry>)> {
        let mut of_dates: BTreeMap<&str, Vec<(&String, &Finding)>> = BTreeMap::new();
        for (id, finding) in &self.findings {
            of_dates
                .entry(&finding.open_since)
                .or_default()
                .push((id, finding));
        }
        let row = |(since, findings): (_, Vec<(&String, &Finding)>)| {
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
            (since, (used.into_iter().cloned().collect(), entries))
        };
        of_dates.into_iter().map(row).collect()
    }
}

pub fn rows_of(findings: &Findings, lists: &mut Lists) -> Result<Rows, Error> {
    let mut rows = Rows::new();
    for (source, of_source) in findings {
        for (since, (packages, entries)) in of_source.rows() {
            let digest = lists.add(&entries)?;
            rows.insert((source.clone(), since.to_owned()), (packages, digest));
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::super::evaluate::tests::planted::{BEFORE, LIBSSL, Machine, OPENSSL, assessed};
    use super::*;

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
        for (since, (packages, entries)) in &rows {
            // As the database keeps it.
            let entries = serde_json::to_string(entries).unwrap();
            again.add(since, packages, serde_json::from_str(&entries).unwrap());
        }
        assert_eq!(rows.keys().next(), Some(&BEFORE));
        let named = |of_source: &OfSource, id: &str| -> Vec<String> {
            let places = of_source.findings[id].places.iter();
            let mut names: Vec<_> = places
                .map(|&place| of_source.packages[place].name.clone())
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
            let since = &findings["openssl"].findings[id].open_since;
            assert_eq!(&again.findings[id].open_since, since, "{id}");
        }
    }
}
