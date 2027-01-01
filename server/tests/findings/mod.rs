//! What the pages of a Machine show after the match with the real Grype, and what Infra saves about each change.

use serde_json::Value;
use uuid::Uuid;

use crate::TestResult;
use crate::vulnerability_data::Site;
use crate::vulnerability_data::reported::package;

mod accepted;
mod accepted_ends;
mod accepted_lists;
mod browse;
mod changes;
mod closed;
mod confirmed;
mod data_changes;
mod data_first;
mod ended_by_person;
mod fixed;
mod kernel;
mod kernel_rpm;
mod longest_acceptance;
mod measured;
mod moved;
mod not_assessed;
mod offers;
mod one;
mod pages;
mod restart;
mod returned;
mod summary;
mod time;
mod updates;

const FOLLOWS: &str = "next_cursor";
/// Each change as `source: old to new, cause, number`, the oldest first. One vulnerability has its ID in place of the number.
const CHANGES: &str = "SELECT coalesce(string_agg(format('%s: %s to %s, %s, %s', source_package, coalesce(old_state, 'nothing'),
        coalesce(new_state, 'nothing'), cause, CASE jsonb_array_length(list.findings)
        WHEN 1 THEN list.findings #>> '{0,id}' ELSE jsonb_array_length(list.findings)::text END), '; ' ORDER BY change.id), '')
    FROM findings.changes AS change JOIN findings.lists AS list ON list.id = list_id WHERE machine_id = $1";

/// A package of Ubuntu whose source has the same version.
fn deb(name: &str, version: &str, source: &str) -> Value {
    package(name, version, [source, version], "Ubuntu")
}

/// Both packages of `openssl` in the first version of Ubuntu 24.04.
fn openssl(version: &str) -> [Value; 2] {
    ["openssl", "libssl3t64"].map(|name| deb(name, version, "openssl"))
}

const VULNERABLE: &str = "3.0.13-0ubuntu3";
const FIXED: &str = "3.0.13-0ubuntu3.7";

impl Site {
    async fn read(&mut self, machine: Uuid, path: &str) -> TestResult<Value> {
        let path = format!("/api/v1/machines/{machine}/{path}");
        let answer = self.browser.get(&path).await?;
        assert_eq!(answer.status, 200, "{path}: {answer:?}");
        answer.json()
    }

    /// What the list of the Machines says about one.
    async fn assessment(&mut self, machine: Uuid) -> TestResult<Value> {
        let answer = self.browser.get("/api/v1/machines").await?.json()?;
        let machines = answer["machines"].as_array().ok_or("no list")?;
        let mut found = machines
            .iter()
            .filter(|one| one["id"] == machine.to_string());
        Ok(found.next().ok_or("no Machine")?["assessment"].clone())
    }

    /// The state, the number of the Findings and whether the release ended.
    async fn short_assessment(&mut self, machine: Uuid) -> TestResult<String> {
        let one = self.assessment(machine).await?;
        let state = one["state"].as_str().ok_or("no state")?;
        let ended = if one["is_release_ended"] == true {
            ", ended"
        } else {
            ""
        };
        Ok(format!("{state} {}{ended}", one["finding_count"]))
    }

    /// Each row of the page Findings as `group source ID fix: packages`, or as `group source count` for many of them.
    async fn shown_findings(&mut self, machine: Uuid) -> TestResult<Vec<String>> {
        let answer = self.read(machine, "findings").await?;
        let mut shown = Vec::new();
        for group in answer["groups"].as_array().ok_or("no groups")? {
            for package in group["packages"].as_array().ok_or("no packages")? {
                let start = [&group["group"], &package["source_package"]]
                    .map(text)
                    .join(" ");
                match package["findings"].as_array() {
                    Some(findings) => {
                        shown.extend(findings.iter().map(|one| format!("{start} {}", short(one))))
                    }
                    None => shown.push(format!("{start} {}", package["count"])),
                }
            }
        }
        Ok(shown)
    }

    async fn changes(&self, machine: Uuid) -> TestResult<String> {
        let changes = sqlx::query_scalar(CHANGES).bind(machine);
        Ok(changes.fetch_one(&self.infra.database.pool).await?)
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("no text")
}

fn short(finding: &Value) -> String {
    let packages = finding["packages"].as_array().into_iter().flatten();
    let packages: Vec<_> = packages.map(|one| text(&one["name"])).collect();
    format!(
        "{} {}: {}",
        text(&finding["id"]),
        text(&finding["fix"]),
        packages.join(" ")
    )
}
