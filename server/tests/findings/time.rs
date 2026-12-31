//! Hours that pass for the Findings of all Machines, without a wait.

use serde_json::Value;
use uuid::Uuid;

use super::text;
use crate::TestResult;
use crate::vulnerability_data::Site;

/// As if each fix, each first report after a gap and each absence of the Server were so many minutes older.
const PASS: [&str; 3] = [
    "UPDATE findings.findings SET since = since - make_interval(mins => $1)",
    "UPDATE machines.machines SET reporting_since = reporting_since - make_interval(mins => $1)",
    "UPDATE machines.server_absences SET began_at = began_at - make_interval(mins => $1),
        ended_at = ended_at - make_interval(mins => $1)",
];
/// As if the last report of each Machine came so many minutes ago.
const LAST_REPORT: [&str; 3] = [
    "UPDATE machines.machines SET last_reported_at = now() - make_interval(mins => $1)",
    "UPDATE inventory.evaluated AS last SET reported_at = now() - make_interval(mins => $1)
        FROM inventory.inventories AS report WHERE report.machine_id = last.machine_id AND report.reported_at = last.reported_at",
    "UPDATE inventory.inventories SET reported_at = now() - make_interval(mins => $1)",
];

pub const HOUR: i32 = 60;

impl Site {
    /// `last_report` is how many minutes ago the last one came, at the end of this time.
    pub async fn let_pass(&self, minutes: i32, last_report: i32) -> TestResult {
        for (statements, minutes) in [(&PASS[..], minutes), (&LAST_REPORT[..], last_report)] {
            for statement in statements {
                let pass = sqlx::query(*statement).bind(minutes);
                pass.execute(&self.infra.database.pool).await?;
            }
        }
        Ok(())
    }

    /// The row of a Machine on the page of a CVE.
    pub async fn row_on(&mut self, id: &str, machine: Uuid) -> TestResult<Value> {
        let (status, answer) = self.one(id, "machines").await?;
        assert_eq!(status, 200, "{answer}");
        let mut rows = answer["machines"].as_array().into_iter().flatten();
        let row = rows.find(|one| one["id"] == machine.to_string());
        Ok(row.ok_or("no row")?.clone())
    }

    /// Its state there, with the reason why nothing confirms a fix.
    pub async fn state_on(&mut self, id: &str, machine: Uuid) -> TestResult<String> {
        let row = self.row_on(id, machine).await?;
        let stopped_by = row["confirmation"]["stopped_by"].as_str();
        let stopped_by = stopped_by.map(|reason| format!(", {reason}"));
        Ok(text(&row["state"]).to_owned() + &stopped_by.unwrap_or_default())
    }
}
