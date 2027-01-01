//! What the list of the Machines says about each one: whether Infra assessed it, how many Findings and updates it has, and what must
//! start again.

use std::collections::BTreeMap;

use serde::Serialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgPool};

use super::Error;
use crate::inventory::Restart;

const EVALUATIONS: &str =
    "SELECT machine_id::text AS machine, state, is_release_ended, finding_count, coalesce(accepted.count, 0) AS accepted_count,
        update_count, no_data_count, match_failed_count, system, release, restart
    FROM findings.evaluations LEFT JOIN (SELECT machine_id, count(*)::integer AS count
        FROM findings.accepted_now GROUP BY machine_id) AS accepted USING (machine_id)";

#[derive(FromRow)]
struct Row {
    machine: String,
    state: String,
    is_release_ended: bool,
    finding_count: i32,
    /// The ones of them with an accepted risk, which the page of the Machine leaves out.
    accepted_count: i32,
    update_count: Option<i32>,
    no_data_count: i32,
    match_failed_count: i32,
    system: Option<String>,
    release: Option<String>,
    restart: Option<Json<Restart>>,
}

#[derive(Serialize)]
pub struct MachineAssessment {
    state: String,
    is_release_ended: bool,
    /// `None` when nobody knows it, so that no zero looks good.
    finding_count: Option<i32>,
    update_count: Option<i32>,
    not_assessed: Vec<NotAssessed>,
    /// Both are `None` for a system that Infra does not support, and before the first evaluation.
    system: Option<String>,
    release: Option<String>,
    /// For the old kernel and all old versions together. `None` when nothing must start again.
    restart: Option<Restart>,
}

/// How many packages of the vendor have no answer for this reason.
#[derive(Serialize)]
struct NotAssessed {
    reason: &'static str,
    count: i32,
}

impl Default for MachineAssessment {
    /// A Machine without an evaluation waits for its first one.
    fn default() -> Self {
        Self {
            state: "waiting".to_owned(),
            is_release_ended: false,
            finding_count: None,
            update_count: None,
            not_assessed: Vec::new(),
            system: None,
            release: None,
            restart: None,
        }
    }
}

impl From<Row> for MachineAssessment {
    fn from(row: Row) -> Self {
        let reasons = [
            ("no_data", row.no_data_count),
            ("match_failed", row.match_failed_count),
        ];
        let not_assessed = reasons.into_iter().filter(|(_, count)| *count > 0);
        let not_assessed = not_assessed.map(|(reason, count)| NotAssessed { reason, count });
        // Earlier Findings stay without an answer, and then their number is known.
        let left = (row.finding_count - row.accepted_count).max(0);
        let is_known = row.state == "assessed" || left > 0;
        Self {
            is_release_ended: row.is_release_ended,
            finding_count: is_known.then_some(left),
            update_count: row.update_count,
            not_assessed: not_assessed.collect(),
            state: row.state,
            system: row.system,
            release: row.release,
            restart: row.restart.map(|Json(restart)| restart),
        }
    }
}

/// By the ID of the Machine. One that is not there waits for its first evaluation.
pub async fn assessments(pool: &PgPool) -> Result<BTreeMap<String, MachineAssessment>, Error> {
    let rows: Vec<Row> = sqlx::query_as(EVALUATIONS).fetch_all(pool).await?;
    let rows = rows.into_iter();
    Ok(rows.map(|row| (row.machine.clone(), row.into())).collect())
}

/// Each state for the test that compares the contract.
#[cfg(test)]
pub fn examples() -> Vec<MachineAssessment> {
    let rows = ["assessed", "no_data", "no_packages"].map(|state| Row {
        machine: String::new(),
        state: state.to_owned(),
        is_release_ended: true,
        finding_count: 0,
        accepted_count: 0,
        update_count: (state == "assessed").then_some(3),
        no_data_count: 2,
        match_failed_count: 1,
        system: (state != "no_data").then(|| "ubuntu".to_owned()),
        release: (state != "no_data").then(|| "24.04".to_owned()),
        restart: (state == "assessed").then(|| Json(Restart::of_kernel())),
    });
    let rows = rows.into_iter().map(MachineAssessment::from);
    rows.chain([MachineAssessment::default()]).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn an_unknown_number_is_never_zero() {
        let with_accepted = |state: &str, finding_count, accepted_count| {
            let row = Row {
                machine: String::new(),
                state: state.to_owned(),
                is_release_ended: false,
                finding_count,
                accepted_count,
                update_count: None,
                no_data_count: 0,
                match_failed_count: 3,
                system: None,
                release: None,
                restart: None,
            };
            json!(MachineAssessment::from(row))
        };
        let count = |state, number| with_accepted(state, number, number / 2);
        assert_eq!(count("assessed", 0)["finding_count"], 0);
        assert_eq!(with_accepted("assessed", 2, 2)["finding_count"], 0);
        for state in ["no_data", "no_packages"] {
            assert_eq!(count(state, 0)["finding_count"], json!(null), "{state}");
            assert_eq!(count(state, 7)["finding_count"], 4, "{state}");
            let all_accepted = with_accepted(state, 2, 2);
            assert_eq!(all_accepted["finding_count"], json!(null), "{state}");
        }
        let expected = json!([{"reason": "match_failed", "count": 3}]);
        assert_eq!(count("assessed", 0)["not_assessed"], expected);
    }
}
