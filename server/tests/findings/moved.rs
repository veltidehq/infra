//! Item 267: the record that continues after a new installation is evaluated at once with the report that moved.

use serde_json::json;

use super::{FIXED, VULNERABLE, openssl};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::facts;

/// As a join with the same hardware ID makes it. The last Machine asks about the first one.
pub const ASK: &str = "UPDATE machines.machines SET possible_replacement_of = $1 WHERE id = $2";

#[tokio::test]
async fn container_a_record_that_continues_is_evaluated_at_once() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_moved", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut old = site.join("web-09").await?;
    let vulnerable = facts(["ubuntu", "24.04"], &openssl(VULNERABLE), &[]);
    site.report(&mut old, &vulnerable).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let old = old.machine();
    assert_eq!(site.short_assessment(old).await?, "assessed 1");

    for (packages, expected) in [(Some(FIXED), "assessed 0"), (None, "waiting null")] {
        let mut new = site.join("web-09").await?;
        if let Some(version) = packages {
            let facts = facts(["ubuntu", "24.04"], &openssl(version), &[]);
            site.report(&mut new, &facts).await?;
            site.wait_for_jobs(JOBS_LIMIT).await?;
        }
        let ask = sqlx::query(ASK).bind(old).bind(new.machine());
        ask.execute(&site.infra.database.pool).await?;
        let path = format!("/api/v1/machines/{}/replacement", new.machine());
        let body = json!({"machine_id": old.to_string()}).to_string();
        let answer = site.browser.send_json("POST", &path, &body).await?;
        assert_eq!(answer.status, 204, "{answer:?}");
        site.wait_for_jobs(JOBS_LIMIT).await?;
        // Without a report, the record waits for the first one.
        assert_eq!(site.short_assessment(old).await?, expected);
    }
    let changes = "openssl: nothing to open, outside_infra, CVE-2025-15467; openssl: open to fixed, outside_infra, CVE-2025-15467";
    assert_eq!(site.changes(old).await?, changes);
    site.stop().await
}
