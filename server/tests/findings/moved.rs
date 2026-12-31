//! Item 267: the record that continues after a new installation is evaluated at once with the report that moved. Without one, it keeps
//! its last evaluated Inventory for new data.

use serde_json::json;
use uuid::Uuid;

use super::{FIXED, VULNERABLE, openssl};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::facts;

/// As a join with the same hardware ID makes it. The last Machine asks about the first one.
pub const ASK: &str = "UPDATE machines.machines SET possible_replacement_of = $1 WHERE id = $2";

const ID: &str = "CVE-2025-15467";

impl Site {
    /// The answer Yes to the question if the new Machine is the old one.
    async fn continue_record(&mut self, old: Uuid, new: Uuid) -> TestResult {
        let ask = sqlx::query(ASK).bind(old).bind(new);
        ask.execute(&self.infra.database.pool).await?;
        let path = format!("/api/v1/machines/{new}/replacement");
        let body = json!({"machine_id": old.to_string()}).to_string();
        let answer = self.browser.send_json("POST", &path, &body).await?;
        assert_eq!(answer.status, 204, "{answer:?}");
        self.wait_for_jobs(JOBS_LIMIT).await
    }
}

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
        site.continue_record(old, new.machine()).await?;
        // Without a report, the record waits for the first one.
        assert_eq!(site.short_assessment(old).await?, expected);
    }
    let changes = "openssl: nothing to open, outside_infra, CVE-2025-15467; openssl: open to fixed, outside_infra, CVE-2025-15467";
    assert_eq!(site.changes(old).await?, changes);
    site.stop().await
}

/// Infra forgot the evaluation with its data, so new data comes first also when nobody knows if it is new.
#[tokio::test]
async fn container_a_record_without_a_report_keeps_its_inventory_for_new_data() -> TestResult {
    let mut site = Site::start("findings_moved_nothing", &Data::new(ago(days(2))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let of = |version: &str| facts(["ubuntu", "24.04"], &openssl(version), &[]);
    let mut old = site.join("web-09").await?;
    site.report_and_wait(&mut old, &of(VULNERABLE)).await?;
    let mut new = site.join("web-09").await?;
    site.continue_record(old.machine(), new.machine()).await?;
    assert_eq!(site.short_assessment(old.machine()).await?, "waiting null");

    let newer = Data::with_another_id(ago(days(1))?, ID, "CVE-2099-15467")?;
    site.source.publish(&newer);
    assert_eq!(site.next_check().await?, "activated");
    site.wait_for_jobs(JOBS_LIMIT).await?;
    // The report of the new Agent is for the old record now.
    site.report_and_wait(&mut new, &of(FIXED)).await?;
    let changes = site.changes(old.machine()).await?;
    let closed = format!("openssl: open to closed, new_data, {ID}");
    assert!(changes.contains(&closed), "{changes}");
    site.stop().await
}
