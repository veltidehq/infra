//! Item 267: the record that continues after a new installation is evaluated at once with the report that moved. Without one, it keeps
//! its last evaluated Inventory for new data.

use serde_json::json;
use uuid::Uuid;

use super::accepted::{ACCEPTED_NOW, REASON, day};
use super::accepted_ends::EVALUATION;
use super::ended_by_person::{ENDED_ENTRIES, ENTRIES_FAIL, ENTRIES_WORK};
use super::returned::RETURNED_NOW;
use super::{FIXED, VULNERABLE, openssl};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::{Reporter, facts};

/// As a join with the same hardware ID makes it. The last Machine asks about the first one.
pub const ASK: &str = "UPDATE machines.machines SET possible_replacement_of = $1 WHERE id = $2";

const ID: &str = "CVE-2025-15467";

impl Site {
    /// The answer Yes to the question if the new Machine is the old one.
    async fn continue_record(&mut self, old: Uuid, new: Uuid) -> TestResult {
        let ask = sqlx::query(ASK).bind(old).bind(new);
        ask.execute(&self.infra.database.pool).await?;
        self.say_yes(old, new).await?;
        self.wait_for_jobs(JOBS_LIMIT).await
    }

    async fn say_yes(&mut self, old: Uuid, new: Uuid) -> TestResult {
        assert_eq!(self.answer_yes(old, new).await?, 204);
        Ok(())
    }

    async fn answer_yes(&mut self, old: Uuid, new: Uuid) -> TestResult<u16> {
        let path = format!("/api/v1/machines/{new}/replacement");
        let body = json!({"machine_id": old.to_string()}).to_string();
        let answer = self.browser.send_json("POST", &path, &body).await?;
        Ok(answer.status)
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

/// No ends nothing. Yes ends each accepted risk of the old record at once, before the next evaluation, and the new Machine has none.
#[tokio::test]
async fn container_a_record_that_continues_ends_its_accepted_risks() -> TestResult {
    let mut site = Site::start("accepted_moved", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let all = site.open_ones(&["web-09", "web-09", "web-09"]).await?;
    let ids: Vec<_> = all.iter().map(Reporter::machine).collect();
    let [old, declined, new] = ids[..] else {
        return Err("not three Machines".into());
    };
    // The second one stays accepted in each step, because it is another Machine.
    assert_eq!(site.accept(ID, &ids).await?, 3);
    let pool = site.infra.database.pool.clone();
    let ask = sqlx::query(ASK).bind(old).bind(declined);
    ask.execute(&pool).await?;
    let (own, path) = (
        site.infra.url.clone(),
        format!("/api/v1/machines/{declined}/replacement"),
    );
    let no = site.browser.send("DELETE", &path, &[&own]).await?;
    assert_eq!(no.status, 204, "{no:?}");
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 3);

    sqlx::query(ASK).bind(old).bind(new).execute(&pool).await?;
    // Without its entry, the answer ends nothing.
    sqlx::raw_sql(ENTRIES_FAIL).execute(&pool).await?;
    assert_eq!(site.answer_yes(old, new).await?, 503);
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 3);
    sqlx::raw_sql(ENTRIES_WORK).execute(&pool).await?;
    // While something has the jobs, no evaluation runs after the answer.
    let mut other = pool.begin().await?;
    sqlx::query(EVALUATION)
        .bind(old)
        .execute(&mut *other)
        .await?;
    site.say_yes(old, new).await?;
    let back = json!({"since": day(0)?, "cause": "record_continued"});
    let row = site.row_on(ID, old).await?;
    assert_eq!(
        (&row["returned_risk"], &row["accepted_risk"]),
        (&back, &json!(null))
    );
    other.commit().await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    // The report of the new Agent has the same version, so the Finding stays and says why it is back.
    assert_eq!(site.row_on(ID, old).await?["returned_risk"], back);
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 1);
    assert_eq!(site.infra.database.number(RETURNED_NOW).await?, 1);
    let row = site.row_on(ID, declined).await?;
    assert_eq!(row["accepted_risk"]["reason"], REASON);
    // Only the answer has an entry.
    assert_eq!(site.infra.database.number(ENDED_ENTRIES).await?, 0);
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
