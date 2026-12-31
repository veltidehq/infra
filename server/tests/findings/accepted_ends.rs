//! The end of an acceptance with its Finding, and two people or an evaluation at one moment.

use std::time::Duration;

use sqlx::Connection;

use super::accepted::{ACCEPTED_NOW, ID, IT_ENDS_TODAY, SAVED, body, day, of};
use super::data_changes::OTHER_ID;
use super::{FIXED, VULNERABLE};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::Reporter;
use serde_json::json;

const OPEN_ACCEPTANCES: &str =
    "SELECT count(*) FROM findings.accepted_findings WHERE ended_at IS NULL";
const WAITING: &str = "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'";
const LOCK: &str = "SELECT FROM machines.machines WHERE id = $1 FOR SHARE";

#[tokio::test]
async fn container_an_acceptance_ends_with_its_finding() -> TestResult {
    let mut site = Site::start("accepted_ends", &Data::new(ago(days(3))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut all = site.open_ones(&["web-01", "web-02", "web-03"]).await?;
    let ids: Vec<_> = all.iter().map(Reporter::machine).collect();
    assert_eq!(site.accept(ID, &ids).await?, 3);

    // Fixed, and then it came back.
    site.report_and_wait(&mut all[0], &of(FIXED)).await?;
    assert_eq!(site.infra.database.number(OPEN_ACCEPTANCES).await?, 2);
    assert_eq!(site.row_on(ID, ids[0]).await?["accepted_risk"], json!(null));
    site.report_and_wait(&mut all[0], &of(VULNERABLE)).await?;
    assert_eq!(site.in_main_list().await?, ["web-01"]);

    site.remove(ids[1]).await?;
    assert_eq!(site.infra.database.number(OPEN_ACCEPTANCES).await?, 1);

    // New data closes it, and other data brings it back.
    for data in [
        Data::with_another_id(ago(days(2))?, ID, OTHER_ID)?,
        Data::new(ago(days(1))?)?,
    ] {
        site.source.publish(&data);
        assert_eq!(site.next_check().await?, "activated");
        site.wait_for_jobs(JOBS_LIMIT).await?;
        assert_eq!(site.infra.database.number(OPEN_ACCEPTANCES).await?, 0);
    }
    assert_eq!(site.in_main_list().await?, ["web-01", "web-03"]);
    site.stop().await
}

impl Site {
    async fn wait_for_a_lock(&self, number: i64) -> TestResult {
        for _ in 0..150 {
            if self.infra.database.number(WAITING).await? >= number {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err("nobody waits for the lock".into())
    }
}

/// Two people at one moment, and an evaluation that has the Machine: each one waits for the other one.
#[tokio::test]
async fn container_two_acceptances_at_one_moment_are_one() -> TestResult {
    let mut site = Site::start("accepted_together", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.open_ones(&["web-01"]).await?.remove(0);
    let machine = web.machine();
    // The same lock as an evaluation has.
    let mut evaluation = sqlx::PgConnection::connect(&site.infra.database.url).await?;
    let mut transaction = evaluation.begin().await?;
    sqlx::query(LOCK)
        .bind(machine)
        .execute(&mut *transaction)
        .await?;
    let path = format!("/api/v1/vulnerabilities/{ID}/acceptances");
    let body = body(&[machine], &day(30)?).to_string();
    let mut browsers = [site.infra.browser(), site.infra.browser()];
    for browser in &mut browsers {
        browser.cookies.clone_from(&site.browser.cookies);
    }
    let [first, second] = &mut browsers;
    let (one, two, waited) = tokio::join!(
        first.send_json("POST", &path, &body),
        second.send_json("POST", &path, &body),
        async {
            site.wait_for_a_lock(2).await?;
            assert_eq!(site.infra.database.text(SAVED).await?, "0 0 0");
            transaction.commit().await?;
            TestResult::Ok(())
        }
    );
    waited?;
    evaluation.close().await?;
    let mut counts = [one?.json()?, two?.json()?].map(|one| one["machine_count"].as_i64());
    counts.sort();
    assert_eq!(counts, [Some(0), Some(1)]);
    assert_eq!(site.infra.database.text(SAVED).await?, "1 1 1");

    // The report that fixes it waits for an acceptance, and then ends it.
    site.infra.database.change(IT_ENDS_TODAY).await?;
    let (accepted, reported) = {
        let facts = of(FIXED);
        let [first, _] = &mut browsers;
        tokio::join!(
            first.send_json("POST", &path, &body),
            site.report(&mut web, &facts)
        )
    };
    assert_eq!(accepted?.status, 200);
    reported?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed");
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 0);
    site.stop().await
}
