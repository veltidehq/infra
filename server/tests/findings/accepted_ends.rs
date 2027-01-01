//! The end of an acceptance with its Finding, and two people or an evaluation at one moment.

use std::time::Duration;

use sqlx::Connection;

use super::accepted::{ID, SAVED, body, day, of};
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
/// An evaluation takes this row after the Machine, so a test can stop it there.
pub const EVALUATION: &str = "SELECT FROM findings.evaluations WHERE machine_id = $1 FOR UPDATE";
pub const LOCK: &str = "SELECT FROM machines.machines WHERE id = $1 FOR SHARE";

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
    let back = site.row_on(ID, ids[0]).await?;
    assert_eq!(
        (&back["came_back"], &back["returned_risk"]),
        (&json!(true), &json!(null))
    );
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
    pub async fn wait_for_a_lock(&self, number: i64) -> TestResult {
        // The match before an evaluation needs some seconds.
        for _ in 0..1000 {
            if self.infra.database.number(WAITING).await? >= number {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err("nobody waits for the lock".into())
    }
}

/// Two people at one moment: the second one waits, and then finds nothing.
#[tokio::test]
async fn container_two_acceptances_at_one_moment_are_one() -> TestResult {
    let mut site = Site::start("accepted_together", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let machine = site.open_ones(&["web-01"]).await?.remove(0).machine();
    // While something else has the Machine, both wait.
    let mut other = sqlx::PgConnection::connect(&site.infra.database.url).await?;
    let mut transaction = other.begin().await?;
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
    let mut counts = [one?.json()?, two?.json()?].map(|one| one["machine_count"].as_i64());
    counts.sort();
    assert_eq!(counts, [Some(0), Some(1)]);
    assert_eq!(site.infra.database.text(SAVED).await?, "1 1 1");
    other.close().await?;
    site.stop().await
}

/// The evaluation of a report that fixes the Finding has the Machine, and the person presses the button now.
#[tokio::test]
async fn container_an_evaluation_and_an_acceptance_wait_for_each_other() -> TestResult {
    let mut site = Site::start("accepted_evaluated", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.open_ones(&["web-01"]).await?.remove(0);
    let machine = web.machine();
    let mut other = sqlx::PgConnection::connect(&site.infra.database.url).await?;
    let mut transaction = other.begin().await?;
    sqlx::query(EVALUATION)
        .bind(machine)
        .execute(&mut *transaction)
        .await?;
    site.report(&mut web, &of(FIXED)).await?;
    site.wait_for_a_lock(1).await?;
    let path = format!("/api/v1/vulnerabilities/{ID}/acceptances");
    let body = body(&[machine], &day(30)?).to_string();
    let mut browser = site.infra.browser();
    browser.cookies.clone_from(&site.browser.cookies);
    let (accepted, waited) = tokio::join!(browser.send_json("POST", &path, &body), async {
        site.wait_for_a_lock(2).await?;
        transaction.commit().await?;
        TestResult::Ok(())
    });
    waited?;
    other.close().await?;
    // It waited until the Finding was Fixed, so there was nothing to accept.
    assert_eq!(accepted?.json()?, json!({"machine_count": 0}));
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed");
    assert_eq!(site.infra.database.text(SAVED).await?, "0 0 0");
    site.stop().await
}
