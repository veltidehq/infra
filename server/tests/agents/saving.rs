//! Revoke or Remove while the Server saves a report: the one that comes second sees the first one, and none waits for ever.

use std::time::{Duration, Instant};

use serde_json::json;
use tokio::time::sleep;

use super::ending::End;
use super::report::{age, good};
use super::revocation::revoked;
use super::{REPORT, Site, WORK, said};
use crate::machines::{delay, is_write_delayed, remove_delay, wait_for_delayed_write};
use crate::running_infra::{Answer, Infra};
use crate::{ROWS, TestResult, refusal};

const REPORTS: &str = "SELECT count(*) FROM inventory.inventories";
/// The transaction of a report has all its rows and its locks, and its commit waits for a second.
const COMMIT_WAITS: &str = "CREATE FUNCTION inventory.wait() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN PERFORM pg_sleep(1); RETURN NULL; END $$;
    CREATE CONSTRAINT TRIGGER wait AFTER INSERT ON inventory.inventories
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION inventory.wait()";

const LOCK_WAITS: &str = "SELECT count(*) FROM pg_stat_activity
    WHERE datname = current_database() AND wait_event_type = 'Lock'";
const HOLD_MACHINE: &str = "SELECT FROM machines.machines WHERE id = $1 FOR NO KEY UPDATE";
const REVOKE: &str = "UPDATE machines.identities SET revoked_at = now() WHERE machine_id = $1";
const TAKE_IDENTITY: &str =
    "SELECT FROM machines.identities WHERE machine_id = $1 FOR UPDATE NOWAIT";

/// Waits until a question of the Server waits for a lock of the test.
pub async fn wait_for_lock(infra: &Infra) -> TestResult {
    let begin = Instant::now();
    while infra.database.number(LOCK_WAITS).await? == 0 {
        if begin.elapsed() > Duration::from_secs(5) {
            return Err("nothing waits for a lock".into());
        }
        sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

/// The report passed its first check. The revocation comes while the Server saves it, and does not wait for it.
#[tokio::test]
async fn container_no_report_is_saved_after_a_revocation() -> TestResult {
    let mut site = Site::start("revoked_and_saving").await?;
    for has_newer_report in [false, true] {
        let agent = if has_newer_report {
            site.join("web-01").await?
        } else {
            site.join_only("web-01").await?
        };
        delay(&site.infra, "INSERT ON inventory.inventories", 3.0).await?;
        let report = good(&agent).to_string();
        let shown = agent.shown()?;
        let stream = site.begin(Some(&shown), ["POST", REPORT], &report).await?;
        wait_for_delayed_write(&site.infra).await?;
        if has_newer_report {
            // Then this report is the older one, and changes nothing.
            age(&site.infra, agent.machine_id, 0, 0).await?;
        }
        site.end(End::Revoke, &agent).await?;
        let is_saving = is_write_delayed(&site.infra).await?;
        assert!(is_saving, "the revocation waited for the report");
        let rows = site.infra.database.text(ROWS).await?;
        let answer = Answer::read(&said(stream).await?)?;
        let name = format!("with a newer report: {has_newer_report}");
        assert_eq!(refusal(&answer), revoked(), "{name}");
        let is_same = site.infra.database.text(ROWS).await? == rows;
        assert!(is_same, "{name}: the report is saved");
        remove_delay(&site.infra).await?;
    }
    site.stop().await
}

/// The other order: the report has its last check behind it. Then it is there before the person reads "revoked".
#[tokio::test]
async fn container_a_revocation_waits_for_a_report_that_is_almost_saved() -> TestResult {
    let mut site = Site::start("saved_and_revoked").await?;
    let agent = site.join_only("web-01").await?;
    let pool = &site.infra.database.pool;
    sqlx::raw_sql(COMMIT_WAITS).execute(pool).await?;
    let report = good(&agent).to_string();
    let shown = agent.shown()?;
    let stream = site.begin(Some(&shown), ["POST", REPORT], &report).await?;
    wait_for_delayed_write(&site.infra).await?;
    assert_eq!(site.infra.database.number(REPORTS).await?, 0, "too late");
    site.end(End::Revoke, &agent).await?;
    let saved = site.infra.database.number(REPORTS).await?;
    assert_eq!(saved, 1, "the report comes after the revocation");
    let answer = Answer::read(&said(stream).await?)?;
    assert_eq!((answer.status, answer.json()?), (200, json!({})));
    assert_eq!(site.refusal(&shown, WORK).await?, revoked());
    site.stop().await
}

/// The report passed each check but the last one. A revocation that is not saved yet has the identity, so the last check
/// waits for it, and then sees it.
#[tokio::test]
async fn container_a_report_waits_for_a_revocation_that_is_almost_saved() -> TestResult {
    let mut site = Site::start("almost_revoked").await?;
    let agent = site.join_only("web-01").await?;
    delay(&site.infra, "INSERT ON inventory.inventories", 0.5).await?;
    let report = good(&agent).to_string();
    let shown = agent.shown()?;
    let stream = site.begin(Some(&shown), ["POST", REPORT], &report).await?;
    wait_for_delayed_write(&site.infra).await?;
    let mut revocation = site.infra.database.pool.begin().await?;
    let revoke = sqlx::query(REVOKE).bind(agent.machine_id);
    revoke.execute(&mut *revocation).await?;
    wait_for_lock(&site.infra).await?;
    revocation.commit().await?;
    let answer = Answer::read(&said(stream).await?)?;
    assert_eq!(refusal(&answer), revoked());
    assert_eq!(site.infra.database.number(REPORTS).await?, 0);
    site.stop().await
}

/// The report has the row of the Machine and still needs the one of the identity. A removal that takes them in the other
/// order stops both.
#[tokio::test]
async fn container_a_removal_and_a_report_do_not_stop_each_other() -> TestResult {
    let mut site = Site::start("removed_and_saving").await?;
    let agent = site.join_only("web-01").await?;
    let write = "UPDATE OF last_reported_at ON machines.machines";
    delay(&site.infra, write, 1.0).await?;
    let report = good(&agent).to_string();
    let shown = agent.shown()?;
    let stream = site.begin(Some(&shown), ["POST", REPORT], &report).await?;
    wait_for_delayed_write(&site.infra).await?;
    site.end(End::Remove, &agent).await?;
    let answer = Answer::read(&said(stream).await?)?;
    // The report had its place first, so Infra keeps it.
    assert_eq!((answer.status, answer.json()?), (200, json!({})));
    assert_eq!(site.infra.database.number(REPORTS).await?, 1);
    assert_eq!(site.refusal(&shown, WORK).await?, revoked());
    site.stop().await
}

/// The same order from the other side: a report that waits for the row of the Machine does not have the one of the identity.
#[tokio::test]
async fn container_a_report_takes_the_identity_last() -> TestResult {
    let mut site = Site::start("identity_last").await?;
    let agent = site.join_only("web-01").await?;
    let report = good(&agent).to_string();
    let shown = agent.shown()?;
    let mut removal = site.infra.database.pool.begin().await?;
    let hold = sqlx::query(HOLD_MACHINE).bind(agent.machine_id);
    hold.execute(&mut *removal).await?;
    let stream = site.begin(Some(&shown), ["POST", REPORT], &report).await?;
    wait_for_lock(&site.infra).await?;
    let take = sqlx::query(TAKE_IDENTITY).bind(agent.machine_id);
    let taken = take.execute(&mut *removal).await;
    assert!(taken.is_ok(), "the report has the identity: {taken:?}");
    removal.rollback().await?;
    let answer = Answer::read(&said(stream).await?)?;
    assert_eq!((answer.status, answer.json()?), (200, json!({})));
    site.stop().await
}
