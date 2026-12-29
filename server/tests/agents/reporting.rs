//! Which Machines do not report: three missed reports, the times without the Server that do not count, and the upgrade.

use std::net::TcpListener;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::time::sleep;

use super::{Agent, REPORT, Site, report};
use crate::TestResult;
use crate::running_infra::{Database, Infra, guard, master_key, start_that_stops};
use crate::signed_in_browser;

const HOUR: i32 = 60;
const ABSENCES: &str = "SELECT count(*) FROM machines.server_absences";
/// In whole minutes, the length of the only absence.
const ABSENCE: &str = "SELECT round(extract(epoch FROM ended_at - began_at) / 60)::bigint
    FROM machines.server_absences";
const NO_ABSENCE: &str = "DELETE FROM machines.server_absences";
const SINCE_SEEN: &str = "SELECT extract(epoch FROM now() - seen_at)::bigint
    FROM machines.server_presence";
/// The two rows of one report have the same time.
const DIFFERENT_TIMES: &str = "SELECT count(*) FROM machines.machines
    JOIN inventory.inventories ON machine_id = id WHERE last_reported_at IS DISTINCT FROM reported_at";

/// Two outages of 2 h each: from 5 h to 3 h ago, and the last one ended 30 minutes ago.
const TWO_ABSENCES: &str = "INSERT INTO machines.server_absences (began_at, ended_at) VALUES
    (now() - interval '5 hours', now() - interval '3 hours'),
    (now() - interval '150 minutes', now() - interval '30 minutes')";
/// As a clock leaves them that was 10 h ahead: one that began before now, and one that is still to come.
const ABSENCES_AHEAD: &str = "INSERT INTO machines.server_absences (began_at, ended_at) VALUES
    (now() - interval '1 hour', now() + interval '10 hours'),
    (now() + interval '1 hour', now() + interval '10 hours')";
const AHEAD: &str = "SELECT count(*) FROM machines.server_absences WHERE ended_at > now()";
/// As when the upgrade was 4 h ago, and no start after it was good.
const UPGRADED_BEFORE: [&str; 2] = [
    "UPDATE machines.server_absences SET ended_at = ended_at - interval '4 hours'",
    "UPDATE machines.server_presence SET seen_at = seen_at - interval '4 hours'",
];

const OLD_PROOF: &str = "INSERT INTO machines.join_proofs (id, secret_hash, expires_at)
    VALUES (gen_random_uuid(), decode(repeat('00', 32), 'hex'), now() + interval '1 day')";
const OLD_MACHINE: &str = "INSERT INTO machines.machines (id, name, joined_at, join_proof_id)
    SELECT gen_random_uuid(), 'old', now() - interval '30 days', id FROM machines.join_proofs";

impl Site {
    /// As when these times were so many minutes ago. A time in the future has a minus.
    async fn set_minutes_ago(&self, statement: &'static str, minutes: i32) -> TestResult {
        let set = sqlx::query(statement).bind(minutes);
        let changed = set.execute(&self.infra.database.pool).await?;
        assert_eq!(changed.rows_affected(), 1, "{statement}");
        Ok(())
    }

    async fn set_last_report(&self, minutes: i32) -> TestResult {
        let set = "UPDATE machines.machines
            SET last_reported_at = now() - make_interval(mins => $1), joined_at = now() - interval '9 days'";
        self.set_minutes_ago(set, minutes).await
    }

    async fn set_seen(&self, minutes: i32) -> TestResult {
        let set = "UPDATE machines.server_presence SET seen_at = now() - make_interval(mins => $1)";
        self.set_minutes_ago(set, minutes).await
    }

    /// The only Machine, as the page gets it.
    async fn listed(&mut self) -> TestResult<Value> {
        let answer = self.browser.get("/api/v1/machines").await?;
        assert_eq!(answer.status, 200, "{answer:?}");
        let machines = answer.json()?;
        assert_eq!(machines["machines"].as_array().map(Vec::len), Some(1));
        Ok(machines["machines"][0].clone())
    }

    async fn is_reporting(&mut self) -> TestResult<Value> {
        Ok(self.listed().await?["is_reporting"].clone())
    }

    /// Sends this report and gives the status of the answer.
    async fn send(&self, agent: &Agent, body: &Value) -> TestResult<u16> {
        let shown = agent.shown()?;
        let request = ["POST", REPORT];
        let answer = self.ask(Some(&shown), request, &body.to_string()).await?;
        Ok(answer.status)
    }

    async fn report(&self, agent: &Agent) -> TestResult {
        assert_eq!(self.send(agent, &report::good(agent)).await?, 200);
        Ok(())
    }
}

#[tokio::test]
async fn container_a_machine_does_not_report_after_three_missed_reports() -> TestResult {
    let mut site = Site::start("not_reporting").await?;
    let agent = site.join_only("web-01").await?;
    let new = site.listed().await?;
    assert_eq!(new["last_reported_at"], Value::Null);
    assert_eq!(new["seconds_since_report"], Value::Null);
    assert_eq!(new["is_reporting"], true);

    // Without a report, the time since the join counts.
    let joined = "UPDATE machines.machines SET joined_at = now() - make_interval(mins => $1)";
    for (minutes, expected) in [(3 * HOUR - 1, true), (3 * HOUR, false)] {
        site.set_minutes_ago(joined, minutes).await?;
        let listed = site.listed().await?;
        assert_eq!(listed["is_reporting"], expected, "joined {minutes} min ago");
        assert_eq!(listed["seconds_since_report"], Value::Null);
    }

    // Its first report. The list and the page have the same time.
    site.report(&agent).await?;
    let listed = site.listed().await?;
    assert_eq!(listed["is_reporting"], true);
    let path = format!("/api/v1/machines/{}/inventory", agent.machine_id);
    let page = site.browser.get(&path).await?.json()?;
    assert_eq!(listed["last_reported_at"], page["report"]["reported_at"]);
    let age = listed["seconds_since_report"].as_i64().ok_or("no age")?;
    assert!((0..60).contains(&age), "{age} s");

    for (minutes, expected) in [(3 * HOUR - 1, true), (3 * HOUR, false), (50 * HOUR, false)] {
        site.set_last_report(minutes).await?;
        let listed = site.listed().await?;
        assert_eq!(listed["is_reporting"], expected, "{minutes} min ago");
        let age = listed["seconds_since_report"].as_i64().ok_or("no age")?;
        let expected = i64::from(minutes) * 60;
        assert!((expected..expected + 60).contains(&age), "{age} s");
    }
    site.report(&agent).await?;
    assert_eq!(site.is_reporting().await?, true, "it reports again");

    // Somebody corrected the clock of the database, so the last report is still to come.
    site.set_last_report(-10 * HOUR).await?;
    let ahead = site.listed().await?;
    assert_eq!(ahead["is_reporting"], true);
    assert_eq!(ahead["seconds_since_report"], 0);
    site.stop().await
}

#[tokio::test]
async fn container_only_a_report_that_infra_keeps_sets_the_last_report() -> TestResult {
    let mut site = Site::start("last_report").await?;
    let agent = site.join("web-01").await?;
    let first = site.listed().await?["last_reported_at"].clone();
    assert!(first.is_string(), "{first}");
    assert_eq!(site.infra.database.number(DIFFERENT_TIMES).await?, 0);

    let refused = json!({"protocol_version": 1});
    assert_eq!(site.send(&agent, &refused).await?, 400);
    assert_eq!(site.listed().await?["last_reported_at"], first, "refused");

    // A report that came later is there already, so the one that arrives now is the older one.
    let newer = "CREATE FUNCTION inventory.keep() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
        CREATE TRIGGER keep BEFORE UPDATE ON inventory.inventories FOR EACH ROW EXECUTE FUNCTION inventory.keep();";
    sqlx::raw_sql(newer)
        .execute(&site.infra.database.pool)
        .await?;
    site.report(&agent).await?;
    assert_eq!(site.listed().await?["last_reported_at"], first, "older");

    let next = "DROP FUNCTION inventory.keep() CASCADE";
    sqlx::raw_sql(next)
        .execute(&site.infra.database.pool)
        .await?;
    site.report(&agent).await?;
    assert_ne!(site.listed().await?["last_reported_at"], first);
    assert_eq!(site.infra.database.number(DIFFERENT_TIMES).await?, 0);

    // Both rows change together or not at all.
    let fails = "ALTER TABLE machines.machines ADD CONSTRAINT planted CHECK (last_reported_at < now() - interval '1 day') NOT VALID";
    sqlx::raw_sql(fails)
        .execute(&site.infra.database.pool)
        .await?;
    assert_eq!(site.send(&agent, &report::good(&agent)).await?, 503);
    assert_eq!(site.infra.database.number(DIFFERENT_TIMES).await?, 0);
    site.stop().await
}

#[tokio::test]
async fn container_a_time_without_the_server_is_no_missed_report() -> TestResult {
    let mut site = Site::start("absence").await?;
    site.join("web-01").await?;
    assert_eq!(
        site.infra.database.number(ABSENCES).await?,
        0,
        "a first start"
    );

    // A start that fails, here because of its port, is no sign: no Agent can report to it.
    site.infra.stop_program()?;
    site.set_seen(4 * HOUR).await?;
    let taken = TcpListener::bind(&site.infra.agent_port)?;
    assert!(site.infra.start_again().await.is_err(), "it started");
    drop(taken);
    let since = site.infra.database.number(SINCE_SEEN).await?;
    assert!(since >= 4 * 60 * 60, "seen {since} s ago");

    // Off for 4 h: the good start records it before it answers. Then 5 h are 1 h, and 7 h are 3 h.
    site.infra.start_again().await?;
    assert_eq!(
        site.infra.database.number(ABSENCE).await?,
        i64::from(4 * HOUR)
    );
    for (minutes, expected) in [
        (5 * HOUR, true),
        (7 * HOUR - 1, true),
        (7 * HOUR + 1, false),
        (8 * HOUR, false),
    ] {
        site.set_last_report(minutes).await?;
        assert_eq!(site.is_reporting().await?, expected, "{minutes} min ago");
    }
    // Only the part after the last report counts: 3 h of the 4 h, and nothing of an absence before the report.
    site.set_last_report(3 * HOUR).await?;
    assert_eq!(site.is_reporting().await?, true, "during the absence");
    let earlier =
        "UPDATE machines.server_absences SET began_at = began_at - make_interval(mins => $1),
        ended_at = ended_at - interval '4 hours'";
    site.set_minutes_ago(earlier, 4 * HOUR).await?;
    assert_eq!(site.is_reporting().await?, false, "before the report");

    // Each absence counts, also one that has no row yet.
    site.infra.database.change(NO_ABSENCE).await?;
    site.infra.database.change(TWO_ABSENCES).await?;
    for (minutes, expected) in [(7 * HOUR - 1, true), (7 * HOUR + 1, false)] {
        site.set_last_report(minutes).await?;
        assert_eq!(site.is_reporting().await?, expected, "{minutes} min ago");
    }
    site.set_seen(20).await?;
    assert_eq!(site.is_reporting().await?, true, "with 20 minutes more");

    // The limit is 90 s: a short restart is no absence, and one of 2 minutes is.
    for (minutes, absences) in [(1, 0), (2, 1)] {
        site.infra.stop_program()?;
        sqlx::raw_sql(NO_ABSENCE)
            .execute(&site.infra.database.pool)
            .await?;
        site.set_seen(minutes).await?;
        site.infra.start_again().await?;
        let recorded = site.infra.database.number(ABSENCES).await?;
        assert_eq!(recorded, absences, "{minutes} minutes");
    }
    guard::check(&site.infra.database.pool).await?;
    site.stop().await
}

/// The Server runs, and its database was away: the first answer already leaves this time out.
#[tokio::test]
async fn container_a_gap_counts_before_the_server_records_it() -> TestResult {
    let mut site = Site::start("gap").await?;
    site.join("web-01").await?;
    for (minutes, gap, expected) in [
        (5 * HOUR, 4 * HOUR, true),
        (8 * HOUR, 4 * HOUR, false),
        // The same 90 s as in the record.
        (3 * HOUR + 1, 2, true),
        (3 * HOUR, 1, false),
    ] {
        site.set_last_report(minutes).await?;
        site.set_seen(gap).await?;
        assert_eq!(site.is_reporting().await?, expected, "{minutes} min ago");
    }
    // The Server writes every 30 s that it is there, and then the gap has its row.
    sqlx::raw_sql(NO_ABSENCE)
        .execute(&site.infra.database.pool)
        .await?;
    site.set_seen(4 * HOUR).await?;
    let begin = Instant::now();
    while site.infra.database.number(ABSENCES).await? == 0 {
        assert!(begin.elapsed() < Duration::from_secs(40), "no row");
        sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(
        site.infra.database.number(ABSENCE).await?,
        i64::from(4 * HOUR)
    );
    let since = site.infra.database.number(SINCE_SEEN).await?;
    assert!((0..5).contains(&since), "seen {since} s ago");
    site.set_last_report(5 * HOUR).await?;
    assert_eq!(site.is_reporting().await?, true, "with its row");

    // Somebody corrected the clock, so the last sign of the Server is still to come. That is no absence.
    site.infra.database.change(NO_ABSENCE).await?;
    site.set_seen(-10 * HOUR).await?;
    site.set_last_report(3 * HOUR).await?;
    assert_eq!(site.is_reporting().await?, false);
    let begin = Instant::now();
    while site.infra.database.number(SINCE_SEEN).await? < 0 {
        assert!(begin.elapsed() < Duration::from_secs(40), "still to come");
        sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(site.infra.database.number(ABSENCES).await?, 0);

    // While that clock was ahead, the Server recorded absences that cannot be. They must not hide a silent Machine.
    site.infra.database.change(ABSENCES_AHEAD).await?;
    for (minutes, expected) in [(4 * HOUR - 1, true), (4 * HOUR + 1, false)] {
        site.set_last_report(minutes).await?;
        assert_eq!(site.is_reporting().await?, expected, "{minutes} min ago");
    }
    let begin = Instant::now();
    while site.infra.database.number(AHEAD).await? > 0 {
        assert!(begin.elapsed() < Duration::from_secs(40), "still ahead");
        sleep(Duration::from_millis(200)).await;
    }
    let kept = site.infra.database.number(ABSENCE).await?;
    assert!((60..=61).contains(&kept), "{kept} minutes of the first one");
    site.stop().await
}

#[tokio::test]
async fn container_no_machine_stops_to_report_because_of_the_upgrade() -> TestResult {
    // First a start without a Machine, because a start with one needs the authority of the version before.
    let database = Database::create("reporting_upgrade").await?;
    let mut infra = Infra::start_with(database).await?;
    infra.stop_program()?;
    assert_eq!(infra.database.number(ABSENCES).await?, 0, "no Machine");
    // The tables as the version before had them. The guard comes again after the migration, which has no entry.
    for undo in [
        "DROP SCHEMA test_guard CASCADE",
        "DROP TABLE machines.server_absences, machines.server_presence",
        "ALTER TABLE machines.machines DROP COLUMN last_reported_at",
        "DELETE FROM _sqlx_migrations WHERE version = 9",
    ] {
        sqlx::raw_sql(undo).execute(&infra.database.pool).await?;
    }
    for row in [OLD_PROOF, OLD_MACHINE] {
        infra.database.change(row).await?;
    }
    // The migration runs, and then this start fails. The time until the good one does not count either.
    let failed = start_that_stops(&infra.database, &master_key()?).await?;
    assert_eq!(failed.code, Some(1), "{}", failed.log);
    for earlier in UPGRADED_BEFORE {
        infra.database.change(earlier).await?;
    }
    infra.start_again().await?;
    guard::install(&infra.database.pool).await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let listed = browser.get("/api/v1/machines").await?.json()?;
    assert_eq!(listed["machines"][0]["is_reporting"], true, "{listed}");
    assert_eq!(infra.database.number(ABSENCES).await?, 2);
    infra.stop_without_a_secret_in_the_log(&[password]).await
}
