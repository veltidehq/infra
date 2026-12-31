//! The 24 hours after a fix: only reports confirm it, a gap begins them again, the time without the Server does not count, and a conflict
//! proves nothing.

use serde_json::{Value, json};
use uuid::Uuid;

use super::time::HOUR;
use super::{FIXED, VULNERABLE, openssl, text};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::{Reporter, facts, with};

const ID: &str = "CVE-2025-15467";
const CONFLICT: &str = "UPDATE machines.identities SET conflict_at = now() WHERE machine_id = $1";
const REVOKED: &str = "UPDATE machines.identities SET revoked_at = now() WHERE machine_id = $1";
const NO_CONFLICT: &str =
    "UPDATE machines.identities SET conflict_at = NULL, revoked_at = NULL WHERE machine_id = $1";
/// As if no evaluation used the last report yet. Only such a report proves something.
const UNUSED: &str =
    "UPDATE inventory.evaluated SET reported_at = reported_at - interval '1 second'";
/// The report that arrived before Infra found the conflict.
const UPDATED: &str = "UPDATE inventory.inventories SET facts = $2 WHERE machine_id = $1";
/// The Server was away for 10 hours, until 2 hours ago.
const ABSENCE: &str = "INSERT INTO machines.server_absences (began_at, ended_at)
    VALUES (now() - interval '12 hours', now() - interval '2 hours')";

fn of(version: &str) -> Value {
    facts(["ubuntu", "24.04"], &openssl(version), &[])
}

impl Site {
    /// Each start evaluates all Machines again.
    async fn evaluate_again(&mut self) -> TestResult {
        self.infra.stop_program()?;
        self.start_again_with(&[]).await?;
        self.wait_for_jobs(JOBS_LIMIT).await
    }

    async fn start_with_a_fix(test: &str) -> TestResult<(Self, Reporter, Uuid)> {
        let data = Data::new(ago(days(1))?)?;
        let mut site = Self::start(test, &data).await?;
        assert_eq!(site.first_check().await?, "activated");
        let mut web = site.join("web-01").await?;
        for version in [VULNERABLE, FIXED] {
            site.report_and_wait(&mut web, &of(version)).await?;
        }
        let machine = web.machine();
        assert_eq!(site.state_on(ID, machine).await?, "fixed");
        Ok((site, web, machine))
    }

    /// Sends the next report and gives the state after it.
    async fn next(&mut self, web: &mut Reporter) -> TestResult<String> {
        self.report_and_wait(web, &of(FIXED)).await?;
        self.state_on(ID, web.machine()).await
    }

    /// The page of the CVE, the tab of the Machine and its open rows say the same about the wait.
    async fn has_new_start(&mut self, machine: Uuid) -> TestResult<bool> {
        let row = self.row_on(ID, machine).await?;
        let of_machine = self.read(machine, "findings?state=fixed").await?;
        let finding = &of_machine["groups"][0]["packages"][0]["findings"][0];
        let page = "findings/page?state=fixed&source_package=openssl&group=medium";
        let page = self.read(machine, page).await?;
        for one in [finding, &page["findings"][0]] {
            assert_eq!(one["confirmation"], row["confirmation"]);
        }
        Ok(text(&row["confirmation"]["waits_since"]) > text(&row["since"]))
    }
}

#[tokio::test]
async fn container_24_hours_of_reports_confirm_it() -> TestResult {
    let (mut site, mut web, machine) = Site::start_with_a_fix("findings_confirmed").await?;
    site.let_pass(23 * HOUR, HOUR).await?;
    assert_eq!(site.next(&mut web).await?, "fixed");
    assert!(!site.has_new_start(machine).await?);

    // More than 24 hours after the fix, but the last report came before. A start alone confirms nothing.
    site.let_pass(2 * HOUR, 2 * HOUR).await?;
    site.infra.database.change(UNUSED).await?;
    site.evaluate_again().await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed");
    // The same for new data.
    let newer = Data::with_another_id(
        ago(jiff::SignedDuration::from_hours(1))?,
        "CVE-2024-27394",
        "CVE-2099-27394",
    )?;
    site.source.publish(&newer);
    assert_eq!(site.next_check().await?, "activated");
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed");
    // Without the packages, nobody knows if it stayed away. The same without an answer for them.
    let mut unknown = of(FIXED);
    unknown["packages"] = json!({"state": "unknown", "value": "failed"});
    let mut wrong = of(FIXED);
    wrong["packages"]["value"][0]["version"] = json!("3; wrong");
    for (facts, state) in [(unknown, "fixed"), (wrong, "fixed, not_assessed")] {
        site.report_and_wait(&mut web, &facts).await?;
        assert_eq!(site.state_on(ID, machine).await?, state);
    }
    assert_eq!(site.next(&mut web).await?, "confirmed");
    let row = site.row_on(ID, machine).await?;
    assert_eq!(
        (&row["confirmation"], &row["fix"]),
        (&json!(null), &json!(null))
    );
    let last = format!("openssl: fixed to confirmed, outside_infra, {ID}");
    assert!(site.changes(machine).await?.ends_with(&last));
    let shown = site.read(machine, "findings?state=confirmed").await?;
    assert_eq!(
        (&shown["fixed_count"], &shown["confirmed_count"]),
        (&json!(0), &json!(1))
    );
    assert_eq!(shown["groups"][0]["packages"][0]["findings"][0]["id"], ID);
    // It stays so.
    assert_eq!(site.next(&mut web).await?, "confirmed");
    assert_eq!(site.row_on(ID, machine).await?, row);
    site.stop().await
}

#[tokio::test]
async fn container_a_silent_machine_waits_again() -> TestResult {
    let (mut site, mut web, machine) = Site::start_with_a_fix("findings_silent").await?;
    site.let_pass(23 * HOUR, 4 * HOUR).await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed, not_reporting");
    assert!(!site.has_new_start(machine).await?);
    // The next report ends the gap and not the wait, also more than 24 hours after the fix.
    site.let_pass(2 * HOUR, 4 * HOUR).await?;
    assert_eq!(site.next(&mut web).await?, "fixed");
    assert!(site.has_new_start(machine).await?);
    site.let_pass(23 * HOUR, HOUR).await?;
    assert_eq!(site.next(&mut web).await?, "fixed");
    site.let_pass(2 * HOUR, HOUR).await?;
    assert_eq!(site.next(&mut web).await?, "confirmed");

    // Nobody can report any more with an Agent that somebody revoked.
    let mut other = site.join("web-02").await?;
    for version in [VULNERABLE, FIXED] {
        site.report_and_wait(&mut other, &of(version)).await?;
    }
    let path = format!("/api/v1/machines/{}/identity", other.machine());
    let own = site.infra.url.clone();
    let revoked = site.browser.send("DELETE", &path, &[&own]).await?;
    assert_eq!(revoked.status, 204);
    let state = site.state_on(ID, other.machine()).await?;
    assert_eq!(state, "fixed, agent_revoked");
    site.stop().await
}

#[tokio::test]
async fn container_time_without_the_server_extends_the_wait() -> TestResult {
    let (mut site, mut web, machine) = Site::start_with_a_fix("findings_absence").await?;
    // 30 hours after the fix, and 10 of them without the Server. The last report came 30 minutes before it went away.
    site.let_pass(30 * HOUR, 12 * HOUR + 30).await?;
    site.infra.database.change(ABSENCE).await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed");
    assert_eq!(site.next(&mut web).await?, "fixed");
    assert!(!site.has_new_start(machine).await?, "no new start");
    site.let_pass(3 * HOUR, HOUR).await?;
    assert_eq!(site.next(&mut web).await?, "fixed");
    site.let_pass(2 * HOUR, HOUR).await?;
    assert_eq!(site.next(&mut web).await?, "confirmed");
    site.stop().await
}

/// Infra does not assess the package that somebody else built, so nobody knows if it has the vulnerability.
#[tokio::test]
async fn container_a_package_from_somebody_else_stops_the_wait() -> TestResult {
    let (mut site, mut web, machine) = Site::start_with_a_fix("findings_foreign").await?;
    let [openssl, libssl] = openssl(FIXED);
    let foreign = with(openssl, "origins", json!(["Somebody"]));
    let foreign = facts(["ubuntu", "24.04"], &[foreign, libssl], &[]);
    site.report_and_wait(&mut web, &foreign).await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed, not_assessed");
    site.let_pass(25 * HOUR, HOUR).await?;
    site.report_and_wait(&mut web, &foreign).await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed, not_assessed");
    assert!(!site.has_new_start(machine).await?);
    // The reason of the Machine comes first.
    site.let_pass(4 * HOUR, 4 * HOUR).await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed, not_reporting");
    site.report_and_wait(&mut web, &foreign).await?;
    site.let_pass(25 * HOUR, HOUR).await?;
    assert_eq!(site.next(&mut web).await?, "confirmed");
    site.stop().await
}

#[tokio::test]
async fn container_a_conflict_proves_nothing() -> TestResult {
    let (mut site, _, fixed) = Site::start_with_a_fix("findings_conflict").await?;
    let mut other = site.join("web-02").await?;
    site.report_and_wait(&mut other, &of(VULNERABLE)).await?;
    let open = other.machine();
    let pool = site.infra.database.pool.clone();
    let updated = sqlx::query(UPDATED).bind(open).bind(of(FIXED));
    updated.execute(&pool).await?;
    site.let_pass(25 * HOUR, 0).await?;
    for machine in [fixed, open] {
        sqlx::query(CONFLICT).bind(machine).execute(&pool).await?;
    }
    site.infra.database.change(UNUSED).await?;
    site.evaluate_again().await?;
    assert_eq!(site.state_on(ID, fixed).await?, "fixed, identity_conflict");
    assert_eq!(site.state_on(ID, open).await?, "open");
    // Also after a person ended the conflict, because these reports are from before.
    for machine in [fixed, open] {
        sqlx::query(REVOKED).bind(machine).execute(&pool).await?;
    }
    site.infra.database.change(UNUSED).await?;
    site.evaluate_again().await?;
    assert_eq!(site.state_on(ID, fixed).await?, "fixed, agent_revoked");
    assert_eq!(site.state_on(ID, open).await?, "open");
    // Without the conflict, a start proves nothing with a report that an evaluation used before.
    for machine in [fixed, open] {
        sqlx::query(NO_CONFLICT)
            .bind(machine)
            .execute(&pool)
            .await?;
    }
    site.evaluate_again().await?;
    assert_eq!(site.state_on(ID, fixed).await?, "fixed");
    assert_eq!(site.state_on(ID, open).await?, "open");
    // The control: the same reports prove both when they are new.
    site.infra.database.change(UNUSED).await?;
    site.evaluate_again().await?;
    assert_eq!(site.state_on(ID, fixed).await?, "confirmed");
    assert_eq!(site.state_on(ID, open).await?, "fixed");
    site.stop().await
}
