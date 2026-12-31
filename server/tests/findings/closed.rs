//! The end of a Machine: each of its Findings is Closed and never Fixed, and no evaluation writes after it.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::time::sleep;
use uuid::Uuid;

use super::moved::ASK;
use super::{FIXED, VULNERABLE, deb, openssl};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::facts;
use crate::vulnerability_data::{Site, write_program};

const ID: &str = "CVE-2025-15467";
const KERNEL: &str = "CVE-2024-53104";
const CAME: &str = "openssl: nothing to open, outside_infra, CVE-2025-15467; linux: nothing to open, outside_infra, 28";
const NOT_CLOSED: &str = "SELECT count(*) FROM findings.findings WHERE state <> 'closed'";
const EVALUATED: &str = "SELECT count(*) FROM inventory.evaluated";
const ROWS: &str =
    "SELECT string_agg(one.xmin::text, ' ' ORDER BY one.xmin::text) FROM findings.findings AS one";
/// As a version before the state Closed removed it.
const REMOVED_BEFORE: &str = "UPDATE machines.machines SET removed_at = now() WHERE id = $1";
const JOB_RUNS: &str = "SELECT count(*) FROM river.river_job WHERE state = 'running'";

fn with_kernel(version: &str) -> Value {
    let kernel = deb(
        "linux-image-6.8.0-31-generic",
        "6.8.0-31.31",
        "linux-signed",
    );
    facts(
        ["ubuntu", "24.04"],
        &[&openssl(version)[..], &[kernel]].concat(),
        &[],
    )
}

impl Site {
    pub async fn remove(&mut self, machine: Uuid) -> TestResult {
        let own = self.infra.url.clone();
        let path = format!("/api/v1/machines/{machine}");
        let removed = self.browser.send("DELETE", &path, &[&own]).await?;
        assert_eq!(removed.status, 204, "{removed:?}");
        Ok(())
    }

    async fn machines_in(&mut self, state: &str) -> TestResult<Value> {
        let path = format!("/api/v1/findings/by-machine?state={state}");
        self.browser.get(&path).await?.json()
    }
}

#[tokio::test]
async fn container_a_removed_machine_closes_its_findings() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_closed", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let machine = web.machine();
    for version in [VULNERABLE, FIXED] {
        site.report_and_wait(&mut web, &with_kernel(version))
            .await?;
    }
    assert_eq!(site.infra.database.number(EVALUATED).await?, 1);
    site.remove(machine).await?;
    assert_eq!(site.infra.database.number(EVALUATED).await?, 0);
    for id in [ID, KERNEL] {
        let row = site.row_on(id, machine).await?;
        assert_eq!(
            (&row["state"], &row["is_removed"]),
            (&json!("closed"), &json!(true))
        );
        assert_eq!(
            (&row["fix"], &row["confirmation"]),
            (&json!(null), &json!(null))
        );
        assert_eq!(
            (&row["name"], &row["closed_by"]),
            (&json!("web-01"), &json!("machine_removed"))
        );
    }
    // One change for each source package, and the fix from before stays.
    let changes = site.changes(machine).await?;
    let sorted = |text: &str| {
        let mut parts: Vec<_> = text.split("; ").map(str::to_owned).collect();
        parts.sort();
        parts
    };
    let expected = format!(
        "{CAME}; openssl: open to fixed, outside_infra, {ID}; openssl: fixed to closed, machine_removed, {ID}; \
        linux: open to closed, machine_removed, 28"
    );
    assert_eq!(sorted(&changes), sorted(&expected));
    // Only the list of the closed ones has it.
    let closed = site.machines_in("closed").await?;
    let row = &closed["rows"][0];
    assert_eq!(
        (&row["name"], &row["is_removed"]),
        (&json!("web-01"), &json!(true))
    );
    assert_eq!(
        (&row["finding_count"], &row["attention_count"]),
        (&json!(29), &json!(0))
    );
    assert_eq!(
        (&closed["machines"]["all"], &closed["systems"]),
        (&json!(0), &json!([]))
    );
    for state in ["main_list", "needs_attention", "fixed", "confirmed"] {
        assert_eq!(site.machines_in(state).await?["rows"], json!([]), "{state}");
    }

    // The report of the Machine stays, and the next start evaluates nothing of it.
    let rows = site.infra.database.text(ROWS).await?;
    site.infra.stop_program()?;
    site.start_again_with(&[]).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.infra.database.text(ROWS).await?, rows);
    assert_eq!(site.changes(machine).await?, changes);
    site.stop().await
}

#[tokio::test]
async fn container_no_evaluation_writes_after_the_end_of_its_machine() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_removed_meanwhile", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let first = facts(["ubuntu", "24.04"], &openssl(VULNERABLE), &[]);
    site.report_and_wait(&mut web, &first).await?;
    write_program(&site.folder, "test -z \"$packages\" || sleep 5")?;
    // The match of the kernel is new, so it runs while somebody removes the Machine.
    site.report(&mut web, &with_kernel(FIXED)).await?;
    let begin = Instant::now();
    while site.infra.database.number(JOB_RUNS).await? == 0 {
        assert!(begin.elapsed() < JOBS_LIMIT, "no job began");
        sleep(Duration::from_millis(10)).await;
    }
    site.remove(web.machine()).await?;
    assert_eq!(site.infra.database.number(JOB_RUNS).await?, 1, "too late");
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.infra.database.number(NOT_CLOSED).await?, 0);
    let expected = format!(
        "openssl: nothing to open, outside_infra, {ID}; openssl: open to closed, machine_removed, {ID}"
    );
    assert_eq!(site.changes(web.machine()).await?, expected);
    site.stop().await
}

/// Its rows stay as they are, and no page has them.
#[tokio::test]
async fn container_a_machine_that_was_removed_before_is_on_no_page() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_removed_before", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let first = facts(["ubuntu", "24.04"], &openssl(VULNERABLE), &[]);
    site.report_and_wait(&mut web, &first).await?;
    assert_eq!(site.machines_in("main_list").await?["row_count"], 1);
    let remove = sqlx::query(REMOVED_BEFORE).bind(web.machine());
    remove.execute(&site.infra.database.pool).await?;
    for state in ["main_list", "needs_attention", "fixed", "closed"] {
        assert_eq!(site.machines_in(state).await?["row_count"], 0, "{state}");
    }
    assert_eq!(site.one(ID, "machines").await?.0, 404);
    site.stop().await
}

#[tokio::test]
async fn container_the_extra_record_of_a_new_installation_closes_its_findings() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_extra_record", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut old = site.join("web-09").await?;
    let of = |version: &str| facts(["ubuntu", "24.04"], &openssl(version), &[]);
    for version in [VULNERABLE, FIXED] {
        site.report_and_wait(&mut old, &of(version)).await?;
    }
    // Without the new installation, the next report would confirm the fix.
    site.let_pass(25 * 60, 60).await?;
    let mut new = site.join("web-09").await?;
    site.report_and_wait(&mut new, &of(VULNERABLE)).await?;
    site.report_and_wait(&mut new, &of(FIXED)).await?;
    let (old, new) = (old.machine(), new.machine());
    let ask = sqlx::query(ASK).bind(old).bind(new);
    ask.execute(&site.infra.database.pool).await?;
    let path = format!("/api/v1/machines/{new}/replacement");
    let body = json!({"machine_id": old.to_string()}).to_string();
    let answer = site.browser.send_json("POST", &path, &body).await?;
    assert_eq!(answer.status, 204, "{answer:?}");
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.state_on(ID, new).await?, "closed");
    let last = format!("openssl: fixed to closed, machine_removed, {ID}");
    assert!(site.changes(new).await?.ends_with(&last));
    // The wait of the record that goes on began again with the first report of the new installation.
    let row = site.row_on(ID, old).await?;
    assert_eq!(row["state"], "fixed");
    let times = [&row["since"], &row["confirmation"]["waits_since"]].map(Value::to_string);
    assert!(times[0] < times[1], "{times:?}");
    site.stop().await
}
