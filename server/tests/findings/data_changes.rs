//! New data with the real Grype: it closes a Finding and never fixes one, it changes its values, and it brings one back.

use serde_json::{Value, json};
use uuid::Uuid;

use super::restart::{used, with_uses};
use super::{FIXED, VULNERABLE, openssl, text};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::{JOBS_LIMIT, update};
use crate::vulnerability_data::reported::facts;

const UBUNTU: [&str; 2] = ["ubuntu", "24.04"];
const ID: &str = "CVE-2025-15467";
/// The same vulnerability in data that has another ID for it, so the first one is gone and this one is new.
pub const OTHER_ID: &str = "CVE-2099-15467";
const OPENED: &str = "openssl: nothing to open, outside_infra, CVE-2025-15467";
/// What each write changes, also one with the same content.
const ROWS: &str = "SELECT string_agg(one.xmin::text, ' ' ORDER BY one.xmin::text) FROM (
    SELECT xmin FROM findings.findings UNION ALL SELECT xmin FROM findings.evaluations
    UNION ALL SELECT xmin FROM findings.changes UNION ALL SELECT xmin FROM inventory.evaluated) AS one";
/// As before the first evaluation of this version.
const NOTHING_EVALUATED: &str = "DELETE FROM inventory.evaluated";
pub const NOT_EVALUATED: &str = "SELECT count(*) FROM inventory.inventories AS report LEFT JOIN inventory.evaluated AS last
    USING (machine_id) WHERE last.facts IS DISTINCT FROM report.facts OR last.reported_at IS DISTINCT FROM report.reported_at";
fn of(version: &str) -> Value {
    facts(UBUNTU, &openssl(version), &[])
}

impl Site {
    pub async fn new_data(&mut self, data: &Data) -> TestResult {
        self.source.publish(data);
        assert_eq!(self.next_check().await?, "activated");
        self.wait_for_jobs(JOBS_LIMIT).await
    }
}

#[tokio::test]
async fn container_a_withdrawn_cve_is_closed() -> TestResult {
    let mut site = Site::start("findings_withdrawn", &Data::new(ago(days(2))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let uses = [used("libssl3t64", Some(VULNERABLE), "nginx.service")];
    let waiting = with_uses(of(FIXED), &uses);
    let mut without_packages = of(VULNERABLE);
    without_packages["packages"] = json!({"state": "unknown", "value": "failed"});
    let mut machines = Vec::new();
    for (name, last) in [
        ("web-01", &of(VULNERABLE)),
        ("web-02", &waiting),
        ("web-03", &of(FIXED)),
        ("web-04", &without_packages),
    ] {
        let mut web = site.join(name).await?;
        site.report_and_wait(&mut web, &of(VULNERABLE)).await?;
        site.report_and_wait(&mut web, last).await?;
        machines.push(web.machine());
    }
    let [open, waiting, fixed, unknown] = machines[..] else {
        return Err("not four Machines".into());
    };
    let of_fixed = site.changes(fixed).await?;
    let before = site.row_on(ID, fixed).await?;
    site.new_data(&Data::with_another_id(ago(days(1))?, ID, OTHER_ID)?)
        .await?;

    let new = format!("openssl: nothing to open, new_data, {OTHER_ID}");
    let closed = format!("openssl: open to closed, new_data, {ID}");
    assert_eq!(
        site.changes(open).await?,
        format!("{OPENED}; {new}; {closed}")
    );
    let last = format!("openssl: restart_needed to closed, new_data, {ID}");
    assert!(site.changes(waiting).await?.ends_with(&last));
    let had = json!([{"name": "libssl3t64", "version": VULNERABLE, "architecture": "amd64"}]);
    // The last one still has the Inventory from before its report without packages.
    for machine in [open, waiting, unknown] {
        let row = site.row_on(ID, machine).await?;
        assert_eq!(
            (&row["state"], &row["closed_by"], &row["is_removed"]),
            (&json!("closed"), &json!("new_data"), &json!(false))
        );
        assert_eq!((&row["fix"], &row["restart"]), (&json!(null), &json!(null)));
        assert_eq!(row["installed"][0], had[0]);
    }
    // Nobody asks the new data about a version that is gone.
    assert_eq!(site.row_on(ID, fixed).await?, before);
    assert_eq!(site.changes(fixed).await?, of_fixed);

    // The page of the Machine shows it only when somebody asks, and no number counts it.
    assert_eq!(site.short_assessment(open).await?, "assessed 1");
    let shown = site.read(open, "findings").await?;
    assert_eq!(
        (&shown["closed_count"], &shown["groups"][0]["count"]),
        (&json!(1), &json!(1))
    );
    let shown = site.read(open, "findings?state=closed").await?;
    let finding = &shown["groups"][0]["packages"][0]["findings"][0];
    assert_eq!(
        (&finding["id"], &finding["state"], &finding["closed_by"]),
        (&json!(ID), &json!("closed"), &json!("new_data"))
    );
    let page = "findings/page?state=closed&source_package=openssl&group=medium";
    assert_eq!(
        site.read(open, page).await?["findings"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    // A start without news writes nothing.
    let rows = site.infra.database.text(ROWS).await?;
    site.infra.stop_program()?;
    site.start_again_with(&[]).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.infra.database.text(ROWS).await?, rows);

    // After the end of the Machine, the reason of the data stays, and the other Finding gets the one of the Machine.
    let changes = site.changes(open).await?;
    site.remove(open).await?;
    let last = format!("openssl: open to closed, machine_removed, {OTHER_ID}");
    assert_eq!(site.changes(open).await?, format!("{changes}; {last}"));
    for (id, reason) in [(ID, "new_data"), (OTHER_ID, "machine_removed")] {
        let row = site.row_on(id, open).await?;
        assert_eq!(
            (&row["closed_by"], &row["is_removed"]),
            (&json!(reason), &json!(true))
        );
    }
    site.stop().await
}

/// The values of each change of a Machine on the page of the CVE, the newest first.
async fn values_on(site: &mut Site, machine: Uuid) -> TestResult<Vec<[Value; 9]>> {
    let (status, answer) = site.one(ID, "changes").await?;
    assert_eq!(status, 200, "{answer}");
    let changes = answer["changes"].as_array().ok_or("no changes")?.iter();
    let own = changes.filter(|one| one["machine_id"] == json!(machine));
    let names = [
        "old_state",
        "new_state",
        "old_fix",
        "new_fix",
        "old_severity",
        "new_severity",
        "old_is_exploited",
        "new_is_exploited",
        "data_published_at",
    ];
    Ok(own.map(|one| names.map(|name| one[name].clone())).collect())
}

#[tokio::test]
async fn container_new_data_changes_the_values() -> TestResult {
    let mut site = Site::start("findings_values", &Data::new(ago(days(3))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut first = site.join("web-01").await?;
    let mut second = site.join("web-02").await?;
    for web in [&mut first, &mut second] {
        site.report_and_wait(web, &of(VULNERABLE)).await?;
    }
    let since = site.row_on(ID, first.machine()).await?["since"].clone();
    let newer = Data::with_other_values(ago(days(2))?)?;
    site.new_data(&newer).await?;
    let published = |data: &Data| data.published_at.strftime("%Y-%m-%dT%H:%M:%S.000000Z");
    let opened = json!([null, "open", null, null, null, null, null, null, null]);
    let worse = json!([
        "open",
        "open",
        "not_in_sources",
        "refused",
        "medium",
        "high",
        false,
        true,
        published(&newer).to_string()
    ]);
    for web in [&first, &second] {
        let values = values_on(&mut site, web.machine()).await?;
        assert_eq!(json!(values), json!([worse, opened]));
        let one = format!("{OPENED}; openssl: open to open, new_data, {ID}");
        assert_eq!(site.changes(web.machine()).await?, one);
    }
    // It is the same Finding, in the group of the exploited ones.
    let row = site.row_on(ID, first.machine()).await?;
    assert_eq!(
        (&row["since"], &row["fix"], &row["came_back"]),
        (&since, &json!("refused"), &json!(false))
    );
    let shown = site.read(first.machine(), "findings").await?;
    assert_eq!(shown["groups"][0]["group"], "exploited");

    // The way back is a change too.
    let newest = Data::new(ago(days(1))?)?;
    site.new_data(&newest).await?;
    let better = json!([
        "open",
        "open",
        "refused",
        "not_in_sources",
        "high",
        "medium",
        true,
        false,
        published(&newest).to_string()
    ]);
    let values = values_on(&mut site, first.machine()).await?;
    assert_eq!(json!(values), json!([better, worse, opened]));

    // The Machine offers the update now.
    let updates = ["openssl", "libssl3t64"].map(|name| update(name, FIXED, "openssl", "Ubuntu"));
    let offered = facts(UBUNTU, &openssl(VULNERABLE), &updates);
    for _ in 0..2 {
        site.report_and_wait(&mut first, &offered).await?;
    }
    let values = values_on(&mut site, first.machine()).await?;
    let available = json!([
        "open",
        "open",
        "not_in_sources",
        "available",
        null,
        null,
        null,
        null,
        null
    ]);
    assert_eq!(json!(values), json!([available, better, worse, opened]));
    let last = format!("openssl: open to open, outside_infra, {ID}");
    assert!(site.changes(first.machine()).await?.ends_with(&last));
    site.stop().await
}

#[tokio::test]
async fn container_a_closed_finding_opens_again() -> TestResult {
    let mut site = Site::start("findings_opens_again", &Data::new(ago(days(4))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut open = site.join("web-01").await?;
    site.report_and_wait(&mut open, &of(VULNERABLE)).await?;
    let mut fixed = site.join("web-02").await?;
    for version in [VULNERABLE, FIXED] {
        site.report_and_wait(&mut fixed, &of(version)).await?;
    }
    site.new_data(&Data::with_another_id(ago(days(3))?, ID, OTHER_ID)?)
        .await?;
    let before = site.changes(open.machine()).await?;
    let closed = site.row_on(ID, open.machine()).await?;
    assert_eq!(closed["state"], "closed");

    site.new_data(&Data::new(ago(days(2))?)?).await?;
    let back = site.row_on(ID, open.machine()).await?;
    assert_eq!(
        (&back["state"], &back["came_back"], &back["closed_by"]),
        (&json!("open"), &json!(true), &json!(null))
    );
    assert!(text(&back["since"]) > text(&closed["since"]));
    let changes = site.changes(open.machine()).await?;
    let expected = format!(
        "{before}; openssl: open to closed, new_data, {OTHER_ID}; openssl: closed to open, new_data, {ID}"
    );
    assert_eq!(changes, expected);

    // The version with the fix has it too, so a Fixed one opens again without a report.
    let before = site.changes(fixed.machine()).await?;
    assert_eq!(site.state_on(ID, fixed.machine()).await?, "fixed");
    // Without the evaluated Inventory, the data comes first with the current one.
    site.infra.database.change(NOTHING_EVALUATED).await?;
    site.new_data(&Data::with_a_later_fix(ago(days(1))?)?)
        .await?;
    assert_eq!(site.infra.database.number(NOT_EVALUATED).await?, 0);
    let back = site.row_on(ID, fixed.machine()).await?;
    assert_eq!(
        (&back["state"], &back["came_back"]),
        (&json!("open"), &json!(true))
    );
    let changes = format!("{before}; openssl: fixed to open, new_data, {ID}");
    assert_eq!(site.changes(fixed.machine()).await?, changes);
    site.stop().await
}
