//! An accepted risk with the real Grype: what it covers, what it saves, and what it refuses.

use serde_json::{Value, json};
use uuid::Uuid;

use super::restart::{used, with_uses};
use super::returned::RETURNED_NOW;
use super::{FIXED, VULNERABLE, deb, openssl, text};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::reported::{Reporter, facts};

pub const ID: &str = "CVE-2025-15467";
pub const REASON: &str = "Payment <b>freeze</b>";
/// Each entry of an accepted risk as `Machine person ID reason day`, by the name of the Machine.
const ENTRIES: &str = "SELECT coalesce(string_agg(concat_ws(' ', machine.name, person, vulnerability_id, reason, until), '; '
        ORDER BY machine.name), '') FROM history.entries JOIN machines.machines AS machine ON machine.id = machine_id
    WHERE action = 'risk_accepted'";
pub const SAVED: &str = "SELECT format('%s %s %s', (SELECT count(*) FROM findings.acceptances),
    (SELECT count(*) FROM findings.accepted_findings), (SELECT count(*) FROM history.entries WHERE action = 'risk_accepted'))";
pub const ACCEPTED_NOW: &str = "SELECT count(*) FROM findings.accepted_now";
/// As if the end date came.
pub const IT_ENDS_TODAY: &str =
    "UPDATE findings.acceptances SET until = (now() AT TIME ZONE 'UTC')::date";

pub fn of(version: &str) -> Value {
    facts(["ubuntu", "24.04"], &openssl(version), &[])
}

/// This many days from now, as the interface sends it.
pub fn day(number: i64) -> TestResult<String> {
    Ok(ago(days(-number))?.strftime("%Y-%m-%d").to_string())
}

pub fn body(machines: &[Uuid], until: &str) -> Value {
    json!({"machine_ids": machines, "until": until, "reason": REASON})
}

impl Site {
    pub async fn ask_to_accept(&mut self, id: &str, body: &Value) -> TestResult<(u16, Value)> {
        let path = format!("/api/v1/vulnerabilities/{id}/acceptances");
        let answer = self
            .browser
            .send_json("POST", &path, &body.to_string())
            .await?;
        let read = answer.json()?;
        let error = read["error"]["code"].clone();
        Ok((
            answer.status,
            if answer.status == 200 { read } else { error },
        ))
    }

    /// Until 30 days from now. Gives how many Machines were accepted.
    pub async fn accept(&mut self, id: &str, machines: &[Uuid]) -> TestResult<i64> {
        let (status, answer) = self.ask_to_accept(id, &body(machines, &day(30)?)).await?;
        assert_eq!(status, 200, "{answer}");
        Ok(answer["machine_count"].as_i64().ok_or("no number")?)
    }

    pub async fn open_ones(&mut self, names: &[&str]) -> TestResult<Vec<Reporter>> {
        let mut all = Vec::new();
        for name in names {
            let mut web = self.join(name).await?;
            self.report_and_wait(&mut web, &of(VULNERABLE)).await?;
            all.push(web);
        }
        Ok(all)
    }

    /// The names in the Main List by Machine.
    pub async fn in_main_list(&mut self) -> TestResult<Vec<String>> {
        let answer = self.list(super::browse::BY_MACHINE, "").await?;
        let rows = answer["rows"].as_array().ok_or("no rows")?.iter();
        let mut names: Vec<_> = rows.map(|one| text(&one["name"]).to_owned()).collect();
        names.sort();
        Ok(names)
    }
}

#[tokio::test]
async fn container_an_accepted_finding_leaves_the_main_list() -> TestResult {
    let mut site = Site::start("accepted", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut all = site.open_ones(&["web-01", "web-02", "web-03"]).await?;
    let ids: Vec<_> = all.iter().map(Reporter::machine).collect();
    let before = site.row_on(ID, ids[0]).await?;
    let changes = site.changes(ids[0]).await?;
    assert_eq!(site.accept(ID, &ids[..2]).await?, 2);

    assert_eq!(site.in_main_list().await?, ["web-03"]);
    let until = day(30)?;
    let risk = json!({"person": "local_account", "reason": REASON, "until": until});
    let mut expected = before.clone();
    expected["accepted_risk"] = risk.clone();
    assert_eq!(
        site.row_on(ID, ids[0]).await?,
        expected,
        "only the risk is new"
    );
    assert_eq!(site.changes(ids[0]).await?, changes);
    assert_eq!(site.row_on(ID, ids[2]).await?["accepted_risk"], json!(null));
    let entry = |name: &str| format!("{name} local_account {ID} {REASON} {until}");
    let entries = [entry("web-01"), entry("web-02")].join("; ");
    assert_eq!(site.infra.database.text(ENTRIES).await?, entries);
    let page = site.browser.get("/api/v1/history-entries").await?.json()?;
    let newest = &page["history_entries"][0];
    assert_eq!(newest["action"], "risk_accepted");
    let expected = json!({"vulnerability_id": ID, "reason": REASON, "until": until});
    assert_eq!(newest["accepted_risk"], expected);

    // The same request again finds nothing, and saves nothing.
    assert_eq!(site.infra.database.text(SAVED).await?, "1 2 2");
    assert_eq!(site.accept(ID, &ids[..2]).await?, 0);
    assert_eq!(site.infra.database.text(SAVED).await?, "1 2 2");
    // The log has no text of a person.
    assert!(!site.infra.log()?.contains("freeze"));

    // An update without a restart changes the state, and the risk stays accepted.
    let uses = [used("libssl3t64", Some(VULNERABLE), "nginx.service")];
    site.report_and_wait(&mut all[0], &with_uses(of(FIXED), &uses))
        .await?;
    let row = site.row_on(ID, ids[0]).await?;
    assert_eq!(
        (&row["state"], &row["accepted_risk"]),
        (&json!("restart_needed"), &risk)
    );
    assert_eq!(site.in_main_list().await?, ["web-03"]);

    // On the end date, no job runs, and both are back.
    site.infra.database.change(IT_ENDS_TODAY).await?;
    assert_eq!(site.in_main_list().await?, ["web-01", "web-02", "web-03"]);
    assert_eq!(site.row_on(ID, ids[0]).await?["accepted_risk"], json!(null));
    // Somebody can accept it again.
    assert_eq!(site.accept(ID, &ids[..1]).await?, 1);
    site.stop().await
}

#[tokio::test]
async fn container_a_wrong_acceptance_saves_nothing() -> TestResult {
    let mut site = Site::start("accepted_wrong", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let web = site.open_ones(&["web-01"]).await?.remove(0).machine();
    let good = body(&[web], &day(30)?);
    let with = |field: &str, value: Value| {
        let mut body = good.clone();
        body[field] = value;
        body
    };
    let invalid = || (400, json!("invalid_request"));
    let many: Vec<_> = (0..5001).map(|_| Uuid::now_v7()).collect();
    for (wrong, expected) in [
        (with("reason", json!("")), invalid()),
        (with("reason", json!(" \n ")), invalid()),
        (with("reason", json!("a".repeat(1001))), invalid()),
        (with("reason", json!("a\0b")), invalid()),
        (with("until", json!("tomorrow")), invalid()),
        (with("machine_ids", json!([])), invalid()),
        (with("machine_ids", json!(many)), invalid()),
        (with("machine_ids", json!(["web-01"])), invalid()),
        (with("everywhere", json!(true)), invalid()),
        (json!({}), invalid()),
        (
            with("until", json!(day(0)?)),
            (400, json!("end_not_permitted")),
        ),
        (
            with("until", json!(day(-1)?)),
            (400, json!("end_not_permitted")),
        ),
        (
            with("until", json!(day(367)?)),
            (400, json!("end_not_permitted")),
        ),
        (
            with("until", json!("0000-01-01")),
            (400, json!("end_not_permitted")),
        ),
    ] {
        assert_eq!(site.ask_to_accept(ID, &wrong).await?, expected);
    }
    for id in ["CVE-1", "CVE%20"] {
        let answer = site.ask_to_accept(id, &good).await?;
        assert_eq!(answer, (404, json!("not_found")), "{id}");
    }
    assert_eq!(site.infra.database.text(SAVED).await?, "0 0 0");
    assert_eq!(site.in_main_list().await?, ["web-01"]);

    // The most that is permitted, with 4,999 Machines that Infra does not know.
    let mut most = many[..4999].to_vec();
    most.push(web);
    let mut body = body(&most, &day(1)?);
    body["reason"] = json!("ü".repeat(1000));
    assert_eq!(
        site.ask_to_accept(ID, &body).await?,
        (200, json!({"machine_count": 1}))
    );
    assert_eq!(site.infra.database.text(SAVED).await?, "1 1 1");
    site.stop().await
}

/// The Machine and the source package that come later, and the Machines that are fixed or removed since the form opened.
#[tokio::test]
async fn container_a_new_machine_is_not_accepted() -> TestResult {
    let mut site = Site::start("accepted_new", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut all = site.open_ones(&["web-01", "web-02", "web-03"]).await?;
    let ids: Vec<_> = all.iter().map(Reporter::machine).collect();
    site.report_and_wait(&mut all[1], &of(FIXED)).await?;
    site.remove(ids[2]).await?;
    let chosen = [ids[0], ids[1], ids[2], Uuid::now_v7()];
    assert_eq!(site.accept(ID, &chosen).await?, 1);
    assert!(site.in_main_list().await?.is_empty());
    let entries = site.infra.database.text(ENTRIES).await?;
    assert!(
        entries.starts_with("web-01 ") && !entries.contains("; "),
        "{entries}"
    );

    site.open_ones(&["web-04"]).await?;
    assert_eq!(site.in_main_list().await?, ["web-04"]);

    // As a second source package with the same vulnerability on a Machine that has an accepted one.
    sqlx::query(OTHER_SOURCE)
        .bind(ids[0])
        .execute(&site.infra.database.pool)
        .await?;
    assert_eq!(site.in_main_list().await?, ["web-01", "web-04"]);
    assert_eq!(site.row_on(ID, ids[0]).await?["accepted_risk"], json!(null));
    let shown = site.read(ids[0], "findings").await?;
    let packages = &shown["groups"][0]["packages"];
    assert_eq!(packages.as_array().map(Vec::len), Some(1));
    assert_eq!(packages[0]["source_package"], "openssl-fips");
    // The next request accepts only the new one.
    assert_eq!(site.accept(ID, &ids[..1]).await?, 1);
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 2);
    assert!(!site.row_on(ID, ids[0]).await?["accepted_risk"].is_null());
    // After the end date, one request accepts both source packages again.
    site.infra.database.change(IT_ENDS_TODAY).await?;
    assert_eq!(site.accept(ID, &ids[..1]).await?, 1);
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 2);
    assert_eq!(site.infra.database.number(RETURNED_NOW).await?, 0);
    site.stop().await
}

const OTHER_SOURCE: &str =
    "INSERT INTO findings.findings (machine_id, source_package, state, since, packages, list_id)
    SELECT machine_id, 'openssl-fips', state, since, packages, list_id FROM findings.findings
    WHERE machine_id = $1 AND source_package = 'openssl'";

/// A kernel is one source package with many vulnerabilities, and only one of them is accepted.
#[tokio::test]
async fn container_an_acceptance_covers_only_its_vulnerability() -> TestResult {
    let mut site = Site::start("accepted_kernel", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let kernel = deb(
        "linux-image-6.8.0-31-generic",
        "6.8.0-31.31",
        "linux-signed",
    );
    let mut web = site.join("web-01").await?;
    let facts = facts(
        ["ubuntu", "24.04"],
        &[&openssl(VULNERABLE)[..], &[kernel]].concat(),
        &[],
    );
    site.report_and_wait(&mut web, &facts).await?;
    let machine = web.machine();
    assert_eq!(site.short_assessment(machine).await?, "assessed 29");
    assert_eq!(site.accept("CVE-2024-53104", &[machine]).await?, 1);
    assert_eq!(site.short_assessment(machine).await?, "assessed 28");
    // An evaluation without news keeps it.
    site.report_and_wait(&mut web, &facts).await?;
    assert_eq!(site.short_assessment(machine).await?, "assessed 28");
    assert_eq!(site.counts("needs_attention").await?, [0; 4]);
    assert_eq!(site.counts("accepted").await?, [1, 1, 1, 1]);

    // The page of a CVE has only its own decision, also when another CVE of the same package has one.
    assert_eq!(site.accept("CVE-2024-26922", &[machine]).await?, 1);
    let path = "/api/v1/vulnerabilities/CVE-2024-53104";
    let detail = site.list(path, "").await?;
    assert_eq!(detail["acceptances"].as_array().map(Vec::len), Some(1));
    // Both are back, and the one that somebody accepts again leaves the other one as it is.
    site.infra.database.change(IT_ENDS_TODAY).await?;
    assert_eq!(site.accept("CVE-2024-26922", &[machine]).await?, 1);
    for (id, cause) in [
        ("CVE-2024-53104", json!("time")),
        ("CVE-2024-26922", json!(null)),
    ] {
        assert_eq!(
            site.row_on(id, machine).await?["returned_risk"]["cause"],
            cause,
            "{id}"
        );
    }
    site.stop().await
}
