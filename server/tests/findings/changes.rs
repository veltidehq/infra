//! The date of a Finding and the one saved change of each group: after a report, without news, without an answer, after an
//! update and after new data.

use serde_json::{Value, json};
use sqlx::Executor;

use super::{FIXED, VULNERABLE, deb, openssl};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::{facts, with};

const UBUNTU: [&str; 2] = ["ubuntu", "24.04"];
const OLD_DATE: &str = "UPDATE findings.findings SET since = '2026-01-02T03:04:05.123456Z'";
/// What a change of the rows gives another value, also when the new row has the same content.
const ROWS: &str = "SELECT string_agg(one.xmin::text, ' ' ORDER BY one.xmin::text) FROM (
    SELECT xmin FROM findings.findings UNION ALL SELECT xmin FROM findings.evaluations) AS one";
const WITHOUT_A_NAME: &str =
    "INSERT INTO findings.lists (digest, findings) VALUES (sha256('a'), '[]')";
const LISTS_WITHOUT_A_NAME: &str = "SELECT count(*) FROM findings.lists WHERE digest = sha256('a')";
const LISTS: &str = "SELECT count(*) FROM findings.lists";
const OF_ACTIVE_DATA: &str = "SELECT count(*) FROM findings.changes AS change
    JOIN vulndata.data_versions AS data ON data.id = change.data_version_id WHERE data.is_active";

#[tokio::test]
async fn container_each_group_of_findings_has_its_date_and_one_change() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_changes", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut reporter = site.join("web-01").await?;
    let machine = reporter.machine();
    assert_eq!(site.short_assessment(machine).await?, "waiting null");
    assert_eq!(
        site.read(machine, "findings").await?,
        json!({"accepted_count": 0, "fixed_count": 0, "confirmed_count": 0, "closed_count": 0, "groups": []})
    );

    let bash = deb("bash", "5.2.21-2ubuntu4", "bash");
    let of = |version: &str| {
        let packages = [&openssl(version)[..], std::slice::from_ref(&bash)].concat();
        facts(UBUNTU, &packages, &[])
    };
    site.report(&mut reporter, &of(VULNERABLE)).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    // Two packages of one source are one Finding.
    let row = "medium openssl CVE-2025-15467 not_in_sources: libssl3t64 openssl";
    assert_eq!(site.shown_findings(machine).await?, [row]);
    assert_eq!(site.short_assessment(machine).await?, "assessed 1");
    let found = site.read(machine, "findings").await?;
    let group = &found["groups"][0];
    assert_eq!(
        (&group["count"], &group["packages"][0]["count"]),
        (&json!(1), &json!(1))
    );
    let finding = &group["packages"][0]["findings"][0];
    let named = |name: &str| json!({"name": name, "version": VULNERABLE, "architecture": "amd64"});
    let mut expected = json!({"id": "CVE-2025-15467", "severity": "medium", "score": 9.8, "is_exploited": false,
        "fix": "not_in_sources", "state": "open", "packages": [named("libssl3t64"), named("openssl")],
        "restart": null, "old_versions": [], "came_back": false, "confirmation": null, "closed_by": null, "removed_packages": [],
        "accepted_risk": null, "returned_risk": null});
    expected["since"] = finding["since"].clone();
    assert_eq!(*finding, expected);
    let first = "openssl: nothing to open, outside_infra, CVE-2025-15467";
    assert_eq!(site.changes(machine).await?, first);
    assert_eq!(site.infra.database.number(OF_ACTIVE_DATA).await?, 1);

    // The same packages again: the same date, no other change, and not one row that Infra wrote again.
    site.infra.database.change(OLD_DATE).await?;
    let rows = site.infra.database.text(ROWS).await?;
    let mut again = of(VULNERABLE);
    if let Some(packages) = again["packages"]["value"].as_array_mut() {
        packages.reverse();
    }
    site.report(&mut reporter, &again).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let since = |found: &Value| found["groups"][0]["packages"][0]["findings"][0]["since"].clone();
    let old = json!("2026-01-02T03:04:05.123456Z");
    assert_eq!(since(&site.read(machine, "findings").await?), old);
    assert_eq!(
        site.infra.database.text(ROWS).await?,
        rows,
        "a row without news"
    );
    assert_eq!(site.changes(machine).await?, first);

    // Without the packages, and without an answer for them, nothing ends.
    let mut unknown = of(VULNERABLE);
    unknown["packages"] = json!({"state": "unknown", "value": "failed"});
    unknown["updates"] = json!({"state": "unknown", "value": "failed"});
    let failed = openssl(VULNERABLE).map(|one| with(one, "version", json!("3; wrong")));
    for (facts, state) in [
        (unknown, "no_packages 1"),
        (facts(UBUNTU, &failed, &[]), "no_data 1"),
    ] {
        site.report(&mut reporter, &facts).await?;
        site.wait_for_jobs(JOBS_LIMIT).await?;
        assert_eq!(site.short_assessment(machine).await?, state);
        let found = site.read(machine, "findings").await?;
        assert_eq!(since(&found), old, "{state}");
        assert_eq!(site.changes(machine).await?, first, "{state}");
    }

    site.report(&mut reporter, &of(FIXED)).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.short_assessment(machine).await?, "assessed 0");
    assert!(site.shown_findings(machine).await?.is_empty());
    let both = format!("{first}; openssl: open to fixed, outside_infra, CVE-2025-15467");
    assert_eq!(site.changes(machine).await?, both);

    // Nobody can change what Infra saved, also not with the rights of a superuser.
    for change in [
        "UPDATE findings.changes SET cause = 'new_data'",
        "DELETE FROM findings.changes",
        "TRUNCATE findings.changes",
        "SET session_replication_role = replica; DELETE FROM findings.changes",
    ] {
        let mut connection = site.infra.database.pool.acquire().await?.detach();
        let refused = connection.execute(sqlx::raw_sql(change)).await.err();
        let state = refused
            .as_ref()
            .and_then(|error| error.as_database_error()?.code());
        assert_eq!(state.as_deref(), Some("42501"), "{change}");
    }
    assert_eq!(site.changes(machine).await?, both);
    site.stop().await
}

const FIRST_PAGE: &str = "findings/page?source_package=linux&group=medium";

/// The kernel of the older image of 24.04, which has 28 vulnerabilities in the data of the tests.
fn kernel() -> Value {
    let image = deb(
        "linux-image-6.8.0-31-generic",
        "6.8.0-31.31",
        "linux-signed",
    );
    facts(UBUNTU, &[image], &[])
}

#[tokio::test]
async fn container_new_data_is_the_cause_of_its_changes() -> TestResult {
    let older = Data::new(ago(days(2))?)?;
    let mut site = Site::start_without_data("findings_new_data", &older).await?;
    let ids = site.plant(&[kernel(), kernel()]).await?;
    site.activate(&older).await?;
    let first = "linux: nothing to open, outside_infra, 28";
    for id in &ids {
        assert_eq!(site.changes(*id).await?, first);
    }
    // Both Machines and both changes have one list.
    assert_eq!(site.infra.database.number(LISTS).await?, 1);
    let mut dates = Vec::new();
    for id in &ids {
        let first = site.read(*id, FIRST_PAGE).await?;
        dates.push(first["findings"][0]["since"].clone());
    }

    site.infra.database.change(WITHOUT_A_NAME).await?;
    let newer = Data::with_another_id(ago(days(1))?, "CVE-2024-27394", "CVE-2099-27394")?;
    site.source.publish(&newer);
    assert_eq!(site.next_check().await?, "activated");
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let expected = format!(
        "{first}; linux: nothing to open, new_data, CVE-2099-27394; linux: open to closed, new_data, CVE-2024-27394"
    );
    for (id, date) in ids.iter().zip(dates) {
        assert_eq!(site.changes(*id).await?, expected);
        assert_eq!(site.short_assessment(*id).await?, "assessed 28");
        let last = format!("{FIRST_PAGE}&cursor=3.CVE-2024-27021");
        let last = site.read(*id, &last).await?;
        assert_eq!(last["findings"][0]["id"], "CVE-2099-27394");
        assert_ne!(last["findings"][0]["since"], date);
        // The other ones keep their date.
        let first = site.read(*id, FIRST_PAGE).await?;
        assert_eq!(first["findings"][0]["since"], date);
    }
    // The page of the CVE names the data that ended it, also when no Machine has it any more.
    let published = newer.published_at.strftime("%Y-%m-%dT%H:%M:%S.000000Z");
    let ended = format!("planted linux: open to closed, new_data of {published}");
    let came = "planted linux: nothing to open, outside_infra".to_owned();
    let expected = [ended.clone(), ended, came.clone(), came];
    assert_eq!(site.changes_of("CVE-2024-27394").await?, expected);
    let came = format!("planted linux: nothing to open, new_data of {published}");
    let expected = [came.clone(), came];
    assert_eq!(site.changes_of("CVE-2099-27394").await?, expected);
    assert_eq!(site.infra.database.number(LISTS_WITHOUT_A_NAME).await?, 0);
    // Each list that a change or a Machine names is still there.
    assert_eq!(site.infra.database.number(LISTS).await?, 4);
    site.stop().await
}

/// A report during the loss of the files changes nothing, and the next data evaluates it.
#[tokio::test]
async fn container_without_the_files_of_the_data_the_last_evaluation_stays() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_lost_files", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut reporter = site.join("web-01").await?;
    let machine = reporter.machine();
    site.report(&mut reporter, &facts(UBUNTU, &openssl(VULNERABLE), &[]))
        .await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let before = site.shown_findings(machine).await?;
    let first = "openssl: nothing to open, outside_infra, CVE-2025-15467";
    assert_eq!((before.len(), &*site.changes(machine).await?), (1, first));

    std::fs::remove_dir_all(site.data_folder().join("versions").join(data.checksum()))?;
    site.report(&mut reporter, &facts(UBUNTU, &openssl(FIXED), &[]))
        .await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.shown_findings(machine).await?, before);
    assert_eq!(site.changes(machine).await?, first);
    assert_eq!(site.next_check().await?, "activated");
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert!(site.shown_findings(machine).await?.is_empty());
    let both = format!("{first}; openssl: open to fixed, outside_infra, CVE-2025-15467");
    assert_eq!(site.changes(machine).await?, both);
    site.stop().await
}
