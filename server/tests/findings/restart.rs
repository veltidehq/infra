//! An old version that a process still uses, with the real Grype: after an update, after a restart, without the version, and the
//! same answer on all pages.

use serde_json::{Value, json};
use uuid::Uuid;

use super::{FIXED, VULNERABLE, deb, openssl};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::{Reporter, facts, package, with};

const UBUNTU: [&str; 2] = ["ubuntu", "24.04"];
const ID: &str = "CVE-2025-15467";
const WAITING: &str = "medium openssl CVE-2025-15467 installed: libssl3t64";
const OPENED: &str = "openssl: nothing to open, outside_infra, CVE-2025-15467";
const CHANGED: &str = "openssl: open to restart_needed, outside_infra, CVE-2025-15467";
const ENDED: &str = "openssl: restart_needed to fixed, outside_infra, CVE-2025-15467";

/// A use by a service, or by a process without one.
pub fn used(package: &str, version: Option<&str>, by: &str) -> Value {
    let service = by.ends_with(".service").then_some(by);
    json!({"package": package, "architecture": "amd64", "version": version, "process": by, "service": service,
        "runs_virtual_machines": false, "is_first_process": false})
}

pub fn with_uses(facts: Value, uses: &[Value]) -> Value {
    with(
        facts,
        "old_versions",
        json!({"state": "known", "value": uses}),
    )
}

impl Site {
    pub async fn report_and_wait(&self, reporter: &mut Reporter, facts: &Value) -> TestResult {
        self.report(reporter, facts).await?;
        self.wait_for_jobs(JOBS_LIMIT).await
    }

    /// The restart on the page of the Machine, in its Findings and in the table of the CVE. All of them must be the same.
    async fn restart_on_each_page(&mut self, machine: Uuid) -> TestResult<Value> {
        let inventory = self.read(machine, "inventory").await?;
        let old = inventory["report"]["old_versions"][0].clone();
        let findings = self.read(machine, "findings").await?;
        let finding = findings["groups"][0]["packages"][0]["findings"][0].clone();
        let (status, answer) = self.one(ID, "machines").await?;
        assert_eq!(status, 200, "{answer}");
        let machines = answer["machines"].as_array().ok_or("no Machines")?;
        let row = machines.iter().find(|one| one["id"] == machine.to_string());
        let row = row.ok_or("no row")?;
        for one in [&finding, row] {
            assert_eq!(
                (&one["state"], &one["fix"]),
                (&json!("restart_needed"), &json!("installed"))
            );
            assert_eq!(one["restart"], old["restart"]);
            assert_eq!(one["old_versions"], json!([old["version"]]));
        }
        assert_eq!(row["offered_versions"], json!([]));
        assert_eq!(row["installed"], finding["packages"]);
        assert_eq!(finding["packages"][0]["version"], FIXED);
        Ok(old["restart"].clone())
    }
}

#[tokio::test]
async fn container_an_update_without_a_restart_needs_one() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_restart", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let machine = web.machine();
    site.report_and_wait(&mut web, &facts(UBUNTU, &openssl(VULNERABLE), &[]))
        .await?;
    assert_eq!(site.changes(machine).await?, OPENED);
    let since =
        site.read(machine, "findings").await?["groups"][0]["packages"][0]["findings"][0]["since"]
            .clone();

    let fixed = || facts(UBUNTU, &openssl(FIXED), &[]);
    let old = |by: &str| used("libssl3t64", Some(VULNERABLE), by);
    // An installed version that somebody named as an old one is no use.
    let uses = [old("nginx.service"), used("openssl", Some(FIXED), "tool")];
    let waiting = with_uses(fixed(), &uses);
    site.report_and_wait(&mut web, &waiting).await?;
    assert_eq!(site.shown_findings(machine).await?, [WAITING]);
    assert_eq!(site.short_assessment(machine).await?, "assessed 1");
    let both = format!("{OPENED}; {CHANGED}");
    assert_eq!(site.changes(machine).await?, both);
    let restart = site.restart_on_each_page(machine).await?;
    let expected = json!({"needs": "service_restart", "services": ["nginx"], "others": [], "is_old_kernel": false});
    assert_eq!(restart, expected);
    let found = site.read(machine, "findings").await?;
    let finding = &found["groups"][0]["packages"][0]["findings"][0];
    assert_eq!(finding["since"], since);
    // The filter of the page Findings.
    for (state, count) in [
        ("restart_needed", 1),
        ("main_list", 1),
        ("needs_attention", 0),
    ] {
        let path = format!("/api/v1/findings/by-vulnerability?state={state}");
        let answer = site.browser.get(&path).await?.json()?;
        assert_eq!(answer["counts"]["findings"], count, "{state}");
    }

    // Another process is no new change of the Finding.
    let uses = [old("nginx.service"), old("qemu-kvm")];
    site.report_and_wait(&mut web, &with_uses(fixed(), &uses))
        .await?;
    let restart = site.restart_on_each_page(machine).await?;
    let expected = json!({"needs": "no_safe_restart", "services": ["nginx"], "others": ["qemu-kvm"], "is_old_kernel": false});
    assert_eq!(restart, expected);
    assert_eq!(site.changes(machine).await?, both);

    site.report_and_wait(&mut web, &fixed()).await?;
    assert!(site.shown_findings(machine).await?.is_empty());
    assert_eq!(site.changes(machine).await?, format!("{both}; {ENDED}"));
    let newest = &site.changes_of(ID).await?[..2];
    let expected = [
        "web-01 openssl: restart_needed to fixed, outside_infra",
        "web-01 openssl: open to restart_needed, outside_infra",
    ];
    assert_eq!(newest, expected);

    // The first report of a Machine can say it too.
    let mut new = site.join("web-02").await?;
    site.report_and_wait(&mut new, &waiting).await?;
    let first = "openssl: nothing to restart_needed, outside_infra, CVE-2025-15467";
    assert_eq!(site.changes(new.machine()).await?, first);
    site.stop().await
}

#[tokio::test]
async fn container_a_base_library_has_one_answer_on_all_pages() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_reboot", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    // NOTE: the data of the tests has no vulnerability of the C library, so this one has the source of another package.
    let library = || facts(UBUNTU, &[deb("libc6", FIXED, "openssl")], &[]);
    let old = |by: &str| used("libc6", Some(VULNERABLE), by);
    let mut web = site.join("web-01").await?;
    for (uses, needs) in [
        (vec![old("cron.service")], "service_restart"),
        (vec![old("cron.service"), old("dbus.service")], "reboot"),
    ] {
        site.report_and_wait(&mut web, &with_uses(library(), &uses))
            .await?;
        let restart = site.restart_on_each_page(web.machine()).await?;
        assert_eq!(restart["needs"], needs);
        assert_eq!(restart["services"], json!(["cron"]));
    }

    // The epoch is a part of the version of an `rpm`, and not of the one of its source.
    let libs = |version: &str| {
        let whole = format!("1:{version}");
        let libs = package(
            "openssl-libs",
            &whole,
            ["openssl", version],
            "Red Hat, Inc.",
        );
        with(libs, "architecture", json!("x86_64"))
    };
    let old = used("openssl-libs", Some("1:3.5.1-3.el9"), "sshd.service");
    let old = with(old, "architecture", json!("x86_64"));
    let facts = facts(["rhel", "9.7"], &[libs("3.5.1-7.el9_7")], &[]);
    let mut db = site.join("db-01").await?;
    site.report_and_wait(&mut db, &with_uses(facts, &[old]))
        .await?;
    let shown = site.shown_findings(db.machine()).await?;
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert!(
        shown[0].ends_with("CVE-2025-15467 installed: openssl-libs"),
        "{shown:?}"
    );
    site.stop().await
}

#[tokio::test]
async fn container_without_the_old_version_the_finding_stays() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_unknown_version", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let of = |version: &str| facts(UBUNTU, &openssl(version), &[]);
    let nginx = json!({"needs": "service_restart", "services": ["nginx"], "others": [], "is_old_kernel": false});
    let nobody_knows =
        json!({"needs": "unknown", "services": [], "others": [], "is_old_kernel": false});
    let version = with_uses(of(FIXED), &[used("libssl3t64", None, "nginx.service")]);
    let mut older_agent = of(FIXED);
    if let Some(facts) = older_agent.as_object_mut() {
        facts.remove("old_versions");
    }
    for (name, updated, restart, packages) in [
        ("web-01", version, nginx, "libssl3t64"),
        ("web-02", older_agent, nobody_knows, "libssl3t64 openssl"),
    ] {
        let mut web = site.join(name).await?;
        let machine = web.machine();
        site.report_and_wait(&mut web, &of(VULNERABLE)).await?;
        // Also in the reports after the first one, whose installed version is the same as before.
        for _ in 0..2 {
            site.report_and_wait(&mut web, &updated).await?;
            let row = format!("medium openssl CVE-2025-15467 installed: {packages}");
            assert_eq!(site.shown_findings(machine).await?, [row], "{name}");
            let found = site.read(machine, "findings").await?;
            let finding = &found["groups"][0]["packages"][0]["findings"][0];
            assert_eq!(finding["restart"], restart, "{name}");
            assert_eq!(finding["old_versions"], json!([]), "{name}");
            let changes = format!("{OPENED}; {CHANGED}");
            assert_eq!(site.changes(machine).await?, changes, "{name}");
        }
        site.report_and_wait(&mut web, &of(FIXED)).await?;
        assert!(site.shown_findings(machine).await?.is_empty(), "{name}");
    }
    site.stop().await
}
