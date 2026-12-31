//! A Finding after its end, with the real Grype: what fixes it, what the pages say about it, and how it comes back.

use serde_json::{Value, json};

use super::restart::{used, with_uses};
use super::time::HOUR;
use super::{FIXED, VULNERABLE, deb, openssl, text};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::reported::{Reporter, facts};

const UBUNTU: [&str; 2] = ["ubuntu", "24.04"];
const ID: &str = "CVE-2025-15467";
const OPENED: &str = "openssl: nothing to open, outside_infra, CVE-2025-15467";

fn of(version: &str) -> Value {
    facts(UBUNTU, &openssl(version), &[])
}

impl Site {
    /// The numbers of the list with this state: vulnerabilities, Findings, Machines, and the ones that need attention.
    pub async fn counts(&mut self, state: &str) -> TestResult<[i64; 4]> {
        let path = format!("/api/v1/findings/by-vulnerability?state={state}");
        let counts = self.browser.get(&path).await?.json()?["counts"].clone();
        let of_machines = format!("/api/v1/findings/by-machine?state={state}");
        let of_machines = self.browser.get(&of_machines).await?.json()?;
        assert_eq!(of_machines["counts"], counts, "{state}");
        let names = ["vulnerabilities", "findings", "machines", "need_attention"];
        Ok(names.map(|name| counts[name].as_i64().unwrap_or(-1)))
    }

    async fn states(&mut self) -> TestResult<(Value, Value)> {
        let path = format!("/api/v1/vulnerabilities/{ID}");
        let detail = self.browser.get(&path).await?.json()?;
        Ok((detail["machine_count"].clone(), detail["states"].clone()))
    }

    async fn fixed_one(&mut self, name: &str) -> TestResult<Reporter> {
        let mut web = self.join(name).await?;
        for version in [VULNERABLE, FIXED] {
            self.report_and_wait(&mut web, &of(version)).await?;
        }
        Ok(web)
    }
}

#[tokio::test]
async fn container_an_update_by_hand_is_fixed() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_fixed", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut open = site.join("web-02").await?;
    site.report_and_wait(&mut open, &of(VULNERABLE)).await?;
    let mut web = site.join("web-01").await?;
    let machine = web.machine();
    site.report_and_wait(&mut web, &of(VULNERABLE)).await?;
    // The update alone is not sufficient, because nginx still uses the old version.
    let uses = [used("libssl3t64", Some(VULNERABLE), "nginx.service")];
    site.report_and_wait(&mut web, &with_uses(of(FIXED), &uses))
        .await?;
    assert_eq!(site.state_on(ID, machine).await?, "restart_needed");
    assert_eq!(site.counts("fixed").await?, [0; 4]);
    site.report_and_wait(&mut web, &of(FIXED)).await?;

    let changes = format!(
        "{OPENED}; openssl: open to restart_needed, outside_infra, {ID}; openssl: restart_needed to fixed, outside_infra, {ID}"
    );
    assert_eq!(site.changes(machine).await?, changes);
    let row = site.row_on(ID, machine).await?;
    let confirmation = json!({"waits_since": row["since"], "stopped_by": null});
    assert_eq!(row["confirmation"], confirmation);
    let had = json!([{"name": "libssl3t64", "version": VULNERABLE, "architecture": "amd64"}]);
    assert_eq!((&row["installed"], &row["fix"]), (&had, &json!(null)));
    let states = json!({"open": 1, "restart_needed": 0, "fixed": 1, "confirmed": 0, "closed": 0});
    assert_eq!(site.states().await?, (json!(1), states));
    // The page of the Machine says the same, and no number counts a fixed one.
    let shown = site.read(machine, "findings").await?;
    assert_eq!(
        shown,
        json!({"accepted_count": 0, "fixed_count": 1, "confirmed_count": 0, "closed_count": 0, "groups": []})
    );
    let shown = site.read(machine, "findings?state=fixed").await?;
    let finding = &shown["groups"][0]["packages"][0]["findings"][0];
    assert_eq!(
        (&finding["id"], &finding["since"]),
        (&json!(ID), &row["since"])
    );
    assert_eq!(
        (&finding["packages"], &finding["confirmation"]),
        (&had, &confirmation)
    );
    let page = site
        .read(
            machine,
            "findings/page?state=fixed&source_package=openssl&group=medium",
        )
        .await?;
    assert_eq!(page["findings"], json!([finding]));
    assert_eq!(site.short_assessment(machine).await?, "assessed 0");
    for (state, expected) in [
        ("main_list", [1, 1, 1, 0]),
        ("fixed", [1, 1, 1, 0]),
        ("confirmed", [0; 4]),
        ("closed", [0; 4]),
    ] {
        assert_eq!(site.counts(state).await?, expected, "{state}");
    }
    let wrong = format!("/api/v1/machines/{machine}/findings?state=restart_needed");
    assert_eq!(site.browser.get(&wrong).await?.status, 400);
    site.stop().await
}

#[tokio::test]
async fn container_a_removed_package_is_fixed_when_nothing_uses_it() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_removed_package", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let machine = web.machine();
    let nginx = |version: &str| deb("nginx", version, "openssl");
    let bash = || deb("bash", "5.2.21-2ubuntu4", "bash");
    site.report_and_wait(&mut web, &facts(UBUNTU, &[bash(), nginx(VULNERABLE)], &[]))
        .await?;
    assert_eq!(site.state_on(ID, machine).await?, "open");

    let without = || facts(UBUNTU, &[bash()], &[]);
    let uses = [used("nginx", Some(VULNERABLE), "nginx.service")];
    let waiting = with_uses(without(), &uses);
    // Also in the reports after the first one.
    for _ in 0..2 {
        site.report_and_wait(&mut web, &waiting).await?;
        let row = site.row_on(ID, machine).await?;
        assert_eq!(
            (&row["state"], &row["installed"]),
            (&json!("restart_needed"), &json!([]))
        );
        assert_eq!(row["restart"]["services"], json!(["nginx"]));
        assert_eq!(row["old_versions"], json!([VULNERABLE]));
        assert_eq!(text(&row["removed_packages"][0]["name"]), "nginx");
    }
    // The Overview and the list of the Machines show the same.
    let inventory = site.read(machine, "inventory").await?;
    let old = &inventory["report"]["old_versions"][0];
    assert_eq!(
        (&old["package"], &old["restart"]["services"]),
        (&json!("nginx"), &json!(["nginx"]))
    );
    assert_eq!(site.assessment(machine).await?["restart"], old["restart"]);

    // An Agent that does not know the uses proves nothing.
    let mut unknown = without();
    unknown["old_versions"] = json!({"state": "unknown", "value": "failed"});
    site.report_and_wait(&mut web, &unknown).await?;
    let row = site.row_on(ID, machine).await?;
    assert_eq!(
        (&row["state"], &row["restart"]["needs"]),
        (&json!("restart_needed"), &json!("unknown"))
    );
    site.report_and_wait(&mut web, &without()).await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed");
    site.stop().await
}

#[tokio::test]
async fn container_it_came_back() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_came_back", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut fixed = site.fixed_one("web-01").await?;
    let mut confirmed = site.fixed_one("web-02").await?;
    site.let_pass(25 * HOUR, HOUR).await?;
    site.report_and_wait(&mut confirmed, &of(FIXED)).await?;
    let before = format!("{OPENED}; openssl: open to fixed, outside_infra, {ID}");
    let to_confirmed = format!("; openssl: fixed to confirmed, outside_infra, {ID}");
    for (web, state, between) in [
        (&mut fixed, "fixed", ""),
        (&mut confirmed, "confirmed", &*to_confirmed),
    ] {
        let machine = web.machine();
        let ended = site.row_on(ID, machine).await?;
        assert_eq!(
            (&ended["state"], &ended["came_back"]),
            (&json!(state), &json!(false))
        );
        site.report_and_wait(web, &of(VULNERABLE)).await?;
        let back = site.row_on(ID, machine).await?;
        assert_eq!(
            (&back["state"], &back["came_back"]),
            (&json!("open"), &json!(true))
        );
        assert!(text(&back["since"]) > text(&ended["since"]));
        // The earlier changes are still there.
        let changes = format!("{before}{between}; openssl: {state} to open, outside_infra, {ID}");
        assert_eq!(site.changes(machine).await?, changes);
    }
    assert_eq!(site.counts("main_list").await?, [1, 2, 2, 0]);

    // After a restart of the Server and in the next report, it is the same Finding.
    let before = site.row_on(ID, fixed.machine()).await?;
    site.infra.stop_program()?;
    site.start_again_with(&[]).await?;
    site.wait_for_jobs(crate::vulnerability_data::matching::JOBS_LIMIT)
        .await?;
    assert_eq!(site.row_on(ID, fixed.machine()).await?, before);
    let uses = [used("libssl3t64", Some(VULNERABLE), "nginx.service")];
    site.report_and_wait(&mut fixed, &with_uses(of(FIXED), &uses))
        .await?;
    let waiting = site.row_on(ID, fixed.machine()).await?;
    assert_eq!(
        (&waiting["state"], &waiting["came_back"]),
        (&json!("restart_needed"), &json!(true))
    );
    assert_eq!(waiting["since"], before["since"]);
    site.stop().await
}
