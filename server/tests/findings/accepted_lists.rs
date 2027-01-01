//! Each number of accepted Findings is the number of the list behind it, on the page Findings and on the page of a Machine.

use serde_json::{Value, json};

use super::accepted::{ID, REASON, body, day, of};
use super::browse::{BY_CVE, BY_MACHINE};
use super::{FIXED, VULNERABLE, deb, openssl, text};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::update;
use crate::vulnerability_data::reported::{facts, package};

const KERNEL: &str = "CVE-2024-53104";

impl Site {
    /// For both lists: how many the list leaves out, and how many the list of the accepted ones has.
    async fn check_accepted(&mut self, query: &str, expected: i64) -> TestResult {
        for path in [BY_CVE, BY_MACHINE] {
            for state in ["main_list", "needs_attention", "restart_needed"] {
                let list = self.list(path, &format!("state={state}&{query}")).await?;
                assert_eq!(list["accepted_count"], expected, "{path} {state} {query}");
            }
            let own = self.list(path, &format!("state=accepted&{query}")).await?;
            assert_eq!(own["counts"]["findings"], expected, "{path} {query}");
            assert_eq!(own["accepted_count"], json!(null));
        }
        Ok(())
    }
}

#[tokio::test]
async fn container_each_number_opens_its_list() -> TestResult {
    let mut site = Site::start("accepted_lists", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let kernel = deb(
        "linux-image-6.8.0-31-generic",
        "6.8.0-31.31",
        "linux-signed",
    );
    let ubuntu = facts(
        ["ubuntu", "24.04"],
        &[&openssl(VULNERABLE)[..], &[kernel]].concat(),
        &[],
    );
    let libssl = package("libssl3t64", "3.5.0-1", ["openssl", "3.5.0-1"], "Debian");
    let debian = facts(["debian", "13"], &[libssl], &[]);
    let mut machines = Vec::new();
    for (name, facts) in [("web-01", &ubuntu), ("web-02", &ubuntu), ("db-01", &debian)] {
        let mut one = site.join(name).await?;
        site.report_and_wait(&mut one, facts).await?;
        machines.push(one.machine());
    }
    site.check_accepted("", 0).await?;
    assert_eq!(site.accept(ID, &[machines[0], machines[2]]).await?, 2);
    let first = body(&machines[1..2], &day(7)?);
    assert_eq!(site.ask_to_accept(ID, &first).await?.0, 200);
    assert_eq!(site.accept(KERNEL, &machines[..1]).await?, 1);

    for (query, expected) in [
        ("", 4),
        ("system=ubuntu-24.04", 3),
        ("system=debian-13", 1),
        ("is_exploited=true", 1),
        ("severity=critical", 1),
        ("search=libssl", 3),
        ("search=cve-2024-53104", 1),
        ("severity=low", 0),
    ] {
        site.check_accepted(query, expected).await?;
    }
    let page = site
        .list(BY_CVE, "group=medium&source_package=linux")
        .await?;
    assert_eq!(
        (&page["counts"]["vulnerabilities"], &page["accepted_count"]),
        (&json!(27), &json!(0))
    );

    // The row shows the acceptance that ends first, and how many there are.
    let accepted = site.list(BY_CVE, "state=accepted&search=openssl").await?;
    let row = &accepted["groups"][0]["rows"][0]["vulnerability"];
    let risk = json!({"person": "local_account", "reason": REASON, "until": day(7)?});
    assert_eq!(
        (&row["accepted_risk"], &row["accepted_risk_count"]),
        (&risk, &json!(2))
    );
    // The badge counts what stays: only the kernel on the other Machine.
    let badge = site.list(BY_CVE, "state=needs_attention").await?;
    assert_eq!(badge["counts"]["need_attention"], 1);
    let rows = badge["groups"][0]["rows"].as_array().ok_or("no rows")?;
    assert_eq!(
        (rows.len(), &rows[0]["vulnerability"]["machine_count"]),
        (1, &json!(1))
    );

    // The CVE keeps each Machine and its state.
    let detail = site
        .list(&format!("/api/v1/vulnerabilities/{ID}"), "")
        .await?;
    assert_eq!(
        (&detail["machine_count"], &detail["states"]["open"]),
        (&json!(3), &json!(3))
    );
    assert_eq!(detail["accepted_risk_count"], 2);
    site.check_machine(machines[0]).await?;
    site.stop().await
}

impl Site {
    /// Of 29 Findings, 2 are accepted.
    async fn check_machine(&mut self, machine: uuid::Uuid) -> TestResult {
        assert_eq!(self.short_assessment(machine).await?, "assessed 27");
        let main = self.read(machine, "findings").await?;
        assert_eq!(main["accepted_count"], 2);
        let number = |answer: &Value| -> i64 {
            let groups = answer["groups"].as_array().into_iter().flatten();
            groups.filter_map(|one| one["count"].as_i64()).sum()
        };
        assert_eq!(number(&main), 27);
        let accepted = self.read(machine, "findings?state=accepted").await?;
        assert_eq!(number(&accepted), 2);
        let finding = &accepted["groups"][0]["packages"][0]["findings"][0];
        assert_eq!(
            (text(&finding["id"]), text(&finding["state"])),
            (KERNEL, "open")
        );
        assert_eq!(finding["accepted_risk"]["reason"], REASON);
        for (state, expected) in [("main_list", 0), ("accepted", 1)] {
            let page = format!("findings/page?state={state}&source_package=linux&group=exploited");
            let page = self.read(machine, &page).await?;
            assert_eq!(
                page["findings"].as_array().map(Vec::len),
                Some(expected),
                "{state}"
            );
        }
        Ok(())
    }
}

#[tokio::test]
async fn container_an_update_still_shows_what_it_closes() -> TestResult {
    let mut site = Site::start("accepted_update", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let updates = ["openssl", "libssl3t64"].map(|name| update(name, FIXED, "openssl", "Ubuntu"));
    let mut offered = of(VULNERABLE);
    offered["updates"] = json!({"state": "known", "value": updates});
    site.report_and_wait(&mut web, &offered).await?;
    let machine = web.machine();
    assert_eq!(site.accept(ID, &[machine]).await?, 1);
    let answer = site.read(machine, "updates").await?;
    let update = &answer["updates"][0];
    assert_eq!(update["finding_count"], 1);
    assert_eq!(update["findings"][0]["accepted_risk"]["reason"], REASON);
    let page = "updates/findings?name=openssl&architecture=amd64";
    let page = site.read(machine, page).await?;
    assert_eq!(page["findings"][0]["accepted_risk"]["reason"], REASON);
    // The Main List is empty, and its number says why.
    let main = site.list(BY_CVE, "").await?;
    assert_eq!(
        (&main["row_count"], &main["accepted_count"]),
        (&json!(0), &json!(1))
    );
    site.stop().await
}
