//! Machines about which Infra knows nothing never look good, and a release without security updates says so.

use serde_json::json;

use super::{VULNERABLE, deb, openssl};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::{JOBS_LIMIT, update};
use crate::vulnerability_data::reported::{facts, package, with};

const EVALUATED: &str = "SELECT count(*) FROM findings.evaluations";
const REMOVE_THE_LAST: &str = "UPDATE machines.machines SET removed_at = now()
    WHERE id = (SELECT max(id::text)::uuid FROM machines.machines)";

#[tokio::test]
async fn container_a_machine_without_an_answer_is_not_assessed() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start_without_data("findings_no_answer", &data).await?;
    let mut reporter = site.join("web-01").await?;
    let machine = reporter.machine();
    let packages = [
        &openssl(VULNERABLE)[..],
        &[
            with(deb("wrong", "1", "wrong"), "version", json!("1; wrong")),
            with(
                deb("docker-ce", "1", "docker"),
                "origins",
                json!(["Docker"]),
            ),
        ],
    ]
    .concat();
    // Without any data, no package has an answer.
    site.report(&mut reporter, &facts(["ubuntu", "24.04"], &packages, &[]))
        .await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let expected = json!({"state": "no_data", "is_release_ended": false, "finding_count": null, "update_count": 0,
        "not_assessed": [{"reason": "no_data", "count": 3}], "system": "ubuntu", "release": "24.04", "restart": null});
    assert_eq!(site.assessment(machine).await?, expected);

    let others = site
        .plant(&[
            facts(
                ["fedora", "43"],
                &[deb("openssl", VULNERABLE, "openssl")],
                &[],
            ),
            facts(["ubuntu", "28.04"], &openssl(VULNERABLE), &[]),
            facts(["ubuntu", "24.04"], &openssl(VULNERABLE), &[]),
        ])
        .await?;
    // Its job runs, and it has no evaluation.
    site.infra.database.change(REMOVE_THE_LAST).await?;
    site.activate(&data).await?;
    assert_eq!(site.infra.database.number(EVALUATED).await?, 3);
    let short = [
        (others[0], json!([])),
        (others[1], json!([{"reason": "no_data", "count": 2}])),
    ];
    for (id, not_assessed) in short {
        let one = site.assessment(id).await?;
        assert_eq!(
            (&one["state"], &one["finding_count"]),
            (&json!("no_data"), &json!(null))
        );
        assert_eq!(one["not_assessed"], not_assessed);
    }
    // The activation evaluated the first Machine again. The Inventory counts the package of somebody else.
    let expected = json!({"state": "assessed", "is_release_ended": false, "finding_count": 1, "update_count": 0,
        "not_assessed": [{"reason": "match_failed", "count": 1}], "system": "ubuntu", "release": "24.04", "restart": null});
    assert_eq!(site.assessment(machine).await?, expected);
    let inventory = site.read(machine, "inventory").await?;
    let foreign = json!([{"reason": "other_source", "count": 1}]);
    assert_eq!(inventory["report"]["not_assessed"], foreign);
    site.stop().await
}

#[tokio::test]
async fn container_an_ended_release_says_so_without_extended_updates() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start_without_data("findings_ended", &data).await?;
    let old = "1.1.1f-1ubuntu2";
    let focal = |packages: &[_], updates: &[_]| facts(["ubuntu", "20.04"], packages, updates);
    let esm = "1.1.1f-1ubuntu2.24+esm1";
    let channel = package("libssl1.1", esm, ["openssl", esm], "UbuntuESM");
    let bullseye = package("openssl", "1.1.1k-1", ["openssl", "1.1.1k-1"], "Debian");
    let ids = site
        .plant(&[
            facts(["debian", "11"], &[bullseye], &[]),
            focal(&[deb("openssl", old, "openssl")], &[]),
            focal(&[deb("openssl", old, "openssl"), channel], &[]),
            // Only its next update comes from the channel.
            focal(
                &[deb("openssl", old, "openssl")],
                &[update("openssl", esm, "openssl", "UbuntuESM")],
            ),
            facts(["ubuntu", "24.04"], &openssl(VULNERABLE), &[]),
        ])
        .await?;
    site.activate(&data).await?;
    let mut shown = Vec::new();
    for id in ids {
        shown.push(site.short_assessment(id).await?);
    }
    let expected = [
        "assessed 1, ended",
        "assessed 1, ended",
        "assessed 1",
        "assessed 1",
        "assessed 1",
    ];
    assert_eq!(shown, expected);

    // An Agent that cannot read the packages one time does not make the release a good one.
    let mut reporter = site.join("web-01").await?;
    let machine = reporter.machine();
    let bullseye = package("openssl", "1.1.1k-1", ["openssl", "1.1.1k-1"], "Debian");
    let mut facts = facts(["debian", "11"], &[bullseye], &[]);
    for state in ["assessed 1, ended", "no_packages 1, ended"] {
        site.report(&mut reporter, &facts).await?;
        site.wait_for_jobs(JOBS_LIMIT).await?;
        assert_eq!(site.short_assessment(machine).await?, state);
        facts["packages"] = json!({"state": "unknown", "value": "failed"});
    }
    site.stop().await
}
