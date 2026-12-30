//! The offered updates of a Machine: what each one closes, its hold, one from somebody else, and the age of the lists.

use jiff::Timestamp;
use serde_json::{Value, json};

use super::{FIXED, VULNERABLE, deb, openssl};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::{JOBS_LIMIT, update};
use crate::vulnerability_data::reported::{facts, with};

const UBUNTU: [&str; 2] = ["ubuntu", "24.04"];

/// Each update as `name installed to offered: IDs`, with what is special about it.
fn short(answer: &Value) -> Vec<String> {
    let updates = answer["updates"].as_array().into_iter().flatten();
    let one = |one: &Value| {
        let text = |field: &str| one[field].as_str().unwrap_or("no text").to_owned();
        let installed = one["installed_versions"][0]
            .as_str()
            .unwrap_or("no version");
        let findings = one["findings"].as_array().into_iter().flatten();
        let ids: Vec<_> = findings.filter_map(|one| one["id"].as_str()).collect();
        let held = if one["is_held"] == true { ", held" } else { "" };
        let unknown = if one["is_assessed"] == true {
            ""
        } else {
            ", not assessed"
        };
        format!(
            "{} {installed} to {}: {}{held}{unknown}",
            text("name"),
            text("offered_version"),
            ids.join(" ")
        )
    };
    updates.map(one).collect()
}

#[tokio::test]
async fn container_each_offered_update_has_its_findings_and_its_hold() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_updates", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut reporter = site.join("web-01").await?;
    let machine = reporter.machine();
    let nothing =
        json!({"updates": null, "missing": null, "lists_from": null, "are_lists_old": false});
    assert_eq!(site.read(machine, "updates").await?, nothing);

    let packages = |is_held: bool| {
        let own = openssl(VULNERABLE).map(|one| with(one, "is_held", json!(is_held)));
        let bash = deb("bash", "5.2.21-2ubuntu4", "bash");
        let docker = with(
            deb("docker-ce", "1", "docker"),
            "origins",
            json!(["Docker"]),
        );
        // Nothing else offers a version of it, so the offer of Docker closes nothing.
        let runc = deb("runc", VULNERABLE, "openssl");
        [&own[..], &[bash, docker, runc]].concat()
    };
    let updates = [
        update("bash", "5.2.21-2ubuntu5", "bash", "Ubuntu"),
        update("docker-ce", "2", "docker", "Docker"),
        update("openssl", FIXED, "openssl", "Ubuntu"),
        update("libssl3t64", FIXED, "openssl", "Ubuntu"),
        update("runc", FIXED, "openssl", "Docker"),
    ];
    let facts_with = |is_held, published_at: Option<u64>| {
        let mut facts = facts(UBUNTU, &packages(is_held), &updates);
        if let Some(time) = published_at {
            facts["package_lists_published_at"] = json!(time);
        }
        facts
    };
    let published_at = ago(days(12))?;
    let seconds = u64::try_from(published_at.as_second())?;
    site.report(&mut reporter, &facts_with(false, Some(seconds)))
        .await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let answer = site.read(machine, "updates").await?;
    // `runc` has the Finding too and no offer of the vendor, so no update closes it.
    let line = |name: &str, more: &str| format!("{name} {VULNERABLE} to {FIXED}: {more}");
    let of = |more: &str| {
        [
            "bash 5.2.21-2ubuntu4 to 5.2.21-2ubuntu5: ".to_owned(),
            "docker-ce 1 to 2: , not assessed".to_owned(),
            line("libssl3t64", more),
            line("openssl", more),
            line("runc", ", not assessed"),
        ]
    };
    assert_eq!(short(&answer), of(""));
    let from: Timestamp = answer["lists_from"].as_str().ok_or("no time")?.parse()?;
    assert_eq!(from, published_at);
    assert_eq!(
        (&answer["are_lists_old"], &answer["missing"]),
        (&json!(true), &json!(null))
    );
    // One package of the source has no offer of the vendor.
    let row = "medium openssl CVE-2025-15467 not_in_sources: libssl3t64 openssl runc";
    assert_eq!(site.shown_findings(machine).await?, [row]);
    assert_eq!(site.assessment(machine).await?["update_count"], 5);

    // An Agent that does not know the time, or a hostile one, breaks no page.
    let recent = u64::try_from(ago(days(6))?.as_second())?;
    for (time, is_there, is_old) in [
        (Some(recent), true, false),
        (None, false, false),
        (Some(u64::MAX), true, false),
        (Some(0), true, true),
    ] {
        site.report(&mut reporter, &facts_with(true, time)).await?;
        site.wait_for_jobs(JOBS_LIMIT).await?;
        let answer = site.read(machine, "updates").await?;
        assert_eq!(short(&answer), of(", held"), "{time:?}");
        assert_eq!(answer["lists_from"].is_string(), is_there, "{time:?}");
        assert_eq!(answer["are_lists_old"], json!(is_old), "{time:?}");
    }

    // Both packages have their offer, and `bash` is after them, because its update closes nothing.
    let bash = deb("bash", "5.2.21-2ubuntu4", "bash");
    let with_bash = |own: [Value; 2]| {
        facts(
            UBUNTU,
            &[&own[..], std::slice::from_ref(&bash)].concat(),
            &updates,
        )
    };
    let held = openssl(VULNERABLE).map(|one| with(one, "is_held", json!(true)));
    site.report(&mut reporter, &with_bash(held)).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let closing = |more: &str| {
        [
            line("libssl3t64", more),
            line("openssl", more),
            "bash 5.2.21-2ubuntu4 to 5.2.21-2ubuntu5: ".to_owned(),
        ]
    };
    let answer = site.read(machine, "updates").await?;
    assert_eq!(short(&answer), closing("CVE-2025-15467, held"));
    let row = "medium openssl CVE-2025-15467 held: libssl3t64 openssl";
    assert_eq!(site.shown_findings(machine).await?, [row]);
    site.report(&mut reporter, &with_bash(openssl(VULNERABLE)))
        .await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let answer = site.read(machine, "updates").await?;
    assert_eq!(short(&answer), closing("CVE-2025-15467"));
    let row = "medium openssl CVE-2025-15467 available: libssl3t64 openssl";
    assert_eq!(site.shown_findings(machine).await?, [row]);

    let mut unknown = facts(UBUNTU, &openssl(VULNERABLE), &[]);
    unknown["updates"] = json!({"state": "unknown", "value": "no_package_lists"});
    site.report(&mut reporter, &unknown).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let mut expected = nothing;
    expected["missing"] = json!("no_package_lists");
    assert_eq!(site.read(machine, "updates").await?, expected);
    assert_eq!(site.assessment(machine).await?["update_count"], json!(null));
    site.stop().await
}
