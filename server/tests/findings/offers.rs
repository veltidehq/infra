//! The new version of a Machine for one CVE: only an update that closes the Finding has it, and a fixed Machine needs none.

use serde_json::{Value, json};

use super::deb;
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::{JOBS_LIMIT, update};
use crate::vulnerability_data::reported::facts;

const IMAGE: &str = "linux-image-6.8.0-31-generic";
/// The offered version has the fix of the first one only.
const OFFERED: &str = "6.8.0-38.38";
const CLOSED: &str = "CVE-2024-26922";
const LATER: &str = "CVE-2024-27394";

fn kernel(version: &str) -> Value {
    let offer = update(IMAGE, OFFERED, "linux-signed", "Ubuntu");
    facts(
        ["ubuntu", "24.04"],
        &[deb(IMAGE, version, "linux-signed")],
        &[offer],
    )
}

#[tokio::test]
async fn container_an_update_that_does_not_close_a_cve_is_no_new_version() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_offers", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    site.report(&mut web, &kernel("6.8.0-31.31")).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    for (id, fix, offered) in [
        (CLOSED, "available", json!([OFFERED])),
        (LATER, "not_in_sources", json!([])),
    ] {
        let (status, answer) = site.one(id, "machines").await?;
        assert_eq!(status, 200, "{id}: {answer}");
        let row = &answer["machines"][0];
        assert_eq!(
            (&row["fix"], &row["offered_versions"]),
            (&json!(fix), &offered),
            "{id}"
        );
    }

    // The installed version has the fix now, and the row stays with its state.
    site.report(&mut web, &kernel(OFFERED)).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let (_, answer) = site.one(CLOSED, "machines").await?;
    let row = &answer["machines"][0];
    let words = [&row["state"], &row["fix"], &row["offered_versions"]];
    assert_eq!(words, [&json!("fixed"), &json!(null), &json!([])]);
    assert_eq!(site.one(LATER, "machines").await?.0, 200);
    let expected = [
        "web-01 linux: open to fixed, outside_infra",
        "web-01 linux: nothing to open, outside_infra",
    ];
    assert_eq!(site.changes_of(CLOSED).await?, expected);
    site.stop().await
}
