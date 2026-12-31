//! A kernel with more than 10 Findings in one group: one row, its pages, and the fix in another package.

use serde_json::{Value, json};
use uuid::Uuid;

use super::{FOLLOWS, deb};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::update;
use crate::vulnerability_data::reported::facts;

const OLD: &str = "6.8.0-31.31";

impl Site {
    /// The IDs on each page of this address.
    async fn pages(&mut self, machine: Uuid, address: &str) -> TestResult<Vec<Vec<String>>> {
        let mut pages = Vec::new();
        let mut cursor = String::new();
        loop {
            let page = self.read(machine, &format!("{address}{cursor}")).await?;
            let findings = page["findings"].as_array().ok_or("no findings")?;
            let ids = findings.iter().filter_map(|one| one["id"].as_str());
            pages.push(ids.map(str::to_owned).collect());
            match page[FOLLOWS].as_str() {
                Some(next) => cursor = format!("&cursor={next}"),
                None => return Ok(pages),
            }
        }
    }
}

#[tokio::test]
async fn container_a_kernel_is_one_row_that_opens_pages() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start_without_data("findings_pages", &data).await?;
    let packages = [
        deb("linux-image-6.8.0-31-generic", OLD, "linux-signed"),
        deb("linux-modules-6.8.0-31-generic", OLD, "linux"),
        deb("linux-image-generic", OLD, "linux-meta"),
        // Grype ignores the kernel for the headers, and this is no sign of a fix.
        deb("linux-libc-dev", OLD, "linux"),
        deb("linux-headers-6.8.0-31-generic", OLD, "linux"),
    ];
    let to = |version: &str| update("linux-image-generic", version, "linux-meta", "Ubuntu");
    let machine = |updates: &[Value]| facts(["ubuntu", "24.04"], &packages, updates);
    let coreutils = deb("coreutils", "9.4-3ubuntu6", "coreutils");
    let redis = "5:6.0.16-1ubuntu1.2";
    let ids = site
        .plant(&[
            machine(&[]),
            machine(&[to("6.8.0-41.41")]),
            machine(&[to("6.8.0-55.57")]),
            facts(["ubuntu", "24.04"], &[coreutils], &[]),
            facts(
                ["ubuntu", "22.04"],
                &[deb("redis-server", redis, "redis")],
                &[],
            ),
        ])
        .await?;
    site.activate(&data).await?;

    let exploited = |fix: &str| {
        let packages =
            "linux-image-6.8.0-31-generic linux-image-generic linux-modules-6.8.0-31-generic";
        format!("exploited linux CVE-2024-53104 {fix}: {packages}")
    };
    for (id, fix, fixes) in [
        (ids[0], "not_in_sources", [0, 27]),
        (ids[1], "not_in_sources", [27, 0]),
        (ids[2], "available", [27, 0]),
    ] {
        let expected = [exploited(fix), "medium linux 27".to_owned()];
        assert_eq!(site.shown_findings(id).await?, expected);
        let answer = site.read(id, "findings").await?;
        let medium = &answer["groups"][1];
        assert_eq!(medium["count"], 27);
        let row = &medium["packages"][0];
        let expected = json!({"installed": 0, "available": fixes[0], "held": 0, "not_in_sources": fixes[1], "not_released": 0, "refused": 0});
        assert_eq!(row["fixes"], expected);
        assert_eq!(row["packages"].as_array().map(Vec::len), Some(3));
        assert_eq!(site.short_assessment(id).await?, "assessed 28");
    }

    let pages = site
        .pages(ids[2], "findings/page?source_package=linux&group=medium")
        .await?;
    let sizes: Vec<_> = pages.iter().map(Vec::len).collect();
    assert_eq!(sizes, [25, 2]);
    let all = pages.concat();
    assert!(
        all.is_sorted() && !all.contains(&"CVE-2024-53104".to_owned()),
        "{all:?}"
    );
    let none = site
        .pages(ids[2], "findings/page?source_package=bash&group=medium")
        .await?;
    assert_eq!(none, [Vec::<String>::new()]);

    // The update closes the High one first, and then the others.
    let of_update = "updates/findings?name=linux-image-generic&architecture=amd64";
    let pages = site.pages(ids[2], of_update).await?;
    assert_eq!(pages.concat().len(), 28);
    assert_eq!(pages[0][0], "CVE-2024-53104");
    let other = "updates/findings?name=linux-image-generic&architecture=arm64";
    assert_eq!(site.pages(ids[2], other).await?.concat().len(), 0);

    // The other words of the vendor.
    let expected = [
        "CVE-2016-2781 refused: coreutils",
        "CVE-2022-24834 not_released: redis-server",
    ];
    for (id, expected) in ids[3..].iter().zip(expected) {
        let shown = site.shown_findings(*id).await?;
        assert!(
            shown.len() == 1 && shown[0].ends_with(expected),
            "{shown:?}"
        );
    }

    let unknown = format!("/api/v1/machines/{}/findings", Uuid::now_v7());
    assert_eq!(site.browser.get(&unknown).await?.status, 404);
    site.stop().await
}
