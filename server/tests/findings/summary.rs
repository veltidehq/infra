//! Each number of Home is the number of the list that it opens.

use serde_json::{Value, json};

use super::accepted::ID;
use super::browse::{BY_CVE, BY_MACHINE, machines};
use super::{VULNERABLE, deb, text};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::reported::facts;

pub const SUMMARY: &str = "/api/v1/findings/summary";
const SEVERITIES: [&str; 6] = ["critical", "high", "medium", "low", "negligible", "unknown"];

impl Site {
    /// Compares each number with both lists, and gives the numbers of the severities and the exploited ones.
    async fn check_summary(&mut self) -> TestResult<(Value, Vec<i64>)> {
        let summary = self.list(SUMMARY, "").await?;
        let main = self.list(BY_CVE, "").await?;
        for part in ["counts", "accepted_count", "machines"] {
            assert_eq!(summary[part], main[part], "{part}");
        }
        let severities = summary["severities"].as_array().ok_or("no severities")?;
        let words: Vec<_> = severities
            .iter()
            .map(|one| text(&one["severity"]))
            .collect();
        assert_eq!(words, SEVERITIES);
        let mut numbers = Vec::new();
        let of_severities = severities.iter().map(|one| {
            let query = format!("severity={}", text(&one["severity"]));
            (query, &one["finding_count"])
        });
        let exploited = ("is_exploited=true".to_owned(), &summary["exploited_count"]);
        let accepted = ("state=accepted".to_owned(), &summary["accepted_count"]);
        for (query, number) in of_severities.chain([exploited, accepted]) {
            for path in [BY_CVE, BY_MACHINE] {
                let list = self.list(path, &query).await?;
                assert_eq!(list["counts"]["findings"], *number, "{path} {query}");
            }
            numbers.push(number.as_i64().ok_or("no number")?);
        }
        let attention = self.list(BY_CVE, "state=needs_attention").await?;
        assert_eq!(summary["groups"], attention["groups"]);
        let need_attention = &summary["counts"]["need_attention"];
        assert_eq!(*need_attention, attention["counts"]["vulnerabilities"]);
        Ok((summary, numbers))
    }
}

#[tokio::test]
async fn container_each_number_of_home_is_the_one_of_its_list() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start_without_data("findings_summary", &data).await?;
    let (empty, numbers) = site.check_summary().await?;
    assert_eq!(numbers, [0; 8]);
    assert_eq!(empty["groups"], json!([]));

    // One vulnerability has another severity on Rocky Linux, and the last Machine has no answer.
    let [ubuntu, debian, rocky] = machines();
    let fedora = facts(
        ["fedora", "43"],
        &[deb("openssl", VULNERABLE, "openssl")],
        &[],
    );
    let ids = site.plant(&[ubuntu, debian, rocky, fedora]).await?;
    site.activate(&data).await?;
    let (summary, numbers) = site.check_summary().await?;
    // `openssl` is Medium on Ubuntu, Critical on Debian and High on Rocky Linux, whose exploited kernel is Medium.
    // The one of Ubuntu and of Debian is High, and Ubuntu has the 27 other ones.
    assert_eq!(numbers, [1, 3, 29, 0, 0, 0, 3, 0]);
    assert_eq!(
        summary["machines"],
        json!({"all": 4, "not_assessed": 1, "waiting": 0})
    );
    assert_eq!(summary["counts"]["need_attention"], 2);

    // An accepted one leaves each number, and the CVE stays on the other Machines.
    assert_eq!(site.accept(ID, &ids[..1]).await?, 1);
    let (summary, numbers) = site.check_summary().await?;
    assert_eq!(numbers, [1, 3, 28, 0, 0, 0, 3, 1]);
    assert_eq!(summary["counts"]["need_attention"], 2);
    assert_eq!(site.accept(ID, &ids[1..3]).await?, 2);
    let (summary, numbers) = site.check_summary().await?;
    assert_eq!(numbers, [0, 2, 28, 0, 0, 0, 3, 3]);
    assert_eq!(summary["counts"]["need_attention"], 1);

    for query in ["state=needs_attention", "page=1"] {
        let answer = site.browser.get(&format!("{SUMMARY}?{query}")).await?;
        assert_eq!(answer.status, 400, "{query}");
        assert_eq!(answer.json()?["error"]["code"], "invalid_request");
    }
    site.stop().await
}
