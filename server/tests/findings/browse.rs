//! The page Findings about all Machines: the words of three vendors, each filter, a kernel as one row, and what counts nowhere.

use serde_json::{Value, json};
use uuid::Uuid;

use super::{VULNERABLE, deb, openssl, text};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::{facts, package};

pub const BY_CVE: &str = "/api/v1/findings/by-vulnerability";
pub const BY_MACHINE: &str = "/api/v1/findings/by-machine";
/// The state before the first evaluation of this version.
const FORGET_THE_SYSTEMS: &str = "UPDATE findings.evaluations SET system = NULL, release = NULL";
/// As if Infra found the vulnerabilities of the kernel on Ubuntu one day later in `openssl` alone.
const FOUND_LATER: &str = "INSERT INTO findings.findings (machine_id, source_package, state, since, packages, list_id)
    SELECT machine_id, 'openssl', state, since + interval '1 day', '[{\"name\": \"openssl\"}]', list_id
    FROM findings.findings WHERE source_package = 'linux' AND packages #>> '{0,version}' = '6.8.0-31.31'";
const FORGET_THE_LATER: &str =
    "DELETE FROM findings.findings WHERE since > now() + interval '1 hour'";
const OLD_KERNEL: &str = "6.8.0-31.31";

/// Each row as `group package ID severity machines`, or as `group package count machines` for many of them.
fn short(answer: &Value) -> Vec<String> {
    let groups = answer["groups"].as_array().into_iter().flatten();
    let rows = groups.flat_map(|group| {
        let rows = group["rows"].as_array().into_iter().flatten();
        rows.map(|row| {
            let start = format!("{} {}", text(&group["group"]), text(&row["source_package"]));
            let (one, many) = (&row["vulnerability"], &row["many"]);
            if one.is_null() {
                format!("{start} {} {}", many["count"], many["machine_count"])
            } else {
                let [id, severity] = [&one["id"], &one["severity"]].map(text);
                format!("{start} {id} {severity} {}", one["machine_count"])
            }
        })
    });
    rows.collect()
}

impl Site {
    pub async fn list(&mut self, path: &str, query: &str) -> TestResult<Value> {
        let path = format!("{path}?{query}");
        let answer = self.browser.get(&path).await?;
        assert_eq!(answer.status, 200, "{path}: {answer:?}");
        answer.json()
    }

    async fn rows(&mut self, query: &str) -> TestResult<Vec<String>> {
        Ok(short(&self.list(BY_CVE, query).await?))
    }
}

/// One Machine for each of three vendors, with the same two vulnerabilities. Ubuntu has the 27 other ones of its kernel too.
pub fn machines() -> [Value; 3] {
    let debian =
        |name: &str, version: &str, source: [&str; 2]| package(name, version, source, "Debian");
    let rocky = |name: &str, version: &str, source: [&str; 2]| {
        package(
            name,
            version,
            source,
            "Rocky Enterprise Software Foundation",
        )
    };
    let kernel = deb("linux-image-6.8.0-31-generic", OLD_KERNEL, "linux-signed");
    [
        facts(
            ["ubuntu", "24.04"],
            &[&openssl(VULNERABLE)[..], &[kernel]].concat(),
            &[],
        ),
        facts(
            ["debian", "13"],
            &[
                debian("libssl3t64", "3.5.0-1", ["openssl", "3.5.0-1"]),
                debian(
                    "linux-image-6.11.7-amd64",
                    "6.11.7-1",
                    ["linux-signed-amd64", "6.11.7+1"],
                ),
            ],
            &[],
        ),
        facts(
            ["rocky", "9.4"],
            &[
                rocky(
                    "openssl-libs",
                    "1:3.0.7-28.el9",
                    ["openssl", "3.0.7-28.el9"],
                ),
                rocky(
                    "kernel-core",
                    "5.14.0-427.13.1.el9",
                    ["kernel", "5.14.0-427.13.1.el9"],
                ),
            ],
            &[],
        ),
    ]
}

#[tokio::test]
async fn container_the_page_findings_joins_all_machines() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start_without_data("findings_browse", &data).await?;
    let empty = site.list(BY_CVE, "").await?;
    assert_eq!(
        (&empty["row_count"], &empty["groups"]),
        (&json!(0), &json!([]))
    );
    let [ubuntu, debian, rocky] = machines();
    let fedora = facts(
        ["fedora", "43"],
        &[deb("openssl", VULNERABLE, "openssl")],
        &[],
    );
    let ids: [Uuid; 5] = site
        .plant(&[ubuntu, debian.clone(), rocky, fedora, debian])
        .await?
        .try_into()
        .map_err(|_| "other Machines")?;
    site.join("web-01").await?;
    site.activate(&data).await?;
    site.check_filters().await?;

    // A search in the names of the installed packages, of their source, and in the IDs.
    let of_openssl = ["critical openssl CVE-2025-15467 critical 4"];
    assert_eq!(
        site.rows("search=LIBSSL").await?,
        ["critical openssl CVE-2025-15467 critical 3"]
    );
    assert_eq!(site.rows("search=+cve-2025-15%20").await?, of_openssl);
    // The row names the source package, also on Debian, which has only `libssl3t64` of it here.
    assert_eq!(site.rows("search=OpenSSL").await?, of_openssl);
    assert_eq!(
        site.rows("search=no-such-package").await?,
        Vec::<String>::new()
    );
    let filter = "severity=high&system=rocky-9&search=openssl-libs";
    assert_eq!(
        site.rows(filter).await?,
        ["high openssl CVE-2025-15467 high 1"]
    );

    // A later Finding of the package is in a row of its own, which names only the packages that have it.
    site.infra.database.change(FOUND_LATER).await?;
    let filter = "search=libssl&system=ubuntu-24.04";
    let answer = site.list(BY_CVE, filter).await?;
    assert_eq!(answer["counts"]["vulnerabilities"], 29);
    site.infra.database.change(FORGET_THE_LATER).await?;

    let opened = "group=medium&source_package=linux";
    let first = site.list(BY_CVE, opened).await?;
    let last = site.list(BY_CVE, &format!("{opened}&page=99")).await?;
    assert_eq!([&first["row_count"], &first["page_count"]], [27, 2]);
    assert_eq!([&last["page"], &last["first_row"]], [2, 26]);
    let sizes = [&first, &last].map(|page| short(page).len());
    assert_eq!(sizes, [25, 2]);

    site.check_machines(&ids.map(|id| id.to_string())).await?;
    site.check_details().await?;

    // A Machine that somebody removed counts nowhere, and its rows are still there.
    let path = format!("/api/v1/machines/{}", ids[4]);
    let own = site.infra.url.clone();
    let removed = site.browser.send("DELETE", &path, &[&own]).await?;
    assert_eq!(removed.status, 204);
    assert_eq!(
        site.rows("system=debian-13").await?[0],
        "exploited linux CVE-2024-53104 high 1"
    );
    let answer = site.list(BY_CVE, "").await?;
    assert_eq!(
        answer["machines"],
        json!({"all": 5, "not_assessed": 1, "waiting": 1})
    );
    assert_eq!(answer["counts"]["machines"], 3);

    // Before the first evaluation of this version, a Machine counts without its system. The start brings it.
    site.infra.stop_program()?;
    site.infra.database.change(FORGET_THE_SYSTEMS).await?;
    let without =
        "SELECT count(*) FROM findings.evaluations WHERE state = 'assessed' AND system IS NULL";
    assert_eq!(site.infra.database.number(without).await?, 4);
    site.start_again_with(&[]).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.rows("system=rocky-9").await?.len(), 2);
    site.stop().await
}

impl Site {
    async fn check_filters(&mut self) -> TestResult {
        let answer = self.list(BY_CVE, "").await?;
        let counts =
            json!({"vulnerabilities": 29, "findings": 35, "machines": 4, "need_attention": 2});
        assert_eq!(answer["counts"], counts);
        assert_eq!(
            answer["machines"],
            json!({"all": 6, "not_assessed": 1, "waiting": 1})
        );
        let systems = json!([
            {"id": "debian-13", "system": "debian", "release": "13", "machine_count": 2},
            {"id": "rocky-9", "system": "rocky", "release": "9", "machine_count": 1},
            {"id": "ubuntu-24.04", "system": "ubuntu", "release": "24.04", "machine_count": 1},
        ]);
        assert_eq!(answer["systems"], systems);
        let kernel = "exploited linux CVE-2024-53104 high 4";
        let openssl = "critical openssl CVE-2025-15467 critical 4";
        // Each number and each severity counts only the Machines that fit.
        for (query, expected) in [
            ("", &[kernel, openssl, "medium linux 27 1"][..]),
            ("state=main_list", &[kernel, openssl, "medium linux 27 1"]),
            ("state=needs_attention", &[kernel, openssl]),
            ("group=critical", &[openssl]),
            (
                "system=rocky-9",
                &[
                    "exploited kernel CVE-2024-53104 medium 1",
                    "high openssl CVE-2025-15467 high 1",
                ],
            ),
            (
                "severity=high",
                &[
                    "exploited linux CVE-2024-53104 high 3",
                    "high openssl CVE-2025-15467 high 1",
                ],
            ),
            ("is_exploited=true", &[kernel]),
            (
                "is_exploited=false&severity=critical",
                &["critical openssl CVE-2025-15467 critical 2"],
            ),
            ("system=debian-12", &[]),
        ] {
            assert_eq!(self.rows(query).await?, expected, "{query}");
        }
        for query in [
            "severity=red",
            "state=ended",
            "system=plan9-4",
            "page=0",
            "source_package=linux",
        ] {
            let answer = self.browser.get(&format!("{BY_CVE}?{query}")).await?;
            assert_eq!(answer.status, 400, "{query}");
            assert_eq!(answer.json()?["error"]["code"], "invalid_request");
        }
        Ok(())
    }

    /// `ids`: Ubuntu, Debian, Rocky Linux, Fedora and Debian.
    async fn check_machines(&mut self, ids: &[String; 5]) -> TestResult {
        let [ubuntu, debian, rocky, _, other_debian] = ids;
        for (query, expected) in [
            // On Debian, both are serious. Then the number of all Findings decides.
            (
                "",
                &[
                    (debian, 2, 2),
                    (other_debian, 2, 2),
                    (ubuntu, 1, 29),
                    (rocky, 1, 2),
                ][..],
            ),
            ("system=ubuntu-24.04&severity=medium", &[(ubuntu, 0, 28)]),
            ("system=debian-12", &[]),
        ] {
            let answer = self.list(BY_MACHINE, query).await?;
            let rows = answer["rows"].as_array().ok_or("no rows")?.iter();
            let rows: Vec<_> = rows
                .map(|one| json!([one["id"], one["attention_count"], one["finding_count"]]))
                .collect();
            let expected: Vec<_> = expected.iter().map(|one| json!(one)).collect();
            assert_eq!(rows, expected, "{query}");
        }
        // The same number as on the page of the Machine.
        let id = ubuntu.parse()?;
        assert_eq!(self.short_assessment(id).await?, "assessed 29");
        Ok(())
    }

    async fn check_details(&mut self) -> TestResult {
        let path = "/api/v1/vulnerabilities/CVE-2024-53104";
        let detail = self.list(path, "").await?;
        let expected = json!({
            "id": "CVE-2024-53104", "severity": "high", "score": 7.8, "is_exploited": true,
            "source_packages": ["linux", "kernel"], "machine_count": 4,
            "fixes": {"installed": 0, "available": 0, "held": 0, "not_in_sources": 4, "not_released": 0, "refused": 0},
            "accepted_risk": null, "accepted_risk_count": 0, "returned_risk": null, "returned_machine_count": 0, "acceptances": [],
            "states": {"open": 4, "restart_needed": 0, "fixed": 0, "confirmed": 0, "closed": 0},
            "vendors": [
                {"vendor": "debian", "severity": "high", "score": 7.8, "machine_count": 2},
                {"vendor": "ubuntu", "severity": "high", "score": 7.8, "machine_count": 1},
                {"vendor": "red_hat", "severity": "medium", "score": 7.3, "machine_count": 1},
            ],
        });
        assert_eq!(detail, expected);
        for id in ["CVE-1", "CVE-2016-2781", "CVE%20"] {
            let path = format!("/api/v1/vulnerabilities/{id}");
            assert_eq!(self.browser.get(&path).await?.status, 404, "{id}");
        }
        Ok(())
    }
}
