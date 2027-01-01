//! One CVE: its description from the real Grype, one row for each Machine that has it, and its saved changes.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use uuid::Uuid;

use super::{FIXED, VULNERABLE, deb, openssl, text};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::matching::{JOBS_LIMIT, update};
use crate::vulnerability_data::reported::{facts, package};
use crate::vulnerability_data::{Site, write_program};

const ID: &str = "CVE-2025-15467";
const KERNEL: &str = "CVE-2024-53104";
const UBUNTU: [&str; 2] = ["ubuntu", "24.04"];
/// As if the Machine had the kernel of a cloud too, since one day before and without a fix.
const SECOND_KERNEL: &str = "WITH list AS (
        INSERT INTO findings.lists (digest, findings)
        VALUES (sha256('a'), '[{\"id\": \"CVE-2024-53104\", \"severity\": \"High\", \"fix\": \"not_released\"}]') RETURNING id)
    INSERT INTO findings.findings (machine_id, source_package, state, since, packages, list_id)
    SELECT machine_id, 'linux-aws', state, since - interval '1 day',
        '[{\"name\": \"linux-image-aws\", \"version\": \"6.9\", \"architecture\": \"amd64\"}]', list.id
    FROM findings.findings, list WHERE source_package = 'linux'";
/// More changes than a page has, all at one moment.
const MORE_CHANGES: &str = "INSERT INTO findings.changes (id, machine_id, source_package, new_state, cause, data_version_id, list_id)
    SELECT gen_random_uuid(), machine_id, 'later', 'open', 'outside_infra', data_version_id, list_id
    FROM (SELECT * FROM findings.changes WHERE source_package = 'openssl' LIMIT 1) AS one, generate_series(1, 28)";
/// Machines with an open Finding, from the lists themselves.
const MACHINES_WITH_ID: &str = "SELECT count(DISTINCT machine_id) FROM findings.findings
    JOIN findings.lists AS list ON list.id = list_id, jsonb_array_elements(list.findings) AS one
    WHERE one ->> 'id' = 'CVE-2025-15467'";

impl Site {
    /// The status, and the answer or the code of the error.
    pub async fn one(&mut self, id: &str, part: &str) -> TestResult<(u16, Value)> {
        let path = format!("/api/v1/vulnerabilities/{id}/{part}");
        let answer = self.browser.get(&path).await?;
        let body = answer.json()?;
        let is_good = answer.status == 200;
        Ok((
            answer.status,
            if is_good {
                body
            } else {
                body["error"]["code"].clone()
            },
        ))
    }

    /// Each change as `Machine source: old to new, cause`, the newest first.
    pub async fn changes_of(&mut self, id: &str) -> TestResult<Vec<String>> {
        let (status, answer) = self.one(id, "changes").await?;
        assert_eq!(status, 200, "{answer}");
        let changes = answer["changes"].as_array().ok_or("no changes")?.iter();
        let state = |value: &Value| value.as_str().unwrap_or("nothing").to_owned();
        let shown = changes.map(|one| {
            let removed = if one["is_machine_removed"] == true {
                " (removed)"
            } else {
                ""
            };
            let published = one["data_published_at"]
                .as_str()
                .map(|time| format!(" of {time}"));
            format!(
                "{}{removed} {}: {} to {}, {}{}",
                text(&one["machine_name"]),
                text(&one["source_package"]),
                state(&one["old_state"]),
                state(&one["new_state"]),
                text(&one["cause"]),
                published.unwrap_or_default()
            )
        });
        Ok(shown.collect())
    }
}

#[tokio::test]
async fn container_one_cve_has_its_description_its_machines_and_its_history() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start_without_data("findings_one", &data).await?;
    let not_ready = (503, json!("not_ready"));
    let not_found = (404, json!("not_found"));
    let no_changes = (200, json!({"changes": [], "next_cursor": null}));
    assert_eq!(site.one(ID, "description").await?, not_ready);
    assert_eq!(site.one(ID, "machines").await?, not_found);
    assert_eq!(site.one(ID, "changes").await?, no_changes);

    let mut web = site.join("web-01").await?;
    let updates = ["openssl", "libssl3t64"].map(|name| update(name, FIXED, "openssl", "Ubuntu"));
    let of_web = |version: &str| facts(UBUNTU, &openssl(version), &updates);
    site.report(&mut web, &of_web(VULNERABLE)).await?;
    let kernel = deb(
        "linux-image-6.8.0-31-generic",
        "6.8.0-31.31",
        "linux-signed",
    );
    let mut unknown = facts(UBUNTU, &[&openssl(VULNERABLE)[..], &[kernel]].concat(), &[]);
    unknown["updates"] = json!({"state": "unknown", "value": "failed"});
    let libssl = package("libssl3t64", "3.5.0-1", ["openssl", "3.5.0-1"], "Debian");
    let debian = facts(["debian", "13"], &[libssl], &[]);
    let planted = site.plant(&[unknown, debian]).await?;
    site.activate(&data).await?;
    site.check_affected(web.machine(), &planted).await?;
    site.check_descriptions().await?;

    // The versions of both kernels are in one row, with the worst word and the earliest date.
    let (_, before) = site.one(KERNEL, "machines").await?;
    site.infra.database.change(SECOND_KERNEL).await?;
    let (_, both) = site.one(KERNEL, "machines").await?;
    let (before, both) = (&before["machines"][0], &both["machines"]);
    assert_eq!(both.as_array().map(Vec::len), Some(1));
    let versions = both[0]["installed"].as_array().ok_or("no packages")?.iter();
    let versions: Vec<_> = versions.map(|one| text(&one["version"])).collect();
    assert_eq!(versions, ["6.8.0-31.31", "6.9"]);
    assert_eq!(
        (&before["fix"], &both[0]["fix"]),
        (&json!("not_in_sources"), &json!("not_released"))
    );
    assert!(text(&both[0]["since"]) < text(&before["since"]));

    // An update fixes the first one, and somebody removes another one. The one that still has it is first.
    site.report(&mut web, &of_web(FIXED)).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    let (own, path) = (
        site.infra.url.clone(),
        format!("/api/v1/machines/{}", planted[1]),
    );
    assert_eq!(
        site.browser.send("DELETE", &path, &[&own]).await?.status,
        204
    );
    let (_, answer) = site.one(ID, "machines").await?;
    let rows = answer["machines"].as_array().ok_or("no Machines")?.iter();
    let rows: Vec<_> = rows
        .map(|one| (text(&one["state"]), &one["id"], &one["is_removed"]))
        .collect();
    let expected = [
        ("open", &json!(planted[0]), &json!(false)),
        ("fixed", &json!(web.machine()), &json!(false)),
        ("closed", &json!(planted[1]), &json!(true)),
    ];
    assert_eq!(rows, expected);
    let mut changes = site.changes_of(ID).await?;
    assert_eq!(
        changes.remove(0),
        "planted (removed) openssl: open to closed, machine_removed"
    );
    assert_eq!(
        changes.remove(0),
        "web-01 openssl: open to fixed, outside_infra"
    );
    changes.sort();
    let came = |name: &str| format!("{name} openssl: nothing to open, outside_infra");
    // `web-01` had an evaluation before any data, so for it, the new data is the cause.
    let published = data.published_at.strftime("%Y-%m-%dT%H:%M:%S.000000Z");
    let of_web = format!("web-01 openssl: nothing to open, new_data of {published}");
    let expected = [came("planted (removed)"), came("planted"), of_web];
    assert_eq!(changes, expected);
    site.check_pages().await?;

    // Without its files, the data gives no text, and all other parts still answer.
    std::fs::remove_dir_all(site.data_folder().join("versions"))?;
    assert_eq!(site.one(ID, "description").await?, not_ready);
    assert_eq!(site.one(ID, "machines").await?.0, 200);
    site.stop().await
}

impl Site {
    /// `web` knows its updates, and of `planted`, the first does not. The other one has none.
    async fn check_affected(&mut self, web: Uuid, planted: &[Uuid]) -> TestResult {
        let (status, answer) = self.one(ID, "machines").await?;
        assert_eq!(status, 200, "{answer}");
        let machines = answer["machines"].as_array().ok_or("no Machines")?;
        let number = i64::try_from(machines.len())?;
        assert_eq!(number, self.infra.database.number(MACHINES_WITH_ID).await?);
        // The other two have the same name, and then the ID decides.
        let ids: Vec<_> = machines.iter().map(|one| one["id"].clone()).collect();
        assert_eq!(ids, [json!(planted[0]), json!(planted[1]), json!(web)]);
        let named =
            |name: &str| json!({"name": name, "version": VULNERABLE, "architecture": "amd64"});
        let mut expected = json!({"id": web, "name": "web-01", "system": "ubuntu", "release": "24.04", "state": "open",
            "fix": "available", "offered_versions": [FIXED], "installed": [named("libssl3t64"), named("openssl")],
            "restart": null, "old_versions": [], "is_removed": false, "came_back": false, "confirmation": null, "closed_by": null,
            "removed_packages": [], "accepted_risk": null, "returned_risk": null});
        expected["since"] = machines[2]["since"].clone();
        assert_eq!(machines[2], expected);
        let of = |place: usize, field: &str| machines[place][field].clone();
        assert_eq!(
            (of(0, "offered_versions"), of(1, "offered_versions")),
            (json!(null), json!([]))
        );
        assert_eq!(
            (of(1, "system"), of(1, "release")),
            (json!("debian"), json!("13"))
        );
        for id in ["CVE-1", "cve-2025-15467", "CVE%20"] {
            assert_eq!(self.one(id, "machines").await?.0, 404, "{id}");
        }
        Ok(())
    }

    async fn check_descriptions(&mut self) -> TestResult {
        self.runs()?;
        let (status, answer) = self.one(ID, "description").await?;
        assert_eq!(status, 200, "{answer}");
        let one = &answer["description"];
        assert!(
            text(&one["text"]).starts_with("Issue summary: Parsing CMS"),
            "{one}"
        );
        assert_eq!(
            (&one["source"], &one["is_shortened"]),
            (&json!("nvd"), &json!(false))
        );
        assert_eq!(self.one(ID, "description").await?, (200, answer));
        let [run] = &self.runs()?[..] else {
            return Err("not one run for two questions".into());
        };
        let expected = ["db", "search", "vuln", "--output", "json", "--", ID];
        assert_eq!(run.arguments[2..], expected);
        assert!(run.environment.is_empty(), "{:?}", run.environment);

        let (_, advisory) = self.one("ALAS2023-2023-181", "description").await?;
        assert_eq!(advisory["description"]["source"], "amazon");
        let nothing = (200, json!({"description": null}));
        assert_eq!(self.one("CVE-1999-99999", "description").await?, nothing);
        self.runs()?;
        let long = "A".repeat(101);
        for id in ["--config", "CVE%201", "..%2F..", &long] {
            for part in ["description", "machines", "changes"] {
                assert_eq!(self.one(id, part).await?, (404, json!("not_found")), "{id}");
            }
        }
        assert!(self.runs()?.is_empty(), "Grype ran for a wrong ID");

        // A failure does not stay, and a slow answer is there for a later try.
        let when_asked = |what: &str| format!("case \" $* \" in *' search '*) {what};; esac");
        write_program(&self.folder, &when_asked("exit 1"))?;
        assert_eq!(self.one(KERNEL, "description").await?.0, 503);
        write_program(&self.folder, &when_asked("sleep 6"))?;
        self.runs()?;
        let begin = Instant::now();
        assert_eq!(self.one(KERNEL, "description").await?.0, 503);
        assert!(
            begin.elapsed() < Duration::from_secs(5),
            "{:?}",
            begin.elapsed()
        );
        // On a slow disk, one more try can be too early.
        let answer = loop {
            let (status, answer) = self.one(KERNEL, "description").await?;
            if status == 200 {
                break answer;
            }
            assert!(begin.elapsed() < JOBS_LIMIT, "{status}: {answer}");
        };
        assert_eq!(answer["description"]["source"], "nvd");
        assert_eq!(self.runs()?.len(), 1);
        write_program(&self.folder, "")?;
        let left = std::fs::read_dir(self.data_folder().join("matching"))?.count();
        assert_eq!(left, 0, "the folder of a run is still there");
        Ok(())
    }

    async fn check_pages(&mut self) -> TestResult {
        self.infra.database.change(MORE_CHANGES).await?;
        let (_, first) = self.one(ID, "changes").await?;
        let cursor = text(&first["next_cursor"]).to_owned();
        let (_, second) = self.one(ID, &format!("changes?cursor={cursor}")).await?;
        assert_eq!(second["next_cursor"], json!(null));
        let pages = [&first, &second].map(|page| page["changes"].as_array().cloned());
        let pages = pages.map(Option::unwrap_or_default);
        assert_eq!(pages.each_ref().map(Vec::len), [25, 8]);
        let all: Vec<_> = pages.concat();
        let order = all
            .iter()
            .map(|one| (text(&one["changed_at"]), text(&one["id"])));
        let order: Vec<_> = order.collect();
        assert!(
            order.is_sorted_by(|one, next| one > next),
            "each one time, the newest first"
        );
        // A cursor of another CVE is wrong too.
        let other = format!("changes?cursor={cursor}");
        for (id, part) in [
            (KERNEL, &*other),
            (ID, "changes?cursor=019b5000-0000-7000-8000-000000000001"),
            (ID, "changes?cursor=1"),
            (ID, "changes?page=2"),
        ] {
            let refused = (400, json!("invalid_request"));
            assert_eq!(self.one(id, part).await?, refused, "{id} {part}");
        }
        Ok(())
    }
}
