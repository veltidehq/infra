//! A Finding whose acceptance ended by itself, with the real Grype: the day and the reason in each list, and what ends nothing.

use serde_json::{Value, json};
use uuid::Uuid;

use super::accepted::{ACCEPTED_NOW, ID, IT_ENDS_TODAY, day, of};
use super::browse::BY_CVE;
use super::restart::{used, with_uses};
use super::{FIXED, VULNERABLE};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::running_infra::Database;
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::{Reporter, facts, package};

pub const RETURNED_NOW: &str = "SELECT count(*) FROM findings.returned_now";
const ENDED: &str = "SELECT count(*) FROM findings.accepted_findings WHERE ended_at IS NOT NULL";
/// Each Finding has at most one row that did not end.
const TWO_ROWS: &str = "SELECT count(*) FROM (SELECT FROM findings.accepted_findings AS one
    JOIN findings.acceptances AS acceptance ON acceptance.id = acceptance_id WHERE ended_at IS NULL
    GROUP BY machine_id, source_package, vulnerability_id HAVING count(*) > 1) AS one";
/// As if the first reason was three days ago.
const THREE_DAYS_AGO: &str =
    "UPDATE findings.accepted_findings SET returned_at = returned_at - interval '3 days'";

/// The last version without `0031`.
const BEFORE: i64 = 30;
/// Web 1 was accepted two times, Web 2 is Fixed, Web 3 came back after its acceptance, and only Web 4 has one good row.
const OF_BEFORE: &str = "INSERT INTO machines.join_proofs (id, secret_hash, expires_at) VALUES (gen_random_uuid(), sha256('a'), now() + interval '1 day');
    INSERT INTO machines.machines (id, name, join_proof_id) SELECT gen_random_uuid(), 'web-0' || one, proof.id
        FROM generate_series(1, 4) AS one, machines.join_proofs AS proof;
    INSERT INTO findings.lists (digest, findings) VALUES (sha256('a'), '[{\"id\": \"CVE-1\", \"severity\": \"High\", \"fix\": \"held\"}]');
    INSERT INTO findings.findings (machine_id, source_package, state, since, packages, list_id)
        SELECT one.id, 'openssl', CASE one.name WHEN 'web-02' THEN 'fixed' ELSE 'open' END,
            now() - CASE one.name WHEN 'web-03' THEN interval '1 day' ELSE interval '9 days' END, '[]', list.id
        FROM machines.machines AS one, findings.lists AS list;
    INSERT INTO findings.acceptances (id, vulnerability_id, person, reason, until, accepted_at) VALUES
        ('00000000-0000-0000-0001-000000000001', 'CVE-1', 'local_account', 'first', current_date - 1, now() - interval '5 days'),
        ('00000000-0000-0000-0001-000000000002', 'CVE-1', 'local_account', 'second', current_date + 5, now());
    INSERT INTO findings.accepted_findings (acceptance_id, machine_id, source_package)
        SELECT acceptance.id, one.id, 'openssl' FROM machines.machines AS one, findings.acceptances AS acceptance
        WHERE acceptance.reason = 'first' OR one.name = 'web-01'";
const LIVE: &str = "SELECT string_agg(concat_ws(' ', machine.name, acceptance.reason), ', ' ORDER BY machine.name)
    FROM findings.accepted_findings AS one JOIN machines.machines AS machine ON machine.id = machine_id
    JOIN findings.acceptances AS acceptance ON acceptance.id = acceptance_id WHERE one.ended_at IS NULL";

impl Site {
    /// The day, the cause and the number of Machines of the vulnerability in the Main List.
    async fn returned_row(&mut self) -> TestResult<[Value; 3]> {
        let list = self.list(BY_CVE, "search=CVE-2025-15467").await?;
        let row = &list["groups"][0]["rows"][0]["vulnerability"];
        let names = ["returned_risk", "returned_machine_count", "machine_count"];
        Ok(names.map(|name| row[name].clone()))
    }

    /// Why it is back on this Machine: the same in the table of the CVE and on the page of the Machine.
    pub async fn back_on(&mut self, machine: Uuid) -> TestResult<Value> {
        let row = self.row_on(ID, machine).await?["returned_risk"].clone();
        let shown = self.read(machine, "findings").await?;
        let finding = &shown["groups"][0]["packages"][0]["findings"][0];
        if row.is_null() {
            assert!(finding["returned_risk"].is_null(), "{finding}");
        } else {
            assert_eq!(
                (&finding["id"], &finding["returned_risk"]),
                (&json!(ID), &row)
            );
        }
        Ok(row)
    }

    async fn causes(&mut self, machines: &[Uuid]) -> TestResult<Vec<Value>> {
        let mut causes = Vec::new();
        for machine in machines {
            causes.push(self.back_on(*machine).await?["cause"].clone());
        }
        Ok(causes)
    }
}

#[tokio::test]
async fn container_the_end_date_brings_a_finding_back() -> TestResult {
    let mut site = Site::start("returned_time", &Data::new(ago(days(3))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let names = ["web-01", "web-02", "web-03", "web-04", "web-05"];
    let mut all = site.open_ones(&names).await?;
    let ids: Vec<_> = all.iter().map(Reporter::machine).collect();
    assert_eq!(site.accept(ID, &ids[..2]).await?, 2);
    assert_eq!(
        site.returned_row().await?,
        [json!(null), json!(0), json!(3)]
    );
    site.infra.database.change(IT_ENDS_TODAY).await?;

    let back = json!({"since": day(0)?, "cause": "time"});
    assert_eq!(
        site.returned_row().await?,
        [back.clone(), json!(2), json!(5)]
    );
    let detail = site.detail().await?;
    let parts = ["returned_risk", "returned_machine_count", "acceptances"];
    let parts = parts.map(|name| detail[name].clone());
    assert_eq!(parts, [back.clone(), json!(2), json!([])]);
    for (machine, expected) in [(ids[0], &back), (ids[1], &back), (ids[2], &json!(null))] {
        assert_eq!(site.back_on(machine).await?, *expected);
    }

    // Somebody accepts one of them again.
    assert_eq!(site.accept(ID, &ids[..1]).await?, 1);
    assert_eq!(site.back_on(ids[0]).await?, json!(null));
    assert_eq!(site.returned_row().await?[1], json!(1));
    assert_eq!(site.infra.database.number(TWO_ROWS).await?, 0);

    // Worse data is no second reason for the one that is back already.
    site.new_data(&Data::with_other_values(ago(days(2))?)?)
        .await?;
    let exploited = json!({"since": day(0)?, "cause": "exploited"});
    assert_eq!(site.back_on(ids[0]).await?, exploited);
    assert_eq!(site.back_on(ids[1]).await?, back);
    // Of two reasons on one day, the worse one is in the row.
    assert_eq!(site.returned_row().await?, [exploited, json!(1), json!(5)]);

    // Fixed, and then open again: this is another Finding, which nobody accepted.
    for version in [FIXED, VULNERABLE] {
        site.report_and_wait(&mut all[1], &of(version)).await?;
        assert_eq!(site.row_on(ID, ids[1]).await?["returned_risk"], json!(null));
    }
    assert_eq!(site.row_on(ID, ids[1]).await?["came_back"], json!(true));
    assert_eq!(site.infra.database.number(RETURNED_NOW).await?, 1);
    // No list of ended Findings has it.
    site.report_and_wait(&mut all[0], &of(FIXED)).await?;
    let fixed = site.list(BY_CVE, "state=fixed").await?;
    let row = &fixed["groups"][0]["rows"][0]["vulnerability"];
    assert_eq!(
        (&row["id"], &row["returned_risk"]),
        (&json!(ID), &json!(null))
    );
    assert_eq!(site.infra.database.number(RETURNED_NOW).await?, 0);
    site.stop().await
}

#[tokio::test]
async fn container_worse_data_brings_a_finding_back() -> TestResult {
    let mut site = Site::start("returned_worse", &Data::with_lower_scores(ago(days(7))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut all = site.open_ones(&["web-01", "web-02"]).await?;
    // The second one needs a restart.
    let uses = [used("libssl3t64", Some(VULNERABLE), "nginx.service")];
    site.report_and_wait(&mut all[1], &with_uses(of(FIXED), &uses))
        .await?;
    let ids: Vec<_> = all.iter().map(Reporter::machine).collect();
    assert_eq!(site.accept(ID, &ids).await?, 2);
    let score = async |site: &mut Site| -> TestResult<Value> {
        let detail = site.detail().await?;
        Ok(detail["score"].clone())
    };
    let low = score(&mut site).await?;

    // Another score alone is no reason.
    site.new_data(&Data::new(ago(days(6))?)?).await?;
    assert!(
        score(&mut site).await?.as_f64() > low.as_f64(),
        "no higher score"
    );
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 2);
    // For Debian, the score decides the severity, so this Machine comes only now.
    let mut debian = site.join("db-01").await?;
    let libssl = package("libssl3t64", "3.5.0-1", ["openssl", "3.5.0-1"], "Debian");
    site.report_and_wait(&mut debian, &facts(["debian", "13"], &[libssl], &[]))
        .await?;
    let ids = [ids[0], ids[1], debian.machine()];
    assert_eq!(site.accept(ID, &ids).await?, 1);
    site.new_data(&Data::with_a_higher_severity(ago(days(5))?)?)
        .await?;
    let (severity, exploited) = (json!("severity"), json!("exploited"));
    let causes = site.causes(&ids).await?;
    assert_eq!(causes, [severity.clone(), severity.clone(), json!(null)]);
    assert!(!site.row_on(ID, ids[2]).await?["accepted_risk"].is_null());
    assert_eq!(site.in_main_list().await?, ["web-01", "web-02"]);

    // A lower severity keeps the new acceptance, and does not take the first reason away.
    assert_eq!(site.accept(ID, &ids[..1]).await?, 1);
    site.new_data(&Data::new(ago(days(4))?)?).await?;
    let causes = site.causes(&ids).await?;
    assert_eq!(causes, [json!(null), severity.clone(), json!(null)]);
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 2);

    // Exploited now, for each vendor.
    site.infra.database.change(THREE_DAYS_AGO).await?;
    site.new_data(&Data::with_an_exploited_one(ago(days(3))?)?)
        .await?;
    let causes = site.causes(&ids).await?;
    assert_eq!(causes, [exploited.clone(), severity, exploited]);
    let first = json!({"since": day(-3)?, "cause": "severity"});
    assert_eq!(site.back_on(ids[1]).await?, first);
    // Who accepts an exploited one knows it.
    assert_eq!(site.accept(ID, &ids).await?, 3);
    site.new_data(&Data::with_an_exploited_one(ago(days(2))?)?)
        .await?;
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 3);
    assert_eq!(site.infra.database.number(RETURNED_NOW).await?, 0);
    assert_eq!(site.infra.database.number(TWO_ROWS).await?, 0);
    site.stop().await
}

/// The data and the report wait together, so one evaluation has both steps.
#[tokio::test]
async fn container_a_worse_finding_that_is_fixed_is_not_back() -> TestResult {
    let older = Data::new(ago(days(2))?)?;
    let mut site = Site::start("returned_fixed", &older).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut all = site.open_ones(&["web-01", "web-02"]).await?;
    let ids: Vec<_> = all.iter().map(Reporter::machine).collect();
    assert_eq!(site.accept(ID, &ids).await?, 2);
    // Without the files of the data, the next report waits for the new ones.
    std::fs::remove_dir_all(site.data_folder().join("versions").join(older.checksum()))?;
    let mut fixed = of(FIXED);
    fixed["packages"]["value"][0]["version"] = json!("3.0.13-0ubuntu3.8");
    fixed["packages"]["value"][0]["source_version"] = json!("3.0.13-0ubuntu3.8");
    site.report(&mut all[0], &fixed).await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.state_on(ID, ids[0]).await?, "open");
    site.new_data(&Data::with_other_values(ago(days(1))?)?)
        .await?;
    assert_eq!(site.state_on(ID, ids[0]).await?, "fixed");
    let changes = site.changes(ids[0]).await?;
    let both = format!(
        "openssl: open to open, new_data, {ID}; openssl: open to fixed, outside_infra, {ID}"
    );
    assert!(changes.ends_with(&both), "{changes}");
    assert_eq!(site.row_on(ID, ids[0]).await?["returned_risk"], json!(null));
    assert_eq!(site.causes(&ids[1..]).await?, [json!("exploited")]);
    assert_eq!(site.infra.database.number(ENDED).await?, 1);
    site.stop().await
}

/// An older version left each row after its end date. Without a Server, because only the migration is the subject.
#[tokio::test]
async fn container_the_rows_of_an_older_version_say_one_thing() -> TestResult {
    let database = Database::create("returned_older").await?;
    let all = sqlx::migrate!();
    all.run_to(BEFORE, &database.pool).await?;
    sqlx::raw_sql(OF_BEFORE).execute(&database.pool).await?;
    all.run(&database.pool).await?;
    assert_eq!(database.text(LIVE).await?, "web-01 second, web-04 first");
    assert_eq!(database.number(TWO_ROWS).await?, 0);
    assert_eq!(database.number(RETURNED_NOW).await?, 1);
    database.remove().await
}
