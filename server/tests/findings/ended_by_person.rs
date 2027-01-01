//! End now: a person ends one decision on all Machines that it still covers, with an entry for each one.

use serde_json::{Value, json};
use sqlx::Connection;
use uuid::Uuid;

use super::accepted::{ACCEPTED_NOW, ID, REASON, body, day, of};
use super::accepted_ends::{EVALUATION, LOCK};
use super::browse::BY_CVE;
use super::returned::RETURNED_NOW;
use super::{FIXED, VULNERABLE};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::Reporter;

pub const ENDED_ENTRIES: &str =
    "SELECT count(*) FROM history.entries WHERE action = 'risk_ended' AND result = 'done'";
const ENTRIES: &str = "SELECT coalesce(string_agg(concat_ws(' ', machine.name, person, vulnerability_id, reason, until), '; '
        ORDER BY machine.name), '') FROM history.entries JOIN machines.machines AS machine ON machine.id = machine_id
    WHERE action = 'risk_ended'";
const IT_ENDED: &str =
    "UPDATE findings.acceptances SET until = (now() AT TIME ZONE 'UTC')::date WHERE id = $1::uuid";

/// Each entry fails until `ENTRIES_WORK`, so nothing may be saved without one.
pub const ENTRIES_FAIL: &str = "CREATE FUNCTION history.planted() RETURNS trigger
        LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'planted by a test'; END $$;
    CREATE TRIGGER planted BEFORE INSERT ON history.entries FOR EACH ROW EXECUTE FUNCTION history.planted()";
pub const ENTRIES_WORK: &str =
    "DROP TRIGGER planted ON history.entries; DROP FUNCTION history.planted()";
const ENTERED_NOW: &str = "SELECT count(*) FROM history.entries
    WHERE action = 'risk_ended' AND occurred_at BETWEEN now() - interval '1 minute' AND now()";

fn path(id: &str, acceptance: &str) -> String {
    format!("/api/v1/vulnerabilities/{id}/acceptances/{acceptance}")
}

impl Site {
    /// What the page of the CVE says above its tabs.
    pub async fn detail(&mut self) -> TestResult<Value> {
        let path = format!("/api/v1/vulnerabilities/{ID}");
        self.list(&path, "").await
    }

    /// The decisions that count now.
    async fn decisions(&mut self) -> TestResult<Vec<Value>> {
        let detail = self.detail().await?;
        Ok(detail["acceptances"].as_array().ok_or("no list")?.clone())
    }

    /// The ID of the one that ends first.
    async fn first_decision(&mut self) -> TestResult<String> {
        let all = self.decisions().await?;
        let first = all.first().and_then(|one| one["id"].as_str());
        Ok(first.ok_or("no decision")?.to_owned())
    }

    /// The status, and the code of an error.
    pub async fn end_now(&mut self, id: &str, acceptance: &str) -> TestResult<(u16, Value)> {
        let own = self.infra.url.clone();
        let path = path(id, acceptance);
        let answer = self.browser.send("DELETE", &path, &[&own]).await?;
        let code = if answer.status == 204 {
            Value::Null
        } else {
            answer.json()?["error"]["code"].clone()
        };
        Ok((answer.status, code))
    }
}

#[tokio::test]
async fn container_a_person_ends_an_acceptance() -> TestResult {
    let mut site = Site::start("ended_now", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let names = ["web-01", "web-02", "web-03", "web-04"];
    let mut all = site.open_ones(&names).await?;
    let ids: Vec<_> = all.iter().map(Reporter::machine).collect();
    assert_eq!(site.accept(ID, &ids[..3]).await?, 3);
    let later = body(&ids[3..], &day(60)?);
    assert_eq!(site.ask_to_accept(ID, &later).await?.0, 200);
    site.report_and_wait(&mut all[2], &of(FIXED)).await?;
    let decisions = site.decisions().await?;
    let without_id = |one: &Value| {
        let mut one = one.clone();
        one.as_object_mut().and_then(|one| one.remove("id"));
        one
    };
    let decision = |until: String, machine_count: i64| json!({"person": "local_account", "reason": REASON, "until": until, "machine_count": machine_count});
    let shown: Vec<_> = decisions.iter().map(without_id).collect();
    assert_eq!(shown, [decision(day(30)?, 2), decision(day(60)?, 1)]);

    let first = site.first_decision().await?;
    let pool = site.infra.database.pool.clone();
    sqlx::raw_sql(ENTRIES_FAIL).execute(&pool).await?;
    let failed = site.end_now(ID, &first).await?;
    assert_eq!(failed, (503, json!("not_ready")));
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 3);
    assert_eq!(site.infra.database.number(RETURNED_NOW).await?, 0);
    sqlx::raw_sql(ENTRIES_WORK).execute(&pool).await?;
    let done = (204, Value::Null);
    assert_eq!(site.end_now(ID, &first).await?, done);
    assert_eq!(site.in_main_list().await?, ["web-01", "web-02"]);
    let back = json!({"since": day(0)?, "cause": "person"});
    assert_eq!(site.back_on(ids[0]).await?, back);
    let main = site.list(BY_CVE, "").await?;
    let row = &main["groups"][0]["rows"][0]["vulnerability"];
    assert_eq!(
        (&row["returned_risk"], &row["returned_machine_count"]),
        (&back, &json!(2))
    );
    assert_eq!(main["accepted_count"], 1, "the other decision goes on");
    let entry = |name: &str| -> TestResult<String> {
        Ok(format!("{name} local_account {ID} {REASON} {}", day(30)?))
    };
    let entries = [entry("web-01")?, entry("web-02")?].join("; ");
    assert_eq!(site.infra.database.text(ENTRIES).await?, entries);
    assert_eq!(site.infra.database.number(ENTERED_NOW).await?, 2);
    let page = site.browser.get("/api/v1/history-entries").await?.json()?;
    let newest = &page["history_entries"][0];
    let risk = json!({"vulnerability_id": ID, "reason": REASON, "until": day(30)?});
    assert_eq!(
        (&newest["action"], &newest["accepted_risk"]),
        (&json!("risk_ended"), &risk)
    );
    assert!(!site.infra.log()?.contains("freeze"));

    // Again, and after the end date of the other one.
    assert_eq!(site.end_now(ID, &first).await?, done);
    let second = site.first_decision().await?;
    let ended = sqlx::query(IT_ENDED).bind(&second);
    ended.execute(&site.infra.database.pool).await?;
    assert_eq!(site.end_now(ID, &second).await?, done);
    assert_eq!(site.back_on(ids[3]).await?["cause"], "time");
    assert_eq!(site.infra.database.number(ENDED_ENTRIES).await?, 2);

    // An unknown one, one of another CVE, and no ID.
    let missing = (404, json!("not_found"));
    for (id, acceptance) in [
        (ID, Uuid::now_v7().to_string()),
        ("CVE-2024-53104", first.clone()),
        (ID, "first".to_owned()),
        ("CVE%20", first),
    ] {
        let answer = site.end_now(id, &acceptance).await?;
        assert_eq!(answer, missing, "{id} {acceptance}");
    }
    assert_eq!(site.infra.database.number(ENDED_ENTRIES).await?, 2);
    site.stop().await
}

/// Two people at one moment: the second one waits, and then nothing counts any more.
#[tokio::test]
async fn container_two_ends_at_one_moment_have_one_entry() -> TestResult {
    let mut site = Site::start("ended_together", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let machine = site.open_ones(&["web-01"]).await?.remove(0).machine();
    assert_eq!(site.accept(ID, &[machine]).await?, 1);
    let path = path(ID, &site.first_decision().await?);
    let mut other = sqlx::PgConnection::connect(&site.infra.database.url).await?;
    let mut transaction = other.begin().await?;
    let lock = sqlx::query(LOCK).bind(machine);
    lock.execute(&mut *transaction).await?;
    let own = site.infra.url.clone();
    let mut browsers = [site.infra.browser(), site.infra.browser()];
    for browser in &mut browsers {
        browser.cookies.clone_from(&site.browser.cookies);
    }
    let [first, second] = &mut browsers;
    let origins = [own.as_str()];
    let (one, two, waited) = tokio::join!(
        first.send("DELETE", &path, &origins),
        second.send("DELETE", &path, &origins),
        async {
            site.wait_for_a_lock(2).await?;
            assert_eq!(site.infra.database.number(RETURNED_NOW).await?, 0);
            transaction.commit().await?;
            TestResult::Ok(())
        }
    );
    waited?;
    assert_eq!([one?.status, two?.status], [204, 204]);
    assert_eq!(site.infra.database.number(ENDED_ENTRIES).await?, 1);
    assert_eq!(site.infra.database.number(RETURNED_NOW).await?, 1);
    other.close().await?;
    site.stop().await
}

/// The evaluation of a report that fixes the Finding has the Machine, and the person presses the button now.
#[tokio::test]
async fn container_an_evaluation_and_an_end_wait_for_each_other() -> TestResult {
    let mut site = Site::start("ended_evaluated", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.open_ones(&["web-01"]).await?.remove(0);
    let machine = web.machine();
    assert_eq!(site.accept(ID, &[machine]).await?, 1);
    let path = path(ID, &site.first_decision().await?);
    let mut other = sqlx::PgConnection::connect(&site.infra.database.url).await?;
    let mut transaction = other.begin().await?;
    let lock = sqlx::query(EVALUATION).bind(machine);
    lock.execute(&mut *transaction).await?;
    site.report(&mut web, &of(FIXED)).await?;
    site.wait_for_a_lock(1).await?;
    let own = site.infra.url.clone();
    let mut browser = site.infra.browser();
    browser.cookies.clone_from(&site.browser.cookies);
    let origins = [own.as_str()];
    let (ended, waited) = tokio::join!(browser.send("DELETE", &path, &origins), async {
        site.wait_for_a_lock(2).await?;
        transaction.commit().await?;
        TestResult::Ok(())
    });
    waited?;
    other.close().await?;
    // It waited until the Finding was Fixed, so there was nothing to end.
    assert_eq!(ended?.status, 204);
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.state_on(ID, machine).await?, "fixed");
    assert_eq!(site.infra.database.number(ENDED_ENTRIES).await?, 0);
    for count in [ACCEPTED_NOW, RETURNED_NOW] {
        assert_eq!(site.infra.database.number(count).await?, 0);
    }
    site.report_and_wait(&mut web, &of(VULNERABLE)).await?;
    assert_eq!(site.back_on(machine).await?, Value::Null);
    site.stop().await
}
