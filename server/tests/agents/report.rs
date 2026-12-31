//! The reports of an Agent: when the Server asks for one, which one it refuses, and what the page of the Machine then has.

use std::time::Instant;

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use super::session::{Session, Shown, conflict};
use super::{AT_ONCE, Agent, REPORT, ROWS_WITHOUT_SESSIONS, Site, assert_held, head, said};
use crate::history::entries;
use crate::running_infra::{Answer, Infra};
use crate::{TestResult, refusal, refused};

const LIMIT: usize = 4 * 1024 * 1024;
const LONGEST_LIST: usize = 20_000;
/// In each report that must be refused, so that a log with a part of one fails.
const MARK: &str = "do-not-log-me";
const NEXT_GENERATION: &str = "UPDATE machines.identities SET generation = generation + 1";
const UNREADABLE: &str = "UPDATE inventory.inventories SET facts = '{}'";
const REPORTS: &str = "SELECT count(*) FROM inventory.inventories";

fn package(name: &str) -> Value {
    json!({
        "name": name, "version": "1.0", "architecture": "amd64", "source": name,
        "origins": ["Ubuntu"], "other_origins": [], "is_held": false,
    })
}

/// The report of a small Machine with Ubuntu, as a new request in the session of this Agent.
pub fn good(agent: &Agent) -> Value {
    good_in(agent, &agent.session)
}

pub fn good_in(agent: &Agent, session: &Session) -> Value {
    json!({
        "protocol_version": 1,
        "session_id": session.id.to_string(),
        "request_number": session.next_number(),
        "machine_id": agent.machine_id.to_string(),
        "agent_version": "0.1.0",
        "facts": {
            "system": {"id": "ubuntu", "version": "24.04", "name": "Ubuntu 24.04.3 LTS", "architecture": "x86_64"},
            "boot_id": "3f1c",
            "running_kernel": "6.8.0-90-generic",
            "next_kernel": {"state": "unknown", "value": "no_boot_menu"},
            "virtual_machines": 0,
            "managed_node": null,
            "services": {"state": "unknown", "value": "no_systemd"},
            "packages": {"state": "known", "value": [package("bash")]},
            "updates": {"state": "known", "value": []},
            "snaps": {"state": "known", "value": []},
        },
    })
}

pub fn with(report: &Value, place: &str, value: Value) -> TestResult<Value> {
    let mut changed = report.clone();
    *changed.pointer_mut(place).ok_or("no such place")? = value;
    Ok(changed)
}

/// The same report as another request.
fn again(report: &Value, agent: &Agent) -> Value {
    let mut report = report.clone();
    report["request_number"] = json!(agent.session.next_number());
    report
}

/// The same report with this length. The Server ignores the field that it does not know.
fn padded(report: &Value, length: usize) -> TestResult<String> {
    let mut report = report.clone();
    report["padding"] = json!("");
    let padding = length - report.to_string().len();
    report["padding"] = json!("x".repeat(padding));
    assert_eq!(report.to_string().len(), length);
    Ok(report.to_string())
}

/// As when the last report came so long ago.
pub async fn age(infra: &Infra, machine: Uuid, minutes: i32, seconds: i32) -> TestResult {
    let age = "UPDATE inventory.inventories
        SET reported_at = now() - make_interval(mins => $1, secs => $2) WHERE machine_id = $3";
    let age = sqlx::query(age).bind(minutes).bind(f64::from(seconds));
    let changed = age.bind(machine).execute(&infra.database.pool).await?;
    assert_eq!(changed.rows_affected(), 1);
    Ok(())
}

impl Site {
    async fn send_report(&self, shown: &Shown, report: &str) -> TestResult<Answer> {
        self.ask(Some(shown), ["POST", REPORT], report).await
    }

    async fn inventory(&mut self, id: &str) -> TestResult<Answer> {
        let path = format!("/api/v1/machines/{id}/inventory");
        self.browser.get(&path).await
    }

    /// The last report as the page gets it.
    pub async fn last_report(&mut self, agent: &Agent) -> TestResult<Value> {
        let answer = self.inventory(&agent.machine_id.to_string()).await?;
        assert_eq!(answer.status, 200, "{answer:?}");
        assert_eq!(answer.header("cache-control"), Some("no-store"));
        Ok(answer.json()?["report"].clone())
    }

    /// The Server asks for a report at once.
    async fn assert_report_is_due(&self, shown: &Shown) -> TestResult {
        let begin = Instant::now();
        let answer = Answer::read(&said(self.begin_work(shown).await?).await?)?;
        let expected = json!({"operation": "report", "is_renewal_due": false});
        assert_eq!((answer.status, answer.json()?), (200, expected));
        assert!(begin.elapsed() < AT_ONCE, "{:?}", begin.elapsed());
        Ok(())
    }

    async fn assert_report_is_not_due(&self, shown: &Shown) -> TestResult {
        let mut held = self.begin_work(shown).await?;
        assert_held([&mut held], AT_ONCE / 2).await
    }
}

#[tokio::test]
async fn container_a_report_is_due_at_first_and_after_55_minutes() -> TestResult {
    let mut site = Site::start("report_is_due").await?;
    let agent = site.join_only("web-01").await?;
    let shown = agent.shown()?;
    let written = entries(&site.infra).await?;
    assert_eq!(site.last_report(&agent).await?, Value::Null);
    // Also again, until a report arrives.
    for _ in 0..2 {
        site.assert_report_is_due(&shown).await?;
    }
    let report = good(&agent);
    let answer = site.send_report(&shown, &report.to_string()).await?;
    assert_eq!((answer.status, answer.json()?), (200, json!({})));
    site.assert_report_is_not_due(&shown).await?;
    let seen = site.last_report(&agent).await?;
    assert_eq!(seen["running_kernel"], "6.8.0-90-generic");

    // Another Machine that never reported changes nothing for this one.
    site.join_only("web-02").await?;
    for (minutes, seconds, is_due) in [(50, 0, false), (54, 50, false), (55, 0, true)] {
        age(&site.infra, agent.machine_id, minutes, seconds).await?;
        if is_due {
            site.assert_report_is_due(&shown).await?;
        } else {
            site.assert_report_is_not_due(&shown).await?;
        }
    }
    // Somebody corrected the clock of the database after the last report, so its time is still to come.
    age(&site.infra, agent.machine_id, -600, 0).await?;
    let ahead = site.last_report(&agent).await?;
    site.assert_report_is_due(&shown).await?;
    let report = again(&report, &agent).to_string();
    let answer = site.send_report(&shown, &report).await?;
    assert_eq!(answer.status, 200, "{answer:?}");
    assert_ne!(site.last_report(&agent).await?, ahead);
    site.assert_report_is_not_due(&shown).await?;
    let after = entries(&site.infra).await?;
    // Only the join of the other Machine is new. A report is no change by a person.
    assert_eq!(after.len(), written.len() + 1);
    site.stop().await
}

#[tokio::test]
async fn container_a_refused_report_keeps_the_last_inventory() -> TestResult {
    let mut site = Site::start("refused_report").await?;
    let agent = site.join("web-01").await?;
    let other = site.join("web-02").await?;
    let shown = agent.shown()?;
    // With a time that no other change can have by accident.
    age(&site.infra, agent.machine_id, 7, 0).await?;
    let good = good(&agent);
    let marked = with(&good, "/facts/boot_id", json!(MARK))?;
    // Each one is a request of its own, because a number that comes a second time is another refusal.
    let new = |report: &Value| again(report, &agent);
    let rows = site.infra.database.text(ROWS_WITHOUT_SESSIONS).await?;

    let mut short = marked.clone();
    let facts = short["facts"].as_object_mut().ok_or("no facts")?;
    facts.remove("snaps");
    let too_many = vec![package(MARK); LONGEST_LIST + 1];
    let packages = "/facts/packages/value";
    let too_many = with(&new(&marked), packages, json!(too_many))?.to_string();
    assert!(too_many.len() < LIMIT, "refused because of its length");
    let long = json!(MARK.repeat(20));
    let invalid = [
        ("no JSON", format!("{MARK}=1")),
        ("no body", String::new()),
        ("only a version", json!({"protocol_version": 1}).to_string()),
        ("no snaps", new(&short).to_string()),
        ("a list", json!([new(&marked)]).to_string()),
        (
            "a wrong type",
            with(&new(&marked), "/facts/virtual_machines", json!(MARK))?.to_string(),
        ),
        (
            "a control character",
            with(&new(&marked), "/facts/running_kernel", json!("6.8\u{0}"))?.to_string(),
        ),
        (
            "a long text",
            with(&new(&marked), &format!("{packages}/0/name"), long)?.to_string(),
        ),
        ("20,001 packages", too_many),
        ("above 4 MiB", padded(&new(&marked), LIMIT + 1)?),
    ];
    let of_another = with(
        &new(&marked),
        "/machine_id",
        json!(other.machine_id.to_string()),
    )?;
    let of_nobody = with(&new(&marked), "/machine_id", json!(MARK))?;
    let others = [
        ("the ID of another Machine", of_another.to_string()),
        ("no ID", of_nobody.to_string()),
    ];
    let invalid = invalid.map(|(name, body)| (name, body, 400, "invalid_request"));
    let others = others.map(|(name, body)| (name, body, 403, "other_machine"));
    let machine = agent.machine_id.to_string();
    for (name, body, status, code) in invalid.into_iter().chain(others) {
        let before = site.infra.log()?;
        let answer = site.send_report(&shown, &body).await?;
        assert_eq!(refusal(&answer), refused(status, code), "{name}");
        assert!(!answer.body.contains(MARK), "{name}");
        let is_same = site.infra.database.text(ROWS_WITHOUT_SESSIONS).await? == rows;
        assert!(is_same, "{name}: a row changed");
        let log = site.infra.log()?;
        let new: Vec<_> = log
            .strip_prefix(&before)
            .ok_or("a new log")?
            .lines()
            .collect();
        assert_eq!(new.len(), 1, "{name}: {new:?}");
        let has_both = new[0].contains(&machine) && new[0].contains(code);
        assert!(has_both, "{name}: {}", new[0]);
    }

    // The limits from the good side, and a newer Agent that says more.
    let longest = vec![package("bash"); LONGEST_LIST];
    let mut newer = with(&new(&good), packages, json!(longest))?;
    newer["protocol_version"] = json!(2);
    newer["facts"]["load"] = json!([0.5]);
    newer["facts"]["services"] = json!({"state": "unknown", "value": "too_many"});
    let answer = site.send_report(&shown, &newer.to_string()).await?;
    assert_eq!(answer.status, 200, "{answer:?}");
    let seen = site.last_report(&agent).await?;
    assert_eq!(
        seen["packages"].as_array().map(Vec::len),
        Some(LONGEST_LIST)
    );
    let gap = json!({"part": "services", "reason": "other"});
    assert!(
        seen["gaps"]
            .as_array()
            .is_some_and(|gaps| gaps.contains(&gap))
    );
    let answer = site
        .send_report(&shown, &padded(&new(&good), LIMIT)?)
        .await?;
    assert_eq!(answer.status, 200, "{answer:?}");
    // The number of a report counts as used, also when Infra refused what the report says.
    let answer = site.send_report(&shown, &of_nobody.to_string()).await?;
    assert_eq!(refusal(&answer), conflict());
    site.secrets.push(MARK.to_owned());
    site.stop().await
}

/// Each clock can be wrong, so only the number of the request in its session counts.
#[tokio::test]
async fn container_an_older_report_never_replaces_a_newer_one() -> TestResult {
    let mut site = Site::start("older_report").await?;
    let agent = site.join("web-01").await?;
    let shown = agent.shown()?;
    let report = |kernel: &str| -> TestResult<String> {
        let report = with(&good(&agent), "/facts/running_kernel", json!(kernel))?;
        Ok(report.to_string())
    };
    let older = report("the older one")?;
    let (first, rest) = older.split_at(older.len() / 2);
    let mut late = site.connect(Some(&shown)).await?;
    let begin = head("POST", REPORT, older.len()) + first;
    late.write_all(begin.as_bytes()).await?;
    late.flush().await?;
    assert_held([&mut late], AT_ONCE / 5).await?;

    let answer = site.send_report(&shown, &report("the newer one")?).await?;
    assert_eq!(answer.status, 200, "{answer:?}");
    let newer = site.last_report(&agent).await?;
    assert_eq!(newer["running_kernel"], "the newer one");
    late.write_all(rest.as_bytes()).await?;
    late.flush().await?;
    // The report arrived, so the Agent must not send it again.
    let answer = Answer::read(&said(late).await?)?;
    assert_eq!(answer.status, 200, "{answer:?}");
    assert_eq!(site.last_report(&agent).await?, newer);
    // The same when the whole request with the lower number comes last.
    let (older, newer) = (report("the older one")?, report("the newest one")?);
    for (sent, why) in [(&newer, "the newer one"), (&older, "the older one")] {
        let answer = site.send_report(&shown, sent).await?;
        assert_eq!(answer.status, 200, "{why}: {answer:?}");
        let last = site.last_report(&agent).await?;
        assert_eq!(last["running_kernel"], "the newest one", "{why}");
    }
    let times =
        "SELECT count(*) FROM machines.machines JOIN inventory.inventories ON machine_id = id
        WHERE last_reported_at = reported_at";
    assert_eq!(site.infra.database.number(times).await?, 1);
    // A report from before the numbers has none, and each new one takes its place.
    let without_numbers =
        "UPDATE inventory.inventories SET session_id = NULL, request_number = NULL";
    site.infra.database.change(without_numbers).await?;
    let answer = site
        .send_report(&shown, &report("after an upgrade")?)
        .await?;
    assert_eq!(answer.status, 200, "{answer:?}");
    let last = site.last_report(&agent).await?;
    assert_eq!(last["running_kernel"], "after an upgrade");
    // The control: the same report as a request of its own.
    let older = report("the older one")?;
    let answer = site.send_report(&shown, &older).await?;
    assert_eq!(answer.status, 200, "{answer:?}");
    let last = site.last_report(&agent).await?;
    assert_eq!(last["running_kernel"], "the older one");
    site.stop().await
}

#[tokio::test]
async fn container_an_identity_that_changes_while_its_report_comes_is_refused() -> TestResult {
    let mut site = Site::start("identity_and_report").await?;
    let agent = site.join_only("web-01").await?;
    let report = good(&agent).to_string();
    let (first, rest) = report.split_at(report.len() / 2);
    let mut stream = site.connect(Some(&agent.shown()?)).await?;
    let begin = head("POST", REPORT, report.len()) + first;
    stream.write_all(begin.as_bytes()).await?;
    stream.flush().await?;
    assert_held([&mut stream], AT_ONCE / 5).await?;
    site.infra.database.change(NEXT_GENERATION).await?;
    stream.write_all(rest.as_bytes()).await?;
    stream.flush().await?;
    let answer = Answer::read(&said(stream).await?)?;
    assert_eq!(refusal(&answer), refused(403, "identity_unknown"));
    assert_eq!(site.infra.database.number(REPORTS).await?, 0);
    site.stop().await
}

#[tokio::test]
async fn container_the_page_of_a_machine_gets_its_inventory() -> TestResult {
    let mut site = Site::start("inventory").await?;
    let agent = site.join("web-01").await?;
    let nobody = Uuid::now_v7().to_string();
    for id in [nobody.as_str(), "no-id", "%00", "%FF", "1"] {
        let answer = site.inventory(id).await?;
        assert_eq!(refusal(&answer), refused(404, "not_found"), "{id}");
    }
    let hostile = "<img src=x onerror=alert(1)>";
    let mut report = with(
        &good(&agent),
        "/facts/packages/value/0/name",
        json!(hostile),
    )?;
    report["facts"]["snaps"]["value"] = json!([{"name": "lxd", "version": "5"}]);
    let answer = site
        .send_report(&agent.shown()?, &report.to_string())
        .await?;
    assert_eq!(answer.status, 200, "{answer:?}");
    let seen = site.last_report(&agent).await?;
    assert_eq!(seen["packages"][0]["name"], hostile);
    assert_eq!(
        seen["not_assessed"],
        json!([{"reason": "snap", "count": 1}])
    );
    assert_eq!(seen["agent_version"], "0.1.0");
    // A row that this version cannot read is no failure of the connection.
    site.infra.database.change(UNREADABLE).await?;
    let path = format!("/api/v1/machines/{}/inventory", agent.machine_id);
    let answer = site.browser.get(&path).await?;
    assert_eq!(refusal(&answer), refused(503, "not_ready"));
    let log = site.infra.log()?;
    assert!(log.contains("a saved report is not readable"), "{log}");
    let signed_out = site.infra.browser().get(&path).await?;
    assert_eq!(refusal(&signed_out), refused(401, "signed_out"));
    site.stop().await
}
