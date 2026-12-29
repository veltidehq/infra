//! A revoked Agent: each of its requests ends with a refusal, also one that began before, and nothing of it is saved.

use std::time::Instant;

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

use super::ending::End;
use super::report::good;
use super::saving::wait_for_lock;
use super::session::Shown;
use super::{
    AT_ONCE, Agent, Connection, HOLD, RENEWAL, REPORT, Site, UNKNOWN, WORK, assert_held,
    assert_no_work, head, renewed, said,
};
use crate::history::entries;
use crate::running_infra::Answer;
use crate::signer::{Fields, Signer};
use crate::{ROWS, TestResult, refusal, refused};

const NOW: &str = "SELECT clock_timestamp()::text";
/// In the form of the API, and only when the clock of the database gave it after `$2`.
const REVOKED_SINCE: &str = "SELECT to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
    FROM machines.identities WHERE id = $1 AND revoked_at BETWEEN $2::timestamptz AND clock_timestamp()";
/// The clock of the database was an hour ahead at the revocation, and somebody corrected it since.
const REVOKED_AHEAD: &str = "UPDATE machines.identities SET revoked_at = now() + interval '1 hour'
    WHERE revoked_at IS NOT NULL";
pub fn revoked() -> (u16, String) {
    refused(403, "identity_revoked")
}

impl Site {
    /// Sends the head and the first half of the body, which the Server then waits for. Gives the other half.
    pub async fn begin_slowly<'a>(
        &self,
        shown: &Shown,
        path: &str,
        body: &'a str,
    ) -> TestResult<(Connection, &'a str)> {
        let (first, rest) = body.split_at(body.len() / 2);
        let mut stream = self.connect(Some(shown)).await?;
        let begin = head("POST", path, body.len()) + first;
        stream.write_all(begin.as_bytes()).await?;
        stream.flush().await?;
        assert_held([&mut stream], AT_ONCE / 5).await?;
        Ok((stream, rest))
    }

    /// The Machine of this Agent, as the page gets it.
    pub async fn listed_of(&mut self, agent: &Agent) -> TestResult<Value> {
        let list = self.browser.get("/api/v1/machines").await?.json()?;
        let mut machines = list["machines"].as_array().into_iter().flatten();
        let id = agent.machine_id.to_string();
        let found = machines.find(|one| one["id"] == *id);
        Ok(found.ok_or("the Machine is not in the list")?.clone())
    }
}

#[tokio::test]
async fn container_a_revoked_agent_is_refused_at_each_address() -> TestResult {
    let mut site = Site::start("revoked").await?;
    let agent = site.join("web-01").await?;
    // Both have the same proof, and one has the same name too.
    let others = [site.join("web-01").await?, site.join("web-02").await?];
    let own = Signer::of(&site.infra).await?;
    site.end(End::Revoke, &agent).await?;

    let machine = agent.machine_id.to_string();
    let expired = agent.shown_with(&own, &Fields::of_an_expired_agent(agent.identity, 1)?)?;
    let report = good(&agent).to_string();
    let rows = site.infra.database.text(ROWS).await?;
    for (name, shown) in [("valid", &agent.shown()?), ("expired", &expired)] {
        for path in [WORK, RENEWAL, REPORT, UNKNOWN] {
            let before = site.infra.log()?;
            let body = if path == REPORT {
                report.clone()
            } else {
                shown.body()
            };
            let begin = Instant::now();
            let answer = site.ask(Some(shown), ["POST", path], &body).await?;
            assert_eq!(refusal(&answer), revoked(), "{name}: {path}");
            let time = begin.elapsed();
            assert!(time < AT_ONCE, "{name}: {path} waited for {time:?}");
            // The refusal has no entry in the History, so only this line says which Machine still tries.
            let log = site.infra.log()?;
            let new = log.strip_prefix(&before).ok_or("a new log")?;
            assert_eq!(new.lines().count(), 1, "{name}: {path}: {new}");
            assert!(new.contains(&machine), "{name}: {path}: {new}");
        }
        for path in [WORK, RENEWAL, REPORT] {
            let answer = site.ask_without_body(shown, path).await?;
            assert_eq!(refusal(&answer), revoked(), "{name}: {path}, no body");
        }
    }
    // Only the true certificate learns that somebody revoked it.
    let [same_name, _] = &others;
    for (name, shown) in [
        (
            "the next generation",
            agent.shown_with(&own, &Fields::of_an_agent(agent.identity, 2)?)?,
        ),
        (
            "the generation before",
            agent.shown_with(&own, &Fields::of_an_agent(agent.identity, 0)?)?,
        ),
        (
            "the key of another Agent",
            same_name.shown_with(&own, &Fields::of_an_agent(agent.identity, 1)?)?,
        ),
    ] {
        for path in [WORK, RENEWAL, REPORT] {
            let expected = refused(403, "identity_unknown");
            let refusal = site.refusal(&shown, path).await?;
            assert_eq!(refusal, expected, "{name}: {path}");
        }
    }
    let is_same = site.infra.database.text(ROWS).await? == rows;
    assert!(is_same, "a refusal changed a row");

    for other in &others {
        let shown = other.shown()?;
        let answer = site
            .ask(Some(&shown), ["POST", RENEWAL], &shown.body())
            .await?;
        renewed(&answer)?;
        let report = good(other).to_string();
        let answer = site.ask(Some(&shown), ["POST", REPORT], &report).await?;
        assert_eq!((answer.status, answer.json()?), (200, json!({})));
    }

    // Nothing sets it back: not a new join of the same Machine, and not a new start of the Server.
    let again = site.join("web-01").await?;
    assert_ne!(again.machine_id, agent.machine_id);
    site.infra.stop_program()?;
    site.infra.start_again().await?;
    let mut held = site.begin_work(&again.shown()?).await?;
    assert_held([&mut held], AT_ONCE / 5).await?;
    drop(held);
    for path in [WORK, RENEWAL] {
        let refusal = site.refusal(&agent.shown()?, path).await?;
        assert_eq!(refusal, revoked(), "{path} after a new start");
    }
    site.infra.database.change(REVOKED_AHEAD).await?;
    for path in [WORK, RENEWAL, REPORT] {
        let refusal = site.refusal(&agent.shown()?, path).await?;
        assert_eq!(
            refusal,
            revoked(),
            "{path} with an end that is still to come"
        );
    }
    site.stop().await
}

#[tokio::test]
async fn container_a_request_that_waits_for_work_ends_with_the_refusal() -> TestResult {
    let mut site = Site::start("revoked_and_waiting").await?;
    let agent = site.join("web-01").await?;
    let other = site.join("web-02").await?;
    let sent = Instant::now();
    let mut waiting = site.begin_work(&agent.shown()?).await?;
    let mut of_the_other = site.begin_work(&other.shown()?).await?;
    assert_held([&mut waiting, &mut of_the_other], AT_ONCE / 5).await?;
    site.end(End::Revoke, &agent).await?;
    let answer = Answer::read(&said(waiting).await?)?;
    assert_eq!(refusal(&answer), revoked());
    let time = sent.elapsed();
    let is_after_the_wait = (HOLD..HOLD + AT_ONCE).contains(&time);
    assert!(is_after_the_wait, "the refusal came after {time:?}");
    assert_no_work(&Answer::read(&said(of_the_other).await?)?, false)?;
    site.stop().await
}

#[tokio::test]
async fn container_a_request_with_a_slow_body_gets_nothing_after_the_revocation() -> TestResult {
    let mut site = Site::start("revoked_and_slow").await?;
    let own = Signer::of(&site.infra).await?;
    let small: fn(&Agent) -> String = |agent| agent.session.body();
    let report: fn(&Agent) -> String = |agent| good(agent).to_string();
    let unreadable: fn(&Agent) -> String = |_| "{}".to_owned();
    let cases = [
        ("a report is due", WORK, small, false, true),
        ("no work", WORK, small, false, false),
        ("a renewal", RENEWAL, small, false, false),
        ("a renewal after the end", RENEWAL, small, true, false),
        ("the first report", REPORT, report, false, true),
        ("another report", REPORT, report, false, false),
        // Without the revocation, the answer to each of these bodies is 400.
        ("no good report", REPORT, small, false, false),
        ("no good request for work", WORK, unreadable, false, false),
        ("no good renewal", RENEWAL, unreadable, false, false),
    ];
    for (name, path, body_of, is_expired, is_report_due) in cases {
        let agent = if is_report_due {
            site.join_only("web-01").await?
        } else {
            site.join("web-01").await?
        };
        let shown = if is_expired {
            agent.shown_with(&own, &Fields::of_an_expired_agent(agent.identity, 1)?)?
        } else {
            agent.shown()?
        };
        let whole = body_of(&agent);
        let (mut stream, rest) = site.begin_slowly(&shown, path, &whole).await?;
        site.end(End::Revoke, &agent).await?;
        let rows = site.infra.database.text(ROWS).await?;
        let begin = Instant::now();
        stream.write_all(rest.as_bytes()).await?;
        stream.flush().await?;
        let answer = Answer::read(&said(stream).await?)?;
        // NOTE: not the answer itself, because a certificate can be in it.
        let status = answer.status;
        assert_eq!(status, 403, "{name}");
        assert_eq!(refusal(&answer), revoked(), "{name}");
        assert!(begin.elapsed() < AT_ONCE, "{name}: {:?}", begin.elapsed());
        let is_same = site.infra.database.text(ROWS).await? == rows;
        assert!(is_same, "{name}: a row changed");
    }
    site.stop().await
}

/// The revocation comes while the Server looks whether a report is due, so after the body and before the answer.
#[tokio::test]
async fn container_no_work_after_a_revocation_during_the_last_question() -> TestResult {
    let mut site = Site::start("revoked_and_asking").await?;
    let agent = site.join_only("web-01").await?;
    let mut lock = site.infra.database.pool.begin().await?;
    sqlx::raw_sql("LOCK TABLE inventory.inventories IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await?;
    let stream = site.begin_work(&agent.shown()?).await?;
    wait_for_lock(&site.infra).await?;
    site.end(End::Revoke, &agent).await?;
    lock.rollback().await?;
    let answer = Answer::read(&said(stream).await?)?;
    assert_eq!(refusal(&answer), revoked());
    site.stop().await
}

#[tokio::test]
async fn container_a_revoked_machine_does_not_report_and_keeps_its_facts() -> TestResult {
    let mut site = Site::start("revoked_machine").await?;
    let agent = site.join("web-01").await?;
    let new = site.join_only("web-02").await?;
    let other = site.join("web-03").await?;
    let before = site.listed_of(&agent).await?;
    assert_eq!(before["revoked_at"], Value::Null);
    assert_eq!(
        before.as_object().map(|one| one.contains_key("revoked_at")),
        Some(true)
    );
    assert_eq!(before["is_reporting"], true);
    let mut written = entries(&site.infra).await?;

    for agent in [&agent, &new] {
        let since = site.infra.database.text(NOW).await?;
        let before = site.listed_of(agent).await?;
        site.end(End::Revoke, agent).await?;
        let mut after = site.listed_of(agent).await?;
        let expected: String = sqlx::query_scalar(REVOKED_SINCE)
            .bind(agent.identity)
            .bind(&since)
            .fetch_one(&site.infra.database.pool)
            .await?;
        assert_eq!(after["revoked_at"], expected);
        assert_eq!(after["is_reporting"], false);
        // Nothing else of the row changes. Only the age goes on.
        for field in ["revoked_at", "is_reporting", "seconds_since_report"] {
            after[field] = before[field].clone();
        }
        assert_eq!(after, before);
        written.push(super::ending::REVOKED.to_owned());
        assert_eq!(entries(&site.infra).await?, written);
    }
    let path = format!("/api/v1/machines/{}/inventory", agent.machine_id);
    let page = site.browser.get(&path).await?;
    assert_eq!(page.status, 200, "{page:?}");
    assert_eq!(page.json()?["report"]["running_kernel"], "6.8.0-90-generic");
    let other = site.listed_of(&other).await?;
    let state = (&other["revoked_at"], &other["is_reporting"]);
    assert_eq!(state, (&Value::Null, &json!(true)), "another Machine");
    site.stop().await
}
