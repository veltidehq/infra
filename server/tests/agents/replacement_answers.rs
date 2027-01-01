//! The two answers about a Machine that somebody installed again: Yes continues the old record with the new Agent, and No keeps both.

use serde_json::{Value, json};
use uuid::Uuid;

use super::ending::{End, JOINED, REVOKED};
use super::replacement::hardware;
use super::report::{good, with};
use super::revocation::revoked;
use super::session::Session;
use super::sessions::CONFLICT;
use super::{Agent, RENEWAL, REPORT, SESSION, Site, WORK, said};
use crate::history::entries;
use crate::running_infra::{Answer, Browser};
use crate::{ROWS, TestResult, refusal, refused};

pub const CONTINUED: &str = "record_continued local_account done";
pub const DECLINED: &str = "replacement_declined local_account done";
const NEW_KERNEL: &str = "6.14.0-37-generic";
pub const NEW_VERSION: &str = "0.2.0";
const OLD_KERNEL: &str = "6.8.0-90-generic";
const LAST_REPORT: &str = "SELECT reported_at::text || facts::text || agent_version
    FROM inventory.inventories WHERE machine_id = $1";
/// For a test in which all Machines have the same hardware.
const HARDWARE: &str = "SELECT DISTINCT hardware_id::text FROM machines.machines";
/// The end of this identity as a text, which is empty for one without an end.
const END_OF: &str = "SELECT coalesce(revoked_at::text, '') FROM machines.identities WHERE id = $1";
const JOINED_LONG_AGO: &str =
    "UPDATE machines.machines SET joined_at = joined_at - interval '30 days' WHERE id = $1";

/// What a person answers on the page of the new Machine.
#[derive(Clone, Copy, Debug)]
pub enum Decision {
    /// Yes, continue the record of this Machine.
    Yes(Uuid),
    No,
}

/// What the page sends for this answer. `own` is the address of Infra.
pub async fn decide(
    browser: &mut Browser,
    own: &str,
    new: &str,
    decision: Decision,
) -> TestResult<Answer> {
    let path = format!("/api/v1/machines/{new}/replacement");
    match decision {
        Decision::Yes(old) => {
            let body = json!({"machine_id": old.to_string()}).to_string();
            browser.send_json("POST", &path, &body).await
        }
        Decision::No => browser.send("DELETE", &path, &[own]).await,
    }
}

impl Site {
    pub async fn decide(&mut self, new: &str, decision: Decision) -> TestResult<Answer> {
        let own = self.infra.url.clone();
        decide(&mut self.browser, &own, new, decision).await
    }

    pub async fn answer(&mut self, new: &Agent, decision: Decision) -> TestResult {
        let answer = self.decide(&new.machine_id.to_string(), decision).await?;
        let said = (answer.status, answer.body.as_str());
        assert_eq!(said, (204, ""), "{decision:?}");
        Ok(())
    }

    pub async fn continue_record(&mut self, new: &Agent, old: &Agent) -> TestResult {
        self.answer(new, Decision::Yes(old.machine_id)).await
    }

    /// A report whose facts no other Agent of these tests sends.
    pub async fn send_new_facts(&self, agent: &Agent) -> TestResult<Answer> {
        let report = new_facts(agent)?;
        let shown = agent.shown()?;
        self.ask(Some(&shown), ["POST", REPORT], &report).await
    }

    async fn saved_report(&self, machine: Uuid) -> TestResult<Option<String>> {
        let report = sqlx::query_scalar(LAST_REPORT).bind(machine);
        Ok(report.fetch_optional(&self.infra.database.pool).await?)
    }
}

/// The report of the new installation, with another kernel and another version of the Agent.
pub fn new_facts(agent: &Agent) -> TestResult<String> {
    let kernel = json!(NEW_KERNEL);
    let report = with(&good(agent), "/facts/running_kernel", kernel)?;
    Ok(with(&report, "/agent_version", json!(NEW_VERSION))?.to_string())
}

#[tokio::test]
async fn container_yes_continues_the_record_of_the_old_machine() -> TestResult {
    let mut site = Site::start("yes").await?;
    let hardware = hardware();
    let old = site.join_on("web-09", Some(&hardware)).await?;
    let other = site.join("web-09").await?;
    let new = site.join_on("web-10", Some(&hardware)).await?;
    assert_eq!(site.send_new_facts(&new).await?.status, 200);
    let [old_before, other_before, new_before] = [
        site.listed_of(&old).await?,
        site.listed_of(&other).await?,
        site.listed_of(&new).await?,
    ];
    let report = site.saved_report(new.machine_id).await?;
    let mut written = entries(&site.infra).await?;

    site.continue_record(&new, &old).await?;
    // The record keeps its ID and the date of its join, and it has the name and the last report of the new Machine.
    assert_eq!(site.listed_ids().await?, [old.machine_id, other.machine_id]);
    let after = site.listed_of(&old).await?;
    let expected = [
        ("id", &old_before["id"]),
        ("joined_at", &old_before["joined_at"]),
        ("name", &json!("web-10")),
        ("last_reported_at", &new_before["last_reported_at"]),
        ("is_reporting", &json!(true)),
        ("revoked_at", &Value::Null),
        ("conflict_since", &Value::Null),
        ("possible_replacement_of", &Value::Null),
    ];
    for (field, value) in expected {
        assert_eq!(after.get(field), Some(value), "{field}");
    }
    assert_eq!(site.saved_report(old.machine_id).await?, report);
    let seen = site.last_report(&old).await?;
    assert_eq!(seen["running_kernel"], NEW_KERNEL);
    let page = site.inventory_of(&new).await?;
    assert_eq!(refusal(&page), refused(404, "not_found"), "the extra one");
    assert_eq!(site.reports_of(&new).await?, 0);
    // One entry, and all that was there before.
    written.push(CONTINUED.to_owned());
    assert_eq!(entries(&site.infra).await?, written);
    assert_eq!(site.entries_of(&old).await?, [JOINED, CONTINUED]);
    assert_eq!(site.entries_of(&new).await?, [JOINED]);

    // The Agent on the Machine goes on in its session, and its reports still name the ID of its join.
    site.assert_works(&new, "after Yes").await?;
    assert_eq!(site.reports_of(&old).await?, 1);
    assert_eq!(site.reports_of(&new).await?, 0);
    let seen = site.last_report(&old).await?;
    assert_eq!(seen["running_kernel"], OLD_KERNEL, "the next report");
    for machine in [old.machine_id, other.machine_id] {
        let named = json!(machine.to_string());
        let wrong = with(&good(&new), "/machine_id", named)?.to_string();
        let answer = site
            .ask(Some(&new.shown()?), ["POST", REPORT], &wrong)
            .await?;
        assert_eq!(refusal(&answer), refused(403, "other_machine"));
    }

    site.assert_all_refused(&old, &revoked(), "after Yes")
        .await?;
    for path in [SESSION, WORK, RENEWAL, REPORT] {
        let answer = site.ask_without_body(&old.shown()?, path).await?;
        assert_eq!(refusal(&answer), revoked(), "{path}, no body");
    }
    // The Machine with the same name has nothing to do with it.
    let mut other_after = site.listed_of(&other).await?;
    other_after["seconds_since_report"] = other_before["seconds_since_report"].clone();
    assert_eq!(other_after, other_before);
    site.assert_works(&other, "beside a Yes").await?;

    site.infra.stop_program()?;
    site.infra.start_again().await?;
    site.assert_works(&new, "after a new start").await?;
    site.assert_all_refused(&old, &revoked(), "after a new start")
        .await?;
    // The person can revoke the Agent of the record, and that is the new one.
    site.end(End::Revoke, &old).await?;
    site.assert_all_refused(&new, &revoked(), "after Revoke")
        .await?;
    site.stop().await
}

/// The usual order: a person revokes the lost Machine first and installs it later.
#[tokio::test]
async fn container_yes_opens_a_revoked_record_again() -> TestResult {
    let mut site = Site::start("yes_after_revoke").await?;
    let hardware = hardware();
    let old = site.join_on("web-09", Some(&hardware)).await?;
    site.end(End::Revoke, &old).await?;
    let end = sqlx::query_scalar(END_OF).bind(old.identity);
    let end: String = end.fetch_one(&site.infra.database.pool).await?;
    let new = site.join_on("web-09", Some(&hardware)).await?;
    site.continue_record(&new, &old).await?;
    let listed = site.listed_of(&old).await?;
    let state = (&listed["revoked_at"], &listed["is_reporting"]);
    assert_eq!(state, (&Value::Null, &json!(true)));
    let kept = sqlx::query_scalar(END_OF).bind(old.identity);
    let kept: String = kept.fetch_one(&site.infra.database.pool).await?;
    assert_eq!(kept, end, "the date of the revocation");
    site.assert_all_refused(&old, &revoked(), "after Yes")
        .await?;
    site.assert_works(&new, "after Yes").await?;
    let expected = [JOINED, REVOKED, CONTINUED];
    assert_eq!(site.entries_of(&old).await?, expected);
    site.stop().await
}

#[tokio::test]
async fn container_yes_before_the_first_report_takes_the_old_facts_away() -> TestResult {
    let mut site = Site::start("yes_without_report").await?;
    let hardware = hardware();
    let old = site.join_on("web-09", Some(&hardware)).await?;
    let long_ago = sqlx::query(JOINED_LONG_AGO).bind(old.machine_id);
    long_ago.execute(&site.infra.database.pool).await?;
    let new = site.join_only_on("web-09", Some(&hardware)).await?;
    site.continue_record(&new, &old).await?;
    assert_eq!(site.last_report(&old).await?, Value::Null);
    let listed = site.listed_of(&old).await?;
    for field in ["last_reported_at", "seconds_since_report"] {
        assert_eq!(listed[field], Value::Null, "{field}");
    }
    assert_eq!(listed["is_reporting"], false);
    // The next request for work gives the report, and nobody has to do something on the Machine.
    let shown = new.shown()?;
    let work = Answer::read(&said(site.begin_work(&shown).await?).await?)?;
    assert_eq!(work.json()?["operation"], "report");
    assert_eq!(site.send_new_facts(&new).await?.status, 200);
    let seen = site.last_report(&old).await?;
    assert_eq!(seen["running_kernel"], NEW_KERNEL);
    let listed = site.listed_of(&old).await?;
    assert_eq!(listed["is_reporting"], true);
    site.stop().await
}

#[tokio::test]
async fn container_yes_ends_a_conflict_and_its_shared_key() -> TestResult {
    let mut site = Site::start("yes_in_conflict").await?;
    let hardware = hardware();
    let old = site.join_on("web-09", Some(&hardware)).await?;
    let copy = Session::new();
    site.make_conflict(&old).await?;
    let listed = site.listed_of(&old).await?;
    assert!(listed["conflict_since"].is_string(), "{listed}");
    // The correct Machine joins again.
    let new = site.join_on("web-09", Some(&hardware)).await?;
    assert_eq!(site.question(&new).await?, Some(old.machine_id));
    site.continue_record(&new, &old).await?;
    let listed = site.listed_of(&old).await?;
    for field in ["conflict_since", "revoked_at"] {
        assert_eq!(listed.get(field), Some(&Value::Null), "{field}");
    }
    // The copy still has the old key.
    site.assert_all_refused(&old, &revoked(), "after Yes")
        .await?;
    for path in [SESSION, WORK, RENEWAL, REPORT] {
        let outcome = site.outcome(&old, &copy, path).await?;
        assert_eq!(outcome, revoked(), "{path} of the copy");
    }
    site.assert_works(&new, "after a conflict").await?;
    let expected = [JOINED, CONFLICT, CONTINUED];
    assert_eq!(site.entries_of(&old).await?, expected);
    // A copy of the new installation too: this conflict is the one of the record, and not of the extra Machine.
    site.make_conflict(&new).await?;
    let listed = site.listed_of(&old).await?;
    assert!(listed["conflict_since"].is_string(), "{listed}");
    let expected = [JOINED, CONFLICT, CONTINUED, CONFLICT];
    assert_eq!(site.entries_of(&old).await?, expected);
    assert_eq!(site.entries_of(&new).await?, [JOINED]);
    site.stop().await
}

#[tokio::test]
async fn container_no_keeps_both_machines_and_infra_does_not_ask_again() -> TestResult {
    let mut site = Site::start("no").await?;
    let (old, new) = site.reinstalled("web-09").await?;
    let [old_before, mut new_before] = [site.listed_of(&old).await?, site.listed_of(&new).await?];
    let reports = [
        site.saved_report(old.machine_id).await?,
        site.saved_report(new.machine_id).await?,
    ];
    site.answer(&new, Decision::No).await?;
    let [mut old_after, mut new_after] = [site.listed_of(&old).await?, site.listed_of(&new).await?];
    new_before["possible_replacement_of"] = Value::Null;
    for (after, before) in [(&mut old_after, &old_before), (&mut new_after, &new_before)] {
        after["seconds_since_report"] = before["seconds_since_report"].clone();
        assert_eq!(after, before);
    }
    let kept = [
        site.saved_report(old.machine_id).await?,
        site.saved_report(new.machine_id).await?,
    ];
    assert_eq!(kept, reports);
    assert_eq!(site.entries_of(&new).await?, [JOINED, DECLINED]);
    assert_eq!(site.entries_of(&old).await?, [JOINED]);

    // Not after another report, not after a new start of an Agent, and not after a new start of Infra.
    for agent in [&old, &new] {
        site.assert_works(agent, "after No").await?;
        site.newer_session(agent).await?;
    }
    site.infra.stop_program()?;
    site.infra.start_again().await?;
    for agent in [&old, &new] {
        assert_eq!(site.question(agent).await?, None);
    }
    // The answer was only about these two. The next installation asks about the newest one.
    let hardware = site.infra.database.text(HARDWARE).await?;
    let next = site.join_on("web-09", Some(&hardware)).await?;
    assert_eq!(site.question(&next).await?, Some(new.machine_id));
    site.stop().await
}

#[tokio::test]
async fn container_the_same_answer_again_changes_nothing() -> TestResult {
    let mut site = Site::start("same_answer").await?;
    for is_yes in [true, false] {
        let (old, new) = site.reinstalled("web-09").await?;
        let decision = if is_yes {
            Decision::Yes(old.machine_id)
        } else {
            Decision::No
        };
        site.answer(&new, decision).await?;
        // A Yes also moves the report, and Infra evaluates it again.
        site.wait_for_evaluations().await?;
        let rows = site.infra.database.text(ROWS).await?;
        site.answer(&new, decision).await?;
        let is_same = site.infra.database.text(ROWS).await? == rows;
        assert!(is_same, "a row changed after the second {decision:?}");
        site.assert_works(&new, "after the second answer").await?;
    }
    site.stop().await
}

/// Somebody installs a Machine two times before a person answers.
#[tokio::test]
async fn container_two_new_installations_continue_one_record() -> TestResult {
    let mut site = Site::start("two_installations").await?;
    let (first, second) = site.reinstalled("web-09").await?;
    // Its question is not there during the conflict, and comes back with the third Agent.
    site.make_conflict(&second).await?;
    let hardware = site.infra.database.text(HARDWARE).await?;
    let third = site.join_on("web-09", Some(&hardware)).await?;
    assert_eq!(site.question(&third).await?, Some(second.machine_id));
    assert_eq!(site.send_new_facts(&third).await?.status, 200);

    site.continue_record(&third, &second).await?;
    // The question about the first one stays open, and now it is about the newest Agent.
    assert_eq!(site.question(&second).await?, Some(first.machine_id));
    site.assert_all_refused(&second, &revoked(), "after the first Yes")
        .await?;
    // An answer that got lost comes again each time.
    for _ in 0..2 {
        site.continue_record(&second, &first).await?;
        assert_eq!(site.listed_ids().await?, [first.machine_id]);
        let seen = site.last_report(&first).await?;
        assert_eq!(seen["running_kernel"], NEW_KERNEL);
    }
    for agent in [&first, &second] {
        site.assert_all_refused(agent, &revoked(), "after both")
            .await?;
    }
    site.assert_works(&third, "after both").await?;
    assert_eq!(site.reports_of(&first).await?, 1);
    assert_eq!(site.entries_of(&first).await?, [JOINED, CONTINUED]);
    let expected = [JOINED, CONFLICT, CONTINUED];
    assert_eq!(site.entries_of(&second).await?, expected);
    assert_eq!(site.entries_of(&third).await?, [JOINED]);
    site.stop().await
}

/// The same two installations, and the person answers about the older one first.
#[tokio::test]
async fn container_a_question_about_the_extra_record_goes_on_with_the_old_one() -> TestResult {
    let mut site = Site::start("older_answer_first").await?;
    let (first, second) = site.reinstalled("web-09").await?;
    let hardware = site.infra.database.text(HARDWARE).await?;
    let third = site.join_on("web-09", Some(&hardware)).await?;
    assert_eq!(site.question(&third).await?, Some(second.machine_id));

    site.continue_record(&second, &first).await?;
    // The second Machine is the first one now, so the question about it is about that one.
    assert_eq!(site.question(&third).await?, Some(first.machine_id));
    assert_eq!(site.question(&first).await?, None);
    site.assert_works(&third, "after the first Yes").await?;
    site.continue_record(&third, &first).await?;
    assert_eq!(site.listed_ids().await?, [first.machine_id]);
    for agent in [&first, &second] {
        site.assert_all_refused(agent, &revoked(), "after both")
            .await?;
    }
    site.assert_works(&third, "after both").await?;
    let expected = [JOINED, CONTINUED, CONTINUED];
    assert_eq!(site.entries_of(&first).await?, expected);
    site.stop().await
}

/// Two new installations with other names ask about the same old Machine.
#[tokio::test]
async fn container_yes_is_no_answer_to_another_question_about_the_same_machine() -> TestResult {
    let mut site = Site::start("two_questions").await?;
    let hardware = hardware();
    let same = Some(hardware.as_str());
    let old = site.join_on("web-09", same).await?;
    let first = site.join_on("db-01", same).await?;
    let second = site.join_on("web-09", same).await?;
    for new in [&first, &second] {
        assert_eq!(site.question(new).await?, Some(old.machine_id));
    }
    site.continue_record(&first, &old).await?;
    assert_eq!(site.question(&second).await?, Some(old.machine_id));
    site.continue_record(&second, &old).await?;
    assert_eq!(site.listed_ids().await?, [old.machine_id]);
    site.assert_works(&second, "after both").await?;
    site.stop().await
}
