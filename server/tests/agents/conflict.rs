//! Two Agents with one identity: the Machine says so, nothing gets through for either of them, and the History has one entry.

use std::time::Instant;

use serde_json::{Value, json};

use super::ending::{End, JOINED, REMOVED, REVOKED};
use super::session::{Session, conflict, done};
use super::sessions::CONFLICT;
use super::{
    AT_ONCE, Agent, RENEWAL, REPORT, ROWS_WITHOUT_SESSIONS, SESSION, Site, WORK, assert_held,
};
use crate::history::entries;
use crate::history::saved_together::{COMMIT_FAILS, ENTRY_FAILS, ENTRY_IS_LOST, LOSS, REFUSAL};
use crate::machines::{delay, remove_delay};
use crate::signer::{Fields, Signer};
use crate::{ROWS, TestResult, refusal, refused};

const PATHS: [&str; 4] = [SESSION, WORK, RENEWAL, REPORT];
const REPORTED_3_H_AGO: &str = "UPDATE machines.machines
    SET last_reported_at = now() - interval '181 minutes' WHERE id = $1";
/// The only line with the time at which the second Agent came.
const FOUND: &str = "Infra found two Agents that use one identity";
const NOW: &str = "SELECT clock_timestamp()::text";
/// In the form of the API, and only when the clock of the database gave it after `$2`.
const FOUND_SINCE: &str = "SELECT to_char(conflict_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
    FROM machines.identities WHERE id = $1 AND conflict_at BETWEEN $2::timestamptz AND clock_timestamp()";

impl Site {
    /// Each request of both Agents: the one in its first session, and the other one in a session of its own.
    pub async fn assert_all_refused(
        &self,
        agent: &Agent,
        expected: &(u16, String),
        when: &str,
    ) -> TestResult {
        for session in [&agent.session, &Session::new()] {
            for path in PATHS {
                let begin = Instant::now();
                let outcome = self.outcome(agent, session, path).await?;
                assert_eq!(outcome, *expected, "{path} {when}");
                assert!(begin.elapsed() < AT_ONCE, "{path} {when}: it waited");
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn container_nothing_gets_through_a_conflict_and_the_machine_says_so() -> TestResult {
    let mut site = Site::start("conflict").await?;
    let agent = site.join("web-01").await?;
    // Both have the same proof, and one has the same name too.
    let others = [site.join("web-01").await?, site.join("web-02").await?];
    let own = Signer::of(&site.infra).await?;
    let before = site.listed_of(&agent).await?;
    assert_eq!(before.get("conflict_since"), Some(&Value::Null));
    assert_eq!(before["is_reporting"], true);
    let mut written = entries(&site.infra).await?;
    let since = site.infra.database.text(NOW).await?;

    site.make_conflict(&agent).await?;
    let (log, id) = (site.infra.log()?, agent.machine_id.to_string());
    let says = |line: &&str| line.contains(&id) && line.contains(FOUND);
    assert_eq!(log.lines().filter(says).count(), 1, "{log}");
    let mut after = site.listed_of(&agent).await?;
    let expected: String = sqlx::query_scalar(FOUND_SINCE)
        .bind(agent.identity)
        .bind(&since)
        .fetch_one(&site.infra.database.pool)
        .await?;
    assert_eq!(after["conflict_since"], expected);
    let found = after.clone();
    // Nothing else of the row changes. Only the age goes on.
    for field in ["conflict_since", "seconds_since_report"] {
        after[field] = before[field].clone();
    }
    assert_eq!(after, before);
    written.push(CONFLICT.to_owned());
    assert_eq!(entries(&site.infra).await?, written);
    assert_eq!(site.entries_of(&agent).await?, [JOINED, CONFLICT]);

    let rows = site.infra.database.text(ROWS_WITHOUT_SESSIONS).await?;
    let refused_now = conflict();
    site.assert_all_refused(&agent, &refused_now, "after it")
        .await?;
    // Only the first one has an entry in the History, so these lines say which Machine still tries.
    for path in PATHS {
        let words = "Infra refused an Agent whose identity two Agents use";
        let outcome = site.logged_outcome(&agent, &agent.session, path, words);
        assert_eq!(outcome.await?, refused_now, "{path}");
    }
    let expired = Fields::of_an_expired_agent(agent.identity, 1)?;
    let expired = agent.shown_with(&own, &expired)?;
    for shown in [&agent.shown()?, &expired] {
        assert_eq!(site.refusal(shown, RENEWAL).await?, refused_now);
        for path in PATHS {
            let answer = site.ask_without_body(shown, path).await?;
            assert_eq!(refusal(&answer), refused_now, "{path}, no body");
        }
    }
    // Only the true certificate learns it.
    let next = agent.shown_with(&own, &Fields::of_an_agent(agent.identity, 2)?)?;
    let unknown = refused(403, "identity_unknown");
    assert_eq!(site.refusal(&next, WORK).await?, unknown);
    let is_same = site.infra.database.text(ROWS_WITHOUT_SESSIONS).await? == rows;
    assert!(
        is_same,
        "a refusal changed a row, or there is a second entry"
    );
    // The page keeps the last facts.
    let report = site.last_report(&agent).await?;
    assert_eq!(report["running_kernel"], "6.8.0-90-generic");

    // Its facts grow old as the ones of each other Machine, and the page says so.
    let three_hours = sqlx::query(REPORTED_3_H_AGO).bind(agent.machine_id);
    three_hours.execute(&site.infra.database.pool).await?;
    let old = site.listed_of(&agent).await?;
    assert_eq!(old["is_reporting"], false, "after 3 h");
    assert_eq!(old["conflict_since"], found["conflict_since"]);

    // Nothing sets it back: not a new start of the Server, and not a new join of the same Machine.
    site.infra.stop_program()?;
    site.infra.start_again().await?;
    let again = site.join("web-01").await?;
    site.assert_all_refused(&agent, &refused_now, "after a new start")
        .await?;
    let listed = site.listed_of(&agent).await?;
    assert_eq!(listed["conflict_since"], found["conflict_since"]);
    for other in others.iter().chain([&again]) {
        for path in [SESSION, RENEWAL, REPORT] {
            let outcome = site.outcome(other, &other.session, path).await?;
            assert_eq!(outcome, done(), "{path} of another Agent");
        }
        let mut held = site.begin_work(&other.shown()?).await?;
        assert_held([&mut held], AT_ONCE / 5).await?;
        let listed = site.listed_of(other).await?;
        assert_eq!(listed["conflict_since"], Value::Null, "another Machine");
    }
    assert_eq!(site.entries_of(&agent).await?, [JOINED, CONFLICT]);
    site.stop().await
}

#[tokio::test]
async fn container_the_end_of_an_agent_wins_over_its_conflict() -> TestResult {
    let mut site = Site::start("conflict_and_end").await?;
    let revoked = refused(403, "identity_revoked");
    let agent = site.join("web-01").await?;
    site.make_conflict(&agent).await?;
    site.end(End::Revoke, &agent).await?;
    site.assert_all_refused(&agent, &revoked, "after Revoke")
        .await?;
    let listed = site.listed_of(&agent).await?;
    assert_eq!(listed["conflict_since"], Value::Null);
    assert!(listed["revoked_at"].is_string(), "{listed}");
    let mut expected = vec![JOINED, CONFLICT, REVOKED];
    assert_eq!(site.entries_of(&agent).await?, expected);
    site.end(End::Remove, &agent).await?;
    expected.push(REMOVED);
    assert_eq!(site.entries_of(&agent).await?, expected);

    // Also without Revoke before it.
    let other = site.join("web-02").await?;
    site.make_conflict(&other).await?;
    site.end(End::Remove, &other).await?;
    site.assert_all_refused(&other, &revoked, "after Remove")
        .await?;
    let expected = [JOINED, CONFLICT, REMOVED];
    assert_eq!(site.entries_of(&other).await?, expected);
    let list = site.browser.get("/api/v1/machines").await?;
    assert_eq!(list.json()?, json!({"machines": []}));
    site.stop().await
}

#[tokio::test]
async fn container_a_conflict_and_its_entry_are_saved_together() -> TestResult {
    let mut site = Site::start("conflict_and_entry").await?;
    let agent = site.join("web-01").await?;
    let pool = site.infra.database.pool.clone();
    for function in [REFUSAL, LOSS] {
        sqlx::raw_sql(function).execute(&pool).await?;
    }
    let number = agent.session.next_number();
    let session = &agent.session;
    let first = site.outcome_of(&agent, session, RENEWAL, number).await?;
    assert_eq!(first, done());
    let rows = site.infra.database.text(ROWS).await?;
    for planted in [ENTRY_FAILS, ENTRY_IS_LOST, COMMIT_FAILS] {
        let name = planted.name;
        sqlx::raw_sql(planted.plant).execute(&pool).await?;
        let failed = site.outcome_of(&agent, session, RENEWAL, number).await?;
        assert_eq!(failed, refused(503, "not_ready"), "{name}");
        let is_same = site.infra.database.text(ROWS).await? == rows;
        assert!(is_same, "{name}: a row changed");
        sqlx::raw_sql(planted.remove).execute(&pool).await?;
    }
    assert_eq!(site.entries_of(&agent).await?, [JOINED]);
    // The next request finds it.
    let next = site.outcome_of(&agent, session, RENEWAL, number).await?;
    assert_eq!(next, conflict());
    assert_eq!(site.entries_of(&agent).await?, [JOINED, CONFLICT]);
    site.stop().await
}

/// Each write waits, so both requests are at the Server before one of them is done.
#[tokio::test]
async fn container_two_requests_with_one_number_at_the_same_moment_are_one_conflict() -> TestResult
{
    let mut site = Site::start("same_moment").await?;
    let agent = site.join("web-01").await?;
    let number = agent.session.next_number();
    delay(&site.infra, "UPDATE ON machines.agent_sessions", 0.5).await?;
    let ask = || site.outcome_of(&agent, &agent.session, RENEWAL, number);
    let (first, second) = tokio::join!(ask(), ask());
    let mut outcomes = [first?, second?];
    outcomes.sort();
    assert_eq!(outcomes, [done(), conflict()]);
    remove_delay(&site.infra).await?;
    assert_eq!(site.entries_of(&agent).await?, [JOINED, CONFLICT]);

    // Two late requests of an older session find the same conflict, and only the first one writes its entry.
    let agent = site.join("web-02").await?;
    site.newer_session(&agent).await?;
    site.set_replaced(&agent.session, 61).await?;
    delay(
        &site.infra,
        "UPDATE OF conflict_at ON machines.identities",
        0.5,
    )
    .await?;
    let ask = || site.outcome(&agent, &agent.session, WORK);
    let (first, second) = tokio::join!(ask(), ask());
    assert_eq!((first?, second?), (conflict(), conflict()));
    remove_delay(&site.infra).await?;
    assert_eq!(site.entries_of(&agent).await?, [JOINED, CONFLICT]);
    site.stop().await
}
