//! The sessions of one Agent: what is never a conflict, and from when on a request of an older session is one.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::time::sleep;

use super::ending::JOINED;
use super::report::good;
use super::session::{Session, Shown, conflict, done, outcome, replaced, unknown};
use super::{Agent, HOLD, RENEWAL, REPORT, SESSION, Site, WORK, assert_held, said};
use crate::machines::{delay, remove_delay};
use crate::running_infra::Answer;
use crate::signer::{Fields, Signer};
use crate::{ROWS, TestResult};

pub const CONFLICT: &str = "identity_conflict infra done";
/// In this order each of them has its answer at once, because a report is due until the last one.
const PATHS: [&str; 4] = [SESSION, WORK, RENEWAL, REPORT];
const REPORTS: &str = "SELECT count(*) FROM inventory.inventories";
const SESSIONS: &str = "SELECT count(*) FROM machines.agent_sessions";
const NEWEST: &str = "SELECT count(*) FROM machines.agent_sessions WHERE replaced_at IS NULL";
/// As after a restore of the database from before the first session.
const FORGET: &str = "DELETE FROM machines.agent_sessions";
/// As after a restore from before the newest session.
const FORGET_NEWEST: [&str; 2] = [
    "DELETE FROM machines.agent_sessions WHERE replaced_at IS NULL",
    "UPDATE machines.agent_sessions SET replaced_at = NULL",
];

impl Site {
    /// Nothing about this Agent says that there is a second one.
    async fn assert_no_conflict(&mut self, agent: &Agent) -> TestResult {
        assert_eq!(self.entries_of(agent).await?, [JOINED]);
        let listed = self.listed_of(agent).await?;
        assert_eq!(listed.get("conflict_since"), Some(&Value::Null));
        Ok(())
    }
}

#[tokio::test]
async fn container_a_repeat_with_a_new_number_is_no_conflict() -> TestResult {
    let mut site = Site::start("repeats").await?;
    let agent = site.join_only("web-01").await?;
    let shown = agent.shown()?;
    // The Agent repeats each request, because it did not get the first answer.
    for _ in 0..2 {
        let answer = site.open(&shown).await?;
        assert_eq!(outcome(&answer), done());
        assert_eq!(answer.json()?, json!({}));
    }
    assert_eq!(site.infra.database.number(SESSIONS).await?, 1);
    for path in PATHS {
        for number in [1, 2] {
            // After the first report, a request for work would wait. Here it comes before.
            let outcome = site.outcome(&agent, &agent.session, path).await?;
            assert_eq!(outcome, done(), "{path}, {number}");
        }
    }
    // The session belongs to one identity, so another Agent with the same ID and numbers is no second one of this Agent.
    let other = site.join_only("web-02").await?;
    for one in [&agent, &other] {
        for (path, number) in [(SESSION, 1000), (RENEWAL, 1001)] {
            let outcome = site.outcome_of(one, &agent.session, path, number).await?;
            assert_eq!(outcome, done(), "{path} with the ID of another session");
        }
    }
    site.assert_no_conflict(&agent).await?;
    site.assert_no_conflict(&other).await?;
    // Infra still knows the first numbers of this Agent, also after the ones of the other Agent.
    let outcome = site.outcome_of(&agent, &agent.session, RENEWAL, 1).await?;
    assert_eq!(outcome, conflict());
    site.assert_no_conflict(&other).await?;
    site.stop().await
}

#[tokio::test]
async fn container_numbers_come_in_any_order_and_only_one_time() -> TestResult {
    let mut site = Site::start("numbers").await?;
    let agent = site.join_only("web-01").await?;
    let session = Session::new();
    let opened = site.outcome_of(&agent, &session, SESSION, 5).await?;
    assert_eq!(opened, done());
    for number in [3, 9, 4] {
        let outcome = site.outcome_of(&agent, &session, RENEWAL, number).await?;
        assert_eq!(outcome, done(), "{number}");
    }
    site.assert_no_conflict(&agent).await?;
    // Also in another kind of request.
    let outcome = site.outcome_of(&agent, &session, WORK, 3).await?;
    assert_eq!(outcome, conflict(), "3 again");
    assert_eq!(site.entries_of(&agent).await?, [JOINED, CONFLICT]);

    // Infra keeps the 64 highest numbers, so it does not know if a lower one came before.
    let other = site.join_only("web-02").await?;
    let session = Session::new();
    let opened = site.outcome_of(&other, &session, SESSION, 102).await?;
    assert_eq!(opened, done());
    for number in (103..=164).chain([50]) {
        let outcome = site.outcome_of(&other, &session, RENEWAL, number).await?;
        assert_eq!(outcome, done(), "{number}, with less than 64 used ones");
    }
    // 65 used ones, and 50 is not one of the 64 highest any more.
    let outcome = site.outcome_of(&other, &session, RENEWAL, 101).await?;
    assert_eq!(outcome, done(), "101 is above the lowest of 64");
    site.assert_no_conflict(&other).await?;
    let outcome = site.outcome_of(&other, &session, RENEWAL, 100).await?;
    assert_eq!(outcome, conflict(), "100 is below the 64 highest");

    // Also the number of an opening that came again, and of a request for work, as two copies of one memory send it.
    for path in [SESSION, WORK] {
        let agent = site.join_only("web-04").await?;
        for (number, expected) in [(1000, done()), (1001, done()), (1001, conflict())] {
            let outcome = site
                .outcome_of(&agent, &agent.session, path, number)
                .await?;
            assert_eq!(outcome, expected, "{path}, {number}");
        }
    }

    // A number is used also when Infra refused its request, because the session was an older one.
    let third = site.join_only("web-03").await?;
    site.newer_session(&third).await?;
    for expected in [replaced(), conflict()] {
        let outcome = site.outcome_of(&third, &third.session, RENEWAL, 1000);
        assert_eq!(outcome.await?, expected);
    }
    site.stop().await
}

#[tokio::test]
async fn container_an_unknown_session_is_no_conflict() -> TestResult {
    let mut site = Site::start("unknown_session").await?;
    let agent = site.join_only("web-01").await?;
    let new = Session::new();
    let rows = site.infra.database.text(ROWS).await?;
    for path in [WORK, RENEWAL, REPORT] {
        let words = "Infra does not know the session of an Agent";
        let outcome = site.logged_outcome(&agent, &new, path, words);
        assert_eq!(outcome.await?, unknown(), "{path}");
    }
    let is_same = site.infra.database.text(ROWS).await? == rows;
    assert!(is_same, "a request of an unknown session changed a row");
    assert_eq!(site.infra.database.number(REPORTS).await?, 0);

    // The Agent opens its session and goes on, also after a new start of the Server.
    assert_eq!(site.outcome(&agent, &new, SESSION).await?, done());
    site.infra.stop_program()?;
    site.infra.start_again().await?;
    assert_eq!(site.outcome(&agent, &new, WORK).await?, done());

    // A restore of the database, first without any session and then with an older one as the newest.
    site.infra.database.change(FORGET).await?;
    assert_eq!(site.outcome(&agent, &new, WORK).await?, unknown());
    let after = site.newer_session(&agent).await?;
    assert_eq!(site.outcome(&agent, &after, WORK).await?, done());
    let lost = site.newer_session(&agent).await?;
    for statement in FORGET_NEWEST {
        site.infra.database.change(statement).await?;
    }
    assert_eq!(site.outcome(&agent, &lost, RENEWAL).await?, unknown());
    let last = site.newer_session(&agent).await?;
    for path in PATHS {
        let outcome = site.outcome(&agent, &last, path).await?;
        assert_eq!(outcome, done(), "{path}");
    }
    site.assert_no_conflict(&agent).await?;
    site.stop().await
}

/// It could not open a session, because its certificate opens only the renewal.
#[tokio::test]
async fn container_an_ended_certificate_renews_without_a_session() -> TestResult {
    let mut site = Site::start("ended_and_unknown").await?;
    let own = Signer::of(&site.infra).await?;
    let mut expired = Vec::new();
    for name in ["web-01", "web-02"] {
        let agent = site.join_only(name).await?;
        let fields = Fields::of_an_expired_agent(agent.identity, 1)?;
        let shown = agent.shown_with(&own, &fields)?;
        expired.push((agent, shown));
    }
    let [(agent, shown), (other, of_the_other)] = &expired[..] else {
        return Err("not two Agents".into());
    };
    let renew = async |shown: &Shown, number: i64| -> TestResult<(u16, String)> {
        let body = shown.session.body_with(number);
        let answer = site.ask(Some(shown), ["POST", RENEWAL], &body).await?;
        Ok(outcome(&answer))
    };
    // The control: with a good certificate, the same session is unknown.
    let new = Session::new();
    assert_eq!(site.outcome(agent, &new, RENEWAL).await?, unknown());
    let rows = site.infra.database.number(SESSIONS).await?;
    assert_eq!(renew(&shown.within(&new), 7).await?, done());
    assert_eq!(site.infra.database.number(SESSIONS).await?, rows);

    // A session that Infra knows counts as always.
    assert_eq!(renew(shown, 100).await?, done());
    assert_eq!(renew(shown, 100).await?, conflict(), "a used number");
    site.newer_session(other).await?;
    assert_eq!(renew(of_the_other, 100).await?, replaced());
    site.set_replaced(&other.session, 61).await?;
    assert_eq!(renew(of_the_other, 101).await?, conflict(), "61 s later");
    for agent in [agent, other] {
        assert_eq!(site.entries_of(agent).await?, [JOINED, CONFLICT]);
    }
    site.stop().await
}

#[tokio::test]
async fn container_an_older_session_is_a_conflict_after_60_s() -> TestResult {
    let mut site = Site::start("older_session").await?;
    for path in PATHS {
        let agent = site.join_only("web-01").await?;
        let newer = site.newer_session(&agent).await?;
        let words = "Infra refused a request of an older session of an Agent";
        let older = site.logged_outcome(&agent, &agent.session, path, words);
        assert_eq!(older.await?, replaced(), "{path} at once");
        site.set_replaced(&agent.session, 55).await?;
        let older = site.outcome(&agent, &agent.session, path).await?;
        assert_eq!(older, replaced(), "{path} after 55 s");
        // The Server refused only these requests, and the newer session goes on.
        site.assert_no_conflict(&agent).await?;
        let saved = site.last_report(&agent).await?;
        assert_eq!(saved, Value::Null, "{path} saved a report");
        let outcome = site.outcome(&agent, &newer, WORK).await?;
        assert_eq!(outcome, done(), "{path}: the newer session");

        site.set_replaced(&agent.session, 61).await?;
        let older = site.outcome(&agent, &agent.session, path).await?;
        assert_eq!(older, conflict(), "{path} after 61 s");
        assert_eq!(site.entries_of(&agent).await?, [JOINED, CONFLICT]);
        let outcome = site.outcome(&agent, &newer, RENEWAL).await?;
        assert_eq!(outcome, conflict(), "{path}: the newer session");
    }
    site.stop().await
}

/// Else an Agent that opens a session again and again hides the other one.
#[tokio::test]
async fn container_further_openings_do_not_delay_a_conflict() -> TestResult {
    let mut site = Site::start("further_openings").await?;
    let agent = site.join_only("web-01").await?;
    let second = site.newer_session(&agent).await?;
    site.set_replaced(&agent.session, 61).await?;
    site.newer_session(&agent).await?;
    // The next session after the second one opened just now.
    let outcome = site.outcome(&agent, &second, RENEWAL).await?;
    assert_eq!(outcome, replaced(), "the second session");
    site.assert_no_conflict(&agent).await?;
    let outcome = site.outcome(&agent, &agent.session, RENEWAL).await?;
    assert_eq!(outcome, conflict(), "the first session");
    site.stop().await
}

/// Only the arrival of a request counts. Its body can end some time later.
#[tokio::test]
async fn container_a_slow_body_of_an_older_session_is_no_conflict() -> TestResult {
    let mut site = Site::start("slow_and_older").await?;
    let agent = site.join_only("web-01").await?;
    let shown = agent.shown()?;
    site.newer_session(&agent).await?;
    site.set_replaced(&agent.session, 50).await?;
    let begin = Instant::now();
    let small = [SESSION, WORK, RENEWAL].map(|path| (path, shown.body()));
    let report = (REPORT, good(&agent).to_string());
    let bodies: Vec<_> = small.into_iter().chain([report]).collect();
    let mut streams = Vec::new();
    for (path, body) in &bodies {
        streams.push((path, site.begin_slowly(&shown, path, body).await?));
    }
    let arrived = begin.elapsed();
    assert!(arrived < Duration::from_secs(9), "too late: {arrived:?}");
    sleep(Duration::from_secs(12).saturating_sub(begin.elapsed())).await;
    for (path, (mut stream, rest)) in streams {
        stream.write_all(rest.as_bytes()).await?;
        stream.flush().await?;
        let answer = Answer::read(&said(stream).await?)?;
        assert_eq!(outcome(&answer), replaced(), "{path}");
    }
    site.assert_no_conflict(&agent).await?;
    // The control: a request that arrives now is more than 60 s after the next session.
    let outcome = site.outcome(&agent, &agent.session, RENEWAL).await?;
    assert_eq!(outcome, conflict());
    site.stop().await
}

#[tokio::test]
async fn container_a_waiting_request_of_an_older_session_gets_no_work() -> TestResult {
    let mut site = Site::start("waiting_and_older").await?;
    let agent = site.join("web-01").await?;
    let begin = Instant::now();
    let mut waiting = site.begin_work(&agent.shown()?).await?;
    assert_held([&mut waiting], Duration::from_secs(1)).await?;
    let newer = site.newer_session(&agent).await?;
    let answer = Answer::read(&said(waiting).await?)?;
    assert_eq!(outcome(&answer), replaced());
    assert!(begin.elapsed() >= HOLD, "the wait ended too early");
    // Its first request arrived before the next session, and only the next one after more than 60 s is a conflict.
    site.assert_no_conflict(&agent).await?;
    assert_eq!(site.outcome(&agent, &newer, RENEWAL).await?, done());
    site.stop().await
}

/// A connection ends after 80 s, so no request can wait so long for the end of its body.
#[tokio::test]
async fn container_a_next_session_far_in_the_future_is_from_a_wrong_clock() -> TestResult {
    let mut site = Site::start("wrong_clock").await?;
    let agent = site.join_only("web-01").await?;
    site.newer_session(&agent).await?;
    site.set_replaced(&agent.session, -70).await?;
    let outcome = site.outcome(&agent, &agent.session, RENEWAL).await?;
    assert_eq!(outcome, replaced(), "70 s ahead");
    site.assert_no_conflict(&agent).await?;
    site.set_replaced(&agent.session, -100).await?;
    let outcome = site.outcome(&agent, &agent.session, RENEWAL).await?;
    assert_eq!(outcome, conflict(), "100 s ahead");
    site.stop().await
}

#[tokio::test]
async fn container_an_opening_forgets_the_sessions_of_an_hour_ago() -> TestResult {
    let mut site = Site::start("old_sessions").await?;
    let agent = site.join_only("web-01").await?;
    site.newer_session(&agent).await?;
    site.set_replaced(&agent.session, 59 * 60).await?;
    site.newer_session(&agent).await?;
    assert_eq!(site.infra.database.number(SESSIONS).await?, 3);
    site.set_replaced(&agent.session, 61 * 60).await?;
    site.newer_session(&agent).await?;
    assert_eq!(site.infra.database.number(SESSIONS).await?, 3);
    // Only the openings of this Agent: another one does not hide its older session.
    let other = site.join_only("web-02").await?;
    site.newer_session(&other).await?;
    site.set_replaced(&other.session, 61 * 60).await?;
    site.newer_session(&agent).await?;
    let outcome = site.outcome(&other, &other.session, RENEWAL).await?;
    assert_eq!(outcome, conflict(), "an older session of another Agent");
    let newest = site.newer_session(&agent).await?;
    // The Agent of that session is unknown now. It opens it again, and then the other one is the older one.
    let outcome = site.outcome(&agent, &agent.session, RENEWAL).await?;
    assert_eq!(outcome, unknown());
    let opened = site.outcome(&agent, &agent.session, SESSION).await?;
    assert_eq!(opened, done());
    assert_eq!(site.outcome(&agent, &newest, WORK).await?, replaced());
    site.assert_no_conflict(&agent).await?;
    site.stop().await
}

#[tokio::test]
async fn container_two_openings_at_the_same_moment_leave_one_newest_session() -> TestResult {
    let mut site = Site::start("two_openings").await?;
    let agent = site.join_only("web-01").await?;
    let sessions = [Session::new(), Session::new()];
    delay(&site.infra, "INSERT ON machines.agent_sessions", 0.5).await?;
    let [first, second] = &sessions;
    let (first, second) = tokio::join!(
        site.outcome(&agent, first, SESSION),
        site.outcome(&agent, second, SESSION)
    );
    assert_eq!((first?, second?), (done(), done()));
    remove_delay(&site.infra).await?;
    assert_eq!(site.infra.database.number(NEWEST).await?, 1);
    let mut outcomes = Vec::new();
    for session in &sessions {
        outcomes.push(site.outcome(&agent, session, WORK).await?);
    }
    outcomes.sort();
    assert_eq!(outcomes, [done(), replaced()]);
    site.assert_no_conflict(&agent).await?;
    // An identity has at most one newest session, whatever the code does.
    let planted = "UPDATE machines.agent_sessions SET replaced_at = NULL";
    assert!(site.infra.database.change(planted).await.is_err());
    site.stop().await
}
