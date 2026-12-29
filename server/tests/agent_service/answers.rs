//! What the Agent does with each answer: it asks again, waits longer, refuses the answer or renews its certificate.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rcgen::{KeyPair, PKCS_ECDSA_P384_SHA384};
use serde_json::json;

use super::process::Running;
use super::scripted_server::{Answer, Asked, ScriptedServer};
use super::{Identity, joined_machine, pem};
use crate::TestResult;
use crate::machine_container::{FOLDER, IDENTITY};
use crate::running_infra::{Database, guard};
use crate::signer::{DAY, Fields, HOUR, Signer};

const SESSION: &str = "/agent/v1/session";
const WORK: &str = "/agent/v1/work";
const NOT_RENEWED: &str = "the Agent has no new certificate";
const RENEWED: &str = "the Agent has a new certificate";
const RENEWAL: &str = "/agent/v1/renewal";
const AUTHORITY: &str = "SELECT certificate FROM machines.certificate_authorities";
/// The time of a new connection on a busy computer.
const SLACK: Duration = Duration::from_millis(1500);

fn work(is_renewal_due: bool) -> Answer {
    let body = json!({"operation": null, "is_renewal_due": is_renewal_due});
    (200, body.to_string())
}

/// The good answer to the first request of each start.
fn opened() -> Answer {
    (200, "{}".to_owned())
}

/// The session and the number of a request, which has no other field but its version.
fn session_and_number(asked: &Asked) -> TestResult<(String, u64)> {
    let session = asked.body["session_id"].as_str().ok_or("no session")?;
    let number = asked.body["request_number"].as_u64().ok_or("no number")?;
    let expected = json!({"protocol_version": 1, "session_id": session, "request_number": number});
    assert_eq!(asked.body, expected, "{}", asked.path);
    Ok((session.to_owned(), number))
}

async fn authority(database: &Database) -> TestResult<Vec<u8>> {
    let certificate = sqlx::query_scalar(AUTHORITY).fetch_one(&database.pool);
    Ok(certificate.await?)
}

/// With more than one thread in each test here, because the commands in a container block one.
#[tokio::test(flavor = "multi_thread")]
async fn container_an_agent_refuses_an_unknown_operation_or_field() -> TestResult {
    let (mut infra, _, machine) = joined_machine("bad_answers").await?;
    let identity = Identity::read(&machine)?;
    let signer = Signer::of(&infra).await?;
    let authority = authority(&infra.database).await?;
    infra.stop_program()?;

    let marked = "do-not-log-me";
    let refused = [
        json!({"operation": marked, "is_renewal_due": false}),
        // This Agent can only report. It knows this word and does nothing.
        json!({"operation": "update", "is_renewal_due": false}),
        json!({"operation": null, "is_renewal_due": false, marked: 1}),
        json!([null, false]),
        json!({"is_renewal_due": false}),
    ];
    let good = 3;
    let bad = refused.len();
    // After one good answer, one more that the Agent refuses.
    let again = good + bad + 1;
    let mut number = 0;
    let answer = move |asked: &Asked| {
        if asked.path == SESSION {
            return opened();
        }
        let place = if number == again { good } else { number };
        number += 1;
        match refused.get(place.wrapping_sub(good)) {
            Some(refused) => (200, refused.to_string()),
            None => work(false),
        }
    };
    let mut server = ScriptedServer::start(&infra.agent_port, &signer, authority, answer).await?;
    let agent = Running::start(&machine)?;
    let first = server.next().await?;
    assert_eq!(first.path, SESSION);
    let (session, mut last_number) = session_and_number(&first)?;
    let mut times = Vec::new();
    for number in 0..again + 2 {
        let asked = server.next().await?;
        assert_eq!(asked.path, WORK, "request {number}");
        let (same, next_number) = session_and_number(&asked)?;
        assert_eq!(same, session, "request {number}");
        assert!(next_number > last_number, "{number}: {next_number}");
        last_number = next_number;
        let is_own = asked.certificate == identity.certificate()?;
        assert!(is_own, "request {number} with another certificate");
        times.push(asked.at);
    }
    let waits: Vec<_> = times.windows(2).map(|pair| pair[1] - pair[0]).collect();
    let one = Duration::from_secs(1);
    // After a good answer without work, the Agent waits 1 s.
    for number in [0, 1, 2, good + bad] {
        let wait = waits[number];
        let is_short = wait + Duration::from_millis(50) >= one && wait < one + SLACK;
        assert!(is_short, "after good answer {number}: {waits:?}");
    }
    // After each refused one, a random time between half of the longest wait and all of it, and the longest one doubles.
    let mut longest = one;
    for wait in &waits[good..good + bad] {
        let is_long_enough = *wait + Duration::from_millis(50) >= longest / 2;
        assert!(is_long_enough, "not a row of failures: {waits:?}");
        assert!(*wait < longest + SLACK, "it waits too long: {waits:?}");
        longest *= 2;
    }
    // The good answer ended the row, so the next failure is the first one again.
    let wait = waits[again];
    assert!(wait < one + SLACK, "the row went on: {waits:?}");
    // NOTE: only now, because a command in a container can need more time than the Agent until its next answer.
    agent.log_lines(&identity)?;
    let log = agent.log()?;
    assert!(!log.contains(marked), "the log has the text of an answer");
    let cause = "an answer that this Agent does not know (200)";
    assert!(log.contains(cause), "no cause: {log}");
    // One line for each change: good answers, refused ones, the good one between them, and one more refused.
    let changes = log.lines().map(|line| line.contains("is connected"));
    let changes: Vec<_> = changes.take(4).collect();
    assert_eq!(changes, [true, false, true, false], "{log}");
    let is_same = Identity::read(&machine)? == identity;
    assert!(is_same, "the identity changed");
    agent.stop()?;
    guard::check(&infra.database.pool).await?;
    infra.database.remove().await
}

#[tokio::test(flavor = "multi_thread")]
async fn container_an_agent_renews_when_its_server_says_so() -> TestResult {
    let (mut infra, _, machine) = joined_machine("told_to_renew").await?;
    let old = Identity::read(&machine)?;
    let signer = Signer::of(&infra).await?;
    let authority = authority(&infra.database).await?;
    let id = old.id(&infra).await?;
    infra.stop_program()?;

    let new_fields = Fields {
        end: 90 * DAY - HOUR,
        ..Fields::of_an_agent(id, 1)?
    };
    let new = signer.sign(&new_fields, &old.key()?)?;
    let of_another_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let of_another_key = signer.sign(&new_fields, &of_another_key)?;
    let [is_good, is_expired] = [(); 2].map(|()| Arc::new(AtomicBool::new(false)));
    let (gives_a_good_one, says_expired) = (is_good.clone(), is_expired.clone());
    let renewed = old.with(&new);
    let answer = move |asked: &Asked| {
        if asked.path == SESSION {
            opened()
        } else if asked.path == RENEWAL {
            let is_good = is_good.load(Ordering::Relaxed);
            let certificate = if is_good { &new } else { &of_another_key };
            (200, json!({"certificate": pem(certificate)}).to_string())
        } else if is_expired.load(Ordering::Relaxed) {
            let error =
                json!({"code": "certificate_expired", "message": "It ended.", "details": {}});
            (401, json!({"error": error}).to_string())
        } else {
            work(asked.certificate != new)
        }
    };
    let mut server = ScriptedServer::start(&infra.agent_port, &signer, authority, answer).await?;
    let agent = Running::start(&machine)?;

    let mut paths = Vec::new();
    let mut sessions = Vec::new();
    for _ in 0..3 {
        let asked = server.next().await?;
        sessions.push(session_and_number(&asked)?.0);
        paths.push(asked.path);
    }
    assert_eq!(paths, [SESSION, WORK, RENEWAL]);
    sessions.dedup();
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    // This request comes after the certificate of another key, which changes nothing, in the file and in the memory.
    let old_certificate = old.certificate()?;
    let third = server.next().await?;
    let is_same = third.certificate == old_certificate && Identity::read(&machine)? == old;
    assert!(is_same, "the Agent took the certificate of another key");
    let refused = agent.log()?;
    assert!(refused.contains(NOT_RENEWED), "no line: {refused}");
    assert!(!refused.contains(RENEWED), "a wrong line: {refused}");
    gives_a_good_one.store(true, Ordering::Relaxed);
    // An answer that is on its way can still be the other one, so this waits for the first request with the new one.
    let is_other = |asked: &Asked| asked.certificate != old_certificate;
    let missing = "the Agent goes on with the old certificate";
    let next = server.next_that(is_other, missing).await?;
    let is_new = next.path == WORK && next.certificate == renewed.certificate()?;
    assert!(is_new, "another certificate, or no request for work");
    assert!(agent.log()?.contains(RENEWED), "no line for the renewal");
    let is_saved = Identity::read(&machine)? == renewed;
    assert!(is_saved, "the file has not only a new certificate");
    let mode = machine.say(&["stat", "--format=%a %U %G", IDENTITY])?;
    assert_eq!(mode, "600 root root");
    assert_eq!(machine.say(&["ls", "-A", FOLDER])?, "identity.json");

    // From now on, the Server calls each certificate expired, also one that it signed a moment before.
    says_expired.store(true, Ordering::Relaxed);
    // The requests before the first renewal can have a good answer, with 1 s after each one.
    let is_renewal = |asked: &Asked| asked.path == RENEWAL;
    let missing = "no renewal after certificate_expired";
    let mut expired = vec![server.next_that(is_renewal, missing).await?];
    while expired.len() < 12 {
        expired.push(server.next().await?);
    }
    let time = expired[11].at - expired[0].at;
    // 12 requests are at most 6 renewals. Without waits, all of them come in much less than a second.
    let is_slow = time > Duration::from_secs(4);
    assert!(is_slow, "12 requests in {time:?}");
    agent.log_lines(&renewed)?;
    agent.stop()?;
    guard::check(&infra.database.pool).await?;
    infra.database.remove().await
}
