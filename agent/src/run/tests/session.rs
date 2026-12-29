//! Tests of the session of one start and of the number of each request: when the Agent keeps them, and when it opens a new one.

use serde_json::Value;
use uuid::Uuid;

use super::report::{RENEWAL, REPORT, WORK, arrived, report_is_due, request};
use super::*;

const SESSION: &str = "/agent/v1/session";

/// What one request said.
#[derive(Debug)]
struct Said {
    path: String,
    session: Uuid,
    number: u64,
}

/// Each request of the Agent. All of them have a session, and no two of one session have the same number.
fn said(heard: &[Heard]) -> Vec<Said> {
    let said = heard.iter().map(|heard| {
        let (path, body) = request(heard);
        let body: Value = serde_json::from_str(&body).unwrap();
        let session = body["session_id"].as_str().unwrap_or("no session");
        let number = body["request_number"].as_u64();
        assert_eq!(body["protocol_version"], 1);
        Said {
            session: session
                .parse()
                .unwrap_or_else(|_| panic!("{path}: {session}")),
            number: number.unwrap_or_else(|| panic!("{path}: no number")),
            path,
        }
    });
    let said: Vec<_> = said.collect();
    for pair in said.windows(2) {
        let is_new = pair[0].session != pair[1].session || pair[0].number < pair[1].number;
        assert!(is_new && pair[0].number > 0, "{pair:?}");
    }
    said
}

fn paths(said: &[Said]) -> Vec<&str> {
    said.iter().map(|said| said.path.as_str()).collect()
}

fn unknown() -> Answer {
    refusal(409, "session_unknown")
}

/// Does as many steps as there are answers, and gives the wait after each one and what the Agent said.
async fn run(answers: Vec<Answer>) -> (Vec<Duration>, Vec<Said>) {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let count = answers.len();
    let server = ServerOfAgents::start(&authority, answers);
    let mut agent = new_agent(&place, &authority, &key, &server.address);
    let mut waits = Vec::new();
    let mut log = Log::default();
    for _ in 0..count {
        waits.push(agent.step(&mut log).await);
    }
    (waits, said(&server.heard.await.unwrap()))
}

#[tokio::test]
async fn each_request_names_its_session_and_a_new_number() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let new = authority.agent_certificate(&key);
    let answers = vec![
        opened(),
        report_is_due(true),
        arrived(),
        renewal(&new),
        // Infra possibly read this request, and only its answer got lost.
        Answer::End,
        refusal(503, "not_ready"),
        work(false),
        // The one of the next start.
        opened(),
    ];
    let count = answers.len() - 1;
    let server = ServerOfAgents::start(&authority, answers);
    let mut agent = new_agent(&place, &authority, &key, &server.address);
    let mut waits = Vec::new();
    for _ in 0..count {
        waits.push(agent.step(&mut Log::default()).await);
    }
    // Another start is another session, so that Infra can see two Agents.
    drop(agent);
    let mut next = Agent::open(&place.folder(), Limits::of_an_agent()).unwrap();
    next.step(&mut Log::default()).await;

    let said = said(&server.heard.await.unwrap());
    let expected = [SESSION, WORK, REPORT, RENEWAL, WORK, WORK, WORK, SESSION];
    assert_eq!(paths(&said), expected);
    let is_first = |one: &Said| one.session == said[0].session;
    assert!(said[..count].iter().all(is_first), "{said:?}");
    assert_eq!(waits[0], Duration::ZERO, "after the opening");
    assert!(!is_first(&said[count]), "a new start");
}

/// Else a lost answer looks like a second Agent.
#[tokio::test]
async fn an_opening_without_a_good_answer_comes_again_in_the_same_session() {
    let answers = vec![
        Answer::End,
        refusal(503, "not_ready"),
        // Not the answer to an opening.
        Answer::Text(http(200, r#"{"later": 1}"#)),
        opened(),
        work(false),
    ];
    let (waits, said) = run(answers).await;
    assert_eq!(paths(&said), [SESSION, SESSION, SESSION, SESSION, WORK]);
    assert!(said.iter().all(|one| one.session == said[0].session));
    for (number, wait) in waits[..3].iter().enumerate() {
        let shortest = HALF_A_SECOND * 2_u32.pow(number.try_into().unwrap());
        assert!(*wait >= shortest, "{number}: {waits:?}");
    }
    assert_eq!(waits[3..], [Duration::ZERO, PAUSE]);
}

/// Else each short outage makes both Agents the newest one again.
#[tokio::test]
async fn an_agent_keeps_its_session_when_it_cannot_reach_infra() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let server = start_server(&authority, vec![work(false)]);
    let mut agent = agent(&place, &authority, &key, &server.address).await;
    let nobody = Address::read("127.0.0.1:1").unwrap();
    let away = connect(&authority.identity(&key, &nobody), agent.limits).unwrap();
    let link = std::mem::replace(&mut agent.link, away);
    let wait = agent.step(&mut Log::default()).await;
    assert!(wait >= HALF_A_SECOND, "no wait: {wait:?}");
    agent.link = link;
    agent.step(&mut Log::default()).await;
    let said = said(&server.heard.await.unwrap());
    assert_eq!(paths(&said), [SESSION, WORK]);
    assert_eq!(said[1].session, said[0].session);
}

/// As after a restore of the database.
#[tokio::test]
async fn an_agent_opens_a_new_session_when_infra_does_not_know_its_own() {
    for (path, before) in [
        (WORK, vec![]),
        (REPORT, vec![report_is_due(false)]),
        (RENEWAL, vec![work(true)]),
    ] {
        let count = before.len();
        let answers =
            std::iter::once(opened())
                .chain(before)
                .chain([unknown(), opened(), work(false)]);
        let (waits, said) = run(answers.collect()).await;
        let refused = 1 + count;
        assert_eq!(said[refused].path, path);
        assert_eq!(paths(&said[refused + 1..]), [SESSION, WORK], "{path}");
        assert_eq!(said[refused].session, said[0].session, "{path}");
        let new = said[refused + 1].session;
        assert_ne!(new, said[0].session, "{path}");
        assert_eq!(said[refused + 2].session, new, "{path}");
        let wait = waits[refused];
        assert!(wait >= HALF_A_SECOND, "{path}: no wait: {waits:?}");
        assert_eq!(waits[refused + 1..], [Duration::ZERO, PAUSE], "{path}");
    }
}

/// Else a Server that forgets each session gets requests without a pause: each opening is a good answer.
#[tokio::test]
async fn the_waits_grow_while_infra_forgets_each_session() {
    let answers = vec![
        opened(),
        unknown(),
        opened(),
        unknown(),
        opened(),
        unknown(),
    ];
    let (waits, said) = run(answers).await;
    let round = [SESSION, WORK];
    assert_eq!(paths(&said), [round, round, round].concat());
    for (place, shortest) in [(1, 1), (3, 2), (5, 4)] {
        let is_long_enough = waits[place] >= shortest * HALF_A_SECOND;
        assert!(is_long_enough, "{place}: {waits:?}");
    }
}

/// A new session there would hide the second Agent: then each of the two is the newest one again and again.
#[tokio::test]
async fn an_agent_keeps_its_session_when_infra_refuses_it() {
    for (code, status) in [("session_replaced", 409), ("identity_conflict", 403)] {
        let refused = || refusal(status, code);
        let answers = vec![opened(), refused(), refused(), refused()];
        let (waits, said) = run(answers).await;
        assert_eq!(paths(&said), [SESSION, WORK, WORK, WORK], "{code}");
        for (place, shortest) in [(1, 1), (2, 2), (3, 4)] {
            let is_long_enough = waits[place] >= shortest * HALF_A_SECOND;
            assert!(is_long_enough, "{code}: {waits:?}");
        }
        let is_kept = said.iter().all(|one| one.session == said[0].session);
        assert!(is_kept, "{code}: {said:?}");

        // Also when Infra refuses the opening, a report or a renewal.
        let answers = vec![refused(), refused(), opened(), report_is_due(true)];
        let answers = answers.into_iter().chain([refused(), refused(), refused()]);
        let (waits, said) = run(answers.collect()).await;
        let expected = [SESSION, SESSION, SESSION, WORK, REPORT, RENEWAL, WORK];
        assert_eq!(paths(&said), expected, "{code}");
        let is_kept = said.iter().all(|one| one.session == said[0].session);
        assert!(is_kept, "{code}: {said:?}");
        for place in [0, 1, 4, 5, 6] {
            assert!(waits[place] >= HALF_A_SECOND, "{code}: {waits:?}");
        }
    }
}

#[tokio::test]
async fn the_log_says_one_time_that_two_agents_use_this_identity() {
    let conflict = || refusal(403, "identity_conflict");
    // The second Agent can come at any time, so the first refusal can be the one of a report.
    let of_a_report = vec![report_is_due(true), conflict(), conflict(), conflict()];
    for answers in [vec![conflict(), conflict(), conflict()], of_a_report] {
        let (place, authority, key) = (Place::new(), Authority::new(), new_key());
        let count = answers.len();
        let server = start_server(&authority, answers);
        let mut agent = agent(&place, &authority, &key, &server.address).await;
        let (mut log, lines) = (Log::default(), Lines::default());
        let _follows = lines.follow();
        for _ in 0..count {
            agent.step(&mut log).await;
        }
        let sentence = "Two Agents use this identity, so Infra accepts nothing from them. The README of Infra says how to join again.";
        assert_eq!(lines.count(sentence), 1);
        assert_eq!(lines.count("is not connected"), 1);
        lines.assert_has_no_secret(&agent);
    }
}

/// The Machine was off for more than 90 days, so its certificate opens only the renewal.
#[tokio::test]
async fn an_agent_with_an_ended_certificate_renews_before_it_opens_its_session() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let new = authority.agent_certificate(&key);
    let answers = vec![
        expired(),
        renewal(&new),
        opened(),
        work(false),
        // The clock of the Server is wrong: also the new certificate ended.
        expired(),
        renewal(&new),
        expired(),
    ];
    let count = answers.len();
    let server = ServerOfAgents::start(&authority, answers);
    let mut agent = new_agent(&place, &authority, &key, &server.address);
    let mut log = Log::default();
    let mut waits = Vec::new();
    for _ in 0..count {
        waits.push(agent.step(&mut log).await);
    }
    assert!(saved(&place) == new, "no new certificate");
    let heard = server.heard.await.unwrap();
    assert!(showed(&heard[2], &new), "the old certificate");
    let said = said(&heard);
    let expected = [SESSION, RENEWAL, SESSION, WORK, WORK, RENEWAL, WORK];
    assert_eq!(paths(&said), expected);
    assert!(said.iter().all(|one| one.session == said[0].session));
    let zero = Duration::ZERO;
    assert_eq!(waits[..6], [zero, zero, zero, PAUSE, zero, zero]);
    assert!(waits[6] >= HALF_A_SECOND, "it goes round: {waits:?}");
}

/// Else an Agent asks without a pause when the Server calls each certificate ended.
#[tokio::test]
async fn an_opening_directly_after_a_renewal_waits_when_the_certificate_ended_again() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let new = authority.agent_certificate(&key);
    let answers = vec![expired(), renewal(&new), expired(), renewal(&new)];
    let server = ServerOfAgents::start(&authority, answers);
    let mut agent = new_agent(&place, &authority, &key, &server.address);
    let mut waits = Vec::new();
    for _ in 0..4 {
        waits.push(agent.step(&mut Log::default()).await);
    }
    let said = said(&server.heard.await.unwrap());
    assert_eq!(paths(&said), [SESSION, RENEWAL, SESSION, RENEWAL]);
    assert!(waits[2] >= HALF_A_SECOND, "{waits:?}");
}
