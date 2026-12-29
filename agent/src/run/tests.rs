//! Tests of the waits, and of each step with a pretend Server. `server/tests/agent_service/` has the real program.

mod report;
mod session;

use infra_protocol::HOLD;
use rcgen::KeyPair;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde_json::json;
use tokio::time::Instant;

use super::log::tests::{Lines, MARK, keep_each_line};
use super::*;
use crate::identity::tests::Place;
use crate::link::Address;
use crate::pretend_server::{Answer, Authority, Heard, ServerOfAgents, http, new_key};

const HALF_A_SECOND: Duration = Duration::from_millis(500);

#[test]
fn the_waits_double_up_to_5_minutes() {
    let seconds = |failures, chance| wait(failures, chance).as_secs_f64();
    for (failures, longest) in [
        (1, 1.0),
        (2, 2.0),
        (3, 4.0),
        (9, 256.0),
        (10, 300.0),
        (33, 300.0),
        (u32::MAX, 300.0),
    ] {
        assert_eq!(seconds(failures, 0), longest / 2.0, "{failures}");
        assert_eq!(seconds(failures, u32::MAX), longest, "{failures}");
        let between = seconds(failures, u32::MAX / 2);
        assert!((between - longest * 0.75).abs() < 0.001, "{between}");
    }
}

/// Else many Agents that lost their Server together come back together.
#[tokio::test]
async fn the_wait_after_the_same_failure_is_not_always_the_same() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let nobody = Address::read("127.0.0.1:1").unwrap();
    let mut agent = new_agent(&place, &authority, &key, &nobody);
    let waits: Vec<_> = (0..8)
        .map(|_| {
            agent.failures = 9;
            agent.wait_after_failure()
        })
        .collect();
    let longest = LONGEST_WAIT;
    assert!(
        waits
            .iter()
            .all(|wait| (longest / 2..=longest).contains(wait))
    );
    assert!(waits.iter().any(|wait| *wait != waits[0]), "{waits:?}");
}

fn work(is_renewal_due: bool) -> Answer {
    let body = json!({"operation": null, "is_renewal_due": is_renewal_due});
    Answer::Text(http(200, &body.to_string()))
}

fn renewal(certificate: &str) -> Answer {
    Answer::Text(http(200, &json!({"certificate": certificate}).to_string()))
}

fn refusal(status: u16, code: &str) -> Answer {
    let body = json!({"error": {"code": code, "message": MARK}});
    Answer::Text(http(status, &body.to_string()))
}

fn expired() -> Answer {
    refusal(401, "certificate_expired")
}

/// The good answer to the first request of each start.
fn opened() -> Answer {
    Answer::Text(http(200, "{}"))
}

/// A pretend Server that opens the session of the Agent and then gives these answers.
fn start_server(authority: &Authority, answers: Vec<Answer>) -> ServerOfAgents {
    let answers = std::iter::once(opened()).chain(answers);
    ServerOfAgents::start(authority, answers.collect())
}

/// An Agent that joined this Server and has its session there.
async fn agent(place: &Place, authority: &Authority, key: &KeyPair, server: &Address) -> Agent {
    let mut agent = new_agent(place, authority, key, server);
    let wait = agent.step(&mut Log::default()).await;
    let state = (wait, agent.failures);
    assert_eq!(state, (Duration::ZERO, 0), "no session");
    agent
}

/// An Agent that joined and sent nothing yet.
fn new_agent(place: &Place, authority: &Authority, key: &KeyPair, server: &Address) -> Agent {
    keep_each_line();
    let folder = Folder::open(&place.folder()).unwrap();
    let identity = authority.identity(key, server);
    folder.new_file().unwrap().save(&identity).unwrap();
    drop(folder);
    Agent::open(&place.folder(), Limits::of_an_agent()).unwrap()
}

/// The certificate in the file, in PEM.
fn saved(place: &Place) -> String {
    let text = std::fs::read(place.folder().join("identity.json")).unwrap();
    let identity: serde_json::Value = serde_json::from_slice(&text).unwrap();
    identity["certificate"].as_str().unwrap().to_owned()
}

fn showed(heard: &Heard, certificate: &str) -> bool {
    let certificate = CertificateDer::from_pem_slice(certificate.as_bytes()).unwrap();
    heard.certificate.as_deref() == Some(&*certificate)
}

#[tokio::test]
async fn a_renewal_that_nobody_can_save_still_counts_in_the_memory() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let new = authority.agent_certificate(&key);
    let of_another_key = authority.agent_certificate(&new_key());
    let answers = vec![
        work(true),
        renewal(&of_another_key),
        work(true),
        renewal(&of_another_key),
        work(true),
        renewal(&new),
        work(false),
    ];
    let server = start_server(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address).await;
    let old = saved(&place);
    let (mut log, lines) = (Log::default(), Lines::default());
    let _follows = lines.follow();
    // Nobody can remove this as a file, also not root.
    std::fs::create_dir(place.folder().join("identity.json.new")).unwrap();

    for _ in 0..2 {
        assert_eq!(agent.step(&mut log).await, PAUSE);
        let wait = agent.step(&mut log).await;
        assert!(wait >= HALF_A_SECOND, "a failure without a wait");
        assert!(agent.identity.certificate == old, "it took another key");
        let failed = lines.count("no new certificate");
        assert_eq!(failed, 1, "not one line for each cause");
    }
    assert_eq!(agent.step(&mut log).await, PAUSE);
    assert_eq!(agent.failures, 0, "a good answer ends the row");
    assert_eq!(agent.step(&mut log).await, Duration::ZERO);
    assert!(saved(&place) == old, "the file changed");
    assert_eq!(lines.count("it cannot save it"), 1);
    // Without its cause, nobody sees what to repair before the next start reads the old certificate.
    let new_file = place.folder().join("identity.json.new");
    let cause = format!("The Agent cannot write {}: ", new_file.display());
    assert_eq!(lines.count(&cause), 1);
    assert_eq!(agent.step(&mut log).await, PAUSE);
    let heard = server.heard.await.unwrap();
    for (number, heard) in heard[1..].iter().enumerate() {
        let expected = if number == 6 { &new } else { &old };
        assert!(showed(heard, expected), "request {number}");
    }
    lines.assert_has_no_secret(&agent);
}

#[tokio::test]
async fn a_certificate_that_ends_directly_after_its_renewal_is_a_failure() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let new = authority.agent_certificate(&key);
    let answers = vec![
        expired(),
        renewal(&new),
        expired(),
        renewal(&new),
        expired(),
    ];
    let server = start_server(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address).await;
    let (mut log, lines) = (Log::default(), Lines::default());
    let _follows = lines.follow();
    let mut waits = Vec::new();
    for _ in 0..5 {
        waits.push(agent.step(&mut log).await);
    }
    assert!(saved(&place) == new, "the file has the old certificate");
    let zero = Duration::ZERO;
    assert_eq!((waits[0], waits[1], waits[3]), (zero, zero, zero));
    assert!(waits[2] >= HALF_A_SECOND, "{waits:?}");
    assert!(waits[4] >= 2 * HALF_A_SECOND, "{waits:?}");
    assert_eq!(agent.failures, 2, "the next wait is not longer");
    // Else the last line about the connection still says that it works, while each renewal fails.
    assert_eq!(lines.count("not connected"), 1);
    lines.assert_has_no_secret(&agent);
}

/// Else an Agent whose certificate ended asks two times in each second for ever.
#[tokio::test]
async fn the_waits_also_grow_when_each_renewal_fails() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let of_another_key = authority.agent_certificate(&new_key());
    let failed = || [expired(), renewal(&of_another_key)];
    let answers = failed().into_iter().chain(failed()).collect();
    let server = start_server(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address).await;
    let mut waits = Vec::new();
    for _ in 0..4 {
        waits.push(agent.step(&mut Log::default()).await);
    }
    assert_eq!((waits[0], waits[2]), (Duration::ZERO, Duration::ZERO));
    assert!(waits[1] >= HALF_A_SECOND, "{waits:?}");
    assert!(waits[3] >= 2 * HALF_A_SECOND, "{waits:?}");
    assert_eq!(agent.failures, 2, "the next wait is not longer");
}

/// The Server holds a request for 60 s. With a shorter limit, no answer without work ever comes to the Agent.
#[tokio::test]
async fn each_certificate_waits_longer_than_the_server_holds_a_request() {
    let (authority, key) = (Authority::new(), new_key());
    let new = authority.agent_certificate(&key);
    for before in [vec![], vec![expired(), renewal(&new)]] {
        let place = Place::new();
        let count = before.len();
        let answers = before.into_iter().chain([Answer::SilenceInNoTime]);
        let server = start_server(&authority, answers.collect());
        let mut agent = agent(&place, &authority, &key, &server.address).await;
        let mut log = Log::default();
        for _ in 0..count {
            agent.step(&mut log).await;
        }
        let lines = Lines::default();
        let _follows = lines.follow();
        let start = Instant::now();
        agent.step(&mut log).await;
        let time = start.elapsed();
        tokio::time::resume();
        assert!(time > HOLD + Duration::from_secs(20), "{count}: {time:?}");
        // No answer is a failure too, with its line and a growing wait.
        let state = (agent.failures, lines.count("Infra gave no answer"));
        assert_eq!(state, (1, 1), "{count}");
    }
}

/// As after 90 more days. Only a certificate that ends directly after its renewal is a failure.
#[tokio::test]
async fn a_certificate_that_the_server_accepted_renews_again_without_a_wait() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let new = authority.agent_certificate(&key);
    let answers = vec![expired(), renewal(&new), work(false), expired()];
    let server = start_server(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address).await;
    let mut log = Log::default();
    let mut waits = Vec::new();
    for _ in 0..4 {
        waits.push(agent.step(&mut log).await);
    }
    let zero = Duration::ZERO;
    assert_eq!(waits, [zero, zero, PAUSE, zero]);
}

/// Else the last line of the log is not the state of now: a failure that is over, or an older cause.
#[tokio::test]
async fn the_log_has_one_line_for_each_change() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let new = authority.agent_certificate(&key);
    let of_another_key = authority.agent_certificate(&new_key());
    let away = || refusal(503, "not_ready");
    let unknown = || refusal(403, "identity_unknown");
    // Each answer, how many lines then say: connected, not connected, no new certificate, and the failures in a row.
    let steps = [
        (work(false), [1, 0, 0], 0),
        (work(false), [1, 0, 0], 0),
        (away(), [1, 1, 0], 1),
        (away(), [1, 1, 0], 2),
        (unknown(), [1, 2, 0], 3),
        (work(false), [2, 2, 0], 0),
        (unknown(), [2, 3, 0], 1),
        (work(true), [3, 3, 0], 0),
        (renewal(&of_another_key), [3, 3, 1], 1),
        (work(true), [3, 3, 1], 0),
        (renewal(&new), [3, 3, 1], 0),
        (work(true), [3, 3, 1], 0),
        (renewal(&of_another_key), [3, 3, 2], 1),
    ];
    let steps = steps.map(|(answer, lines, failures)| (answer, (lines, failures)));
    let (answers, expected): (Vec<_>, Vec<_>) = steps.into_iter().unzip();
    let server = start_server(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address).await;
    let (mut log, lines) = (Log::default(), Lines::default());
    let _follows = lines.follow();
    for (number, expected) in expected.into_iter().enumerate() {
        agent.step(&mut log).await;
        let texts = ["is connected", "is not connected", "no new certificate"];
        let state = (texts.map(|text| lines.count(text)), agent.failures);
        assert_eq!(state, expected, "{number}");
    }
    // Without its cause, a line says the same about a refused answer and about a Server that is away.
    for (cause, count) in [
        ("Infra cannot use its database now.", 1),
        ("Infra does not know the identity of this Agent.", 2),
        ("an answer that this Agent does not know (200).", 2),
    ] {
        assert_eq!(lines.count(cause), count, "{cause}");
    }
    lines.assert_has_no_secret(&agent);
}
