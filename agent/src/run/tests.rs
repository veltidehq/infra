//! Tests of the waits, and of each step with a pretend Server. `server/tests/agent_service/` has the real program.

use rcgen::KeyPair;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde_json::json;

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
    let mut agent = agent(&place, &authority, &key, &nobody);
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

/// An Agent that joined a pretend Server with these answers.
fn agent(place: &Place, authority: &Authority, key: &KeyPair, server: &Address) -> Agent {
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
    let server = ServerOfAgents::start(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address);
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
    assert_eq!(agent.step(&mut log).await, PAUSE);
    let heard = server.heard.await.unwrap();
    for (number, heard) in heard.iter().enumerate() {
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
    let server = ServerOfAgents::start(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address);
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
    // Else the last line about the connection still says that it works, while each renewal fails.
    assert_eq!(lines.count("not connected"), 1);
    lines.assert_has_no_secret(&agent);
}

/// As after 90 more days. Only a certificate that ends directly after its renewal is a failure.
#[tokio::test]
async fn a_certificate_that_the_server_accepted_renews_again_without_a_wait() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let new = authority.agent_certificate(&key);
    let answers = vec![expired(), renewal(&new), work(false), expired()];
    let server = ServerOfAgents::start(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address);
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
    // Each answer, and how many lines then say: connected, not connected, no new certificate.
    let steps = [
        (work(false), [1, 0, 0]),
        (work(false), [1, 0, 0]),
        (away(), [1, 1, 0]),
        (away(), [1, 1, 0]),
        (unknown(), [1, 2, 0]),
        (work(false), [2, 2, 0]),
        (unknown(), [2, 3, 0]),
        (work(true), [3, 3, 0]),
        (renewal(&of_another_key), [3, 3, 1]),
        (work(true), [3, 3, 1]),
        (renewal(&new), [3, 3, 1]),
        (work(true), [3, 3, 1]),
        (renewal(&of_another_key), [3, 3, 2]),
    ];
    let (answers, expected): (Vec<_>, Vec<_>) = steps.into_iter().unzip();
    let server = ServerOfAgents::start(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address);
    let (mut log, lines) = (Log::default(), Lines::default());
    let _follows = lines.follow();
    for (number, expected) in expected.into_iter().enumerate() {
        agent.step(&mut log).await;
        let texts = ["is connected", "is not connected", "no new certificate"];
        assert_eq!(texts.map(|text| lines.count(text)), expected, "{number}");
    }
    lines.assert_has_no_secret(&agent);
}

/// This version can do no operation, also one that it knows.
#[tokio::test]
async fn an_operation_is_refused() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let reboot = json!({"operation": "reboot", "is_renewal_due": false});
    let answer = Answer::Text(http(200, &reboot.to_string()));
    let server = ServerOfAgents::start(&authority, vec![answer]);
    let mut agent = agent(&place, &authority, &key, &server.address);
    let wait = agent.step(&mut Log::default()).await;
    assert!(wait >= HALF_A_SECOND && agent.failures == 1);
}
