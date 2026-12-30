//! Tests of the connections with a client certificate: which one gets an answer, and that no log has a part of one.

use infra_protocol::{RENEWAL_PATH, REPORT_PATH, WORK_PATH};
use rustls::HandshakeKind;

use super::*;
use crate::agentapi::places::CONNECTIONS_OF_AN_AGENT;
use crate::machines::ended;

#[tokio::test]
async fn no_log_and_no_answer_has_a_part_of_the_request_of_an_agent() {
    let authority = authority();
    let certificate = CertificateDer::from_pem_slice(authority.pem().as_bytes()).unwrap();
    let (own, key) = agent_of(&authority);
    // A port that no database has, so each request gets as far as the question about the identity.
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let encoded = |bytes: &[u8]| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    };
    let marked = "do-not-log-me".to_owned();
    let secrets = [marked.clone(), encoded(&own), encoded(key.secret_der())];
    let body = json!({"protocol_version": 1, "later": marked}).to_string();
    let log = log_of(async {
        let port =
            AgentPort::new(pool.clone(), jobs(&pool), authority, TaskTracker::new()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let runs = tokio::spawn(port.serve(listener));
        for path in [
            WORK_PATH,
            REPORT_PATH,
            RENEWAL_PATH,
            "/agent/v1/do-not-log-me",
        ] {
            let stream = TcpStream::connect(&address).await.unwrap();
            let own = Some((own.clone(), key.clone_key()));
            let stream = shake_hands(stream, &certificate, own).await;
            let head = format!("POST {path} HTTP/1.1\r\nAuthorization: {marked}");
            let answer = say(stream, &head, &body).await;
            assert!(answer.starts_with("HTTP/1.1 503 "), "{path}: {answer}");
            assert_no_secret(&answer, &secrets);
        }
        runs.abort();
    })
    .await;
    assert_no_secret(&log, &secrets);
}

/// `server/tests/agents/certificate.rs` has each other cause, and a database.
#[tokio::test]
async fn a_copied_or_foreign_certificate_gets_no_answer() {
    let own = authority();
    let certificate = CertificateDer::from_pem_slice(own.pem().as_bytes()).unwrap();
    let (good, key) = agent_of(&own);
    let (foreign, other_key) = agent_of(&authority());
    let shown = [
        ("good", (good.clone(), key), true),
        ("a copy", (good, other_key.clone_key()), false),
        ("another authority", (foreign, other_key), false),
        ("ended", ended(&own, false), true),
        ("of a Server, ended", ended(&own, true), false),
    ];
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let port = AgentPort::new(pool.clone(), jobs(&pool), own, TaskTracker::new()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let runs = tokio::spawn(port.serve(listener));
    for (name, shown, has_answer) in shown {
        let stream = TcpStream::connect(address).await.unwrap();
        let stream = shake_hands(stream, &certificate, Some(shown)).await;
        let head = format!("POST {RENEWAL_PATH} HTTP/1.1");
        let answer = say(stream, &head, r#"{"protocol_version":1}"#).await;
        assert_eq!(!answer.is_empty(), has_answer, "{name}: {answer}");
    }
    runs.abort();
}

/// A session that continues skips the check of the certificate. The setting is the same for each connection.
#[tokio::test]
async fn no_connection_continues_an_older_one() {
    let authority = authority();
    let certificate = CertificateDer::from_pem_slice(authority.pem().as_bytes()).unwrap();
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let port = AgentPort::new(pool.clone(), jobs(&pool), authority, TaskTracker::new()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let runs = tokio::spawn(port.serve(listener));
    let settings = settings(&certificate, None);
    for number in [1, 2, 3] {
        let stream = TcpStream::connect(address).await.unwrap();
        let stream = shake_hands_with(stream, settings.clone()).await;
        let kind = stream.get_ref().1.handshake_kind();
        assert_eq!(kind, Some(HandshakeKind::Full), "connection {number}");
        // It reads to the end, so the client has each ticket for a next session.
        let answer = say(stream, &format!("POST {WORK_PATH} HTTP/1.1"), "").await;
        assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
    }
    runs.abort();
}

/// Else one Agent can start joins without a limit: each connection ends, and its join goes on.
#[tokio::test]
async fn a_join_with_a_certificate_keeps_a_place_of_its_agent() {
    let (_silent, pool) = silent_database().await;
    let authority = authority();
    let certificate = CertificateDer::from_pem_slice(authority.pem().as_bytes()).unwrap();
    let own = agent_of(&authority);
    let name = ClientCertificate::read(&own.0).unwrap().name;
    let changes = TaskTracker::new();
    let port = AgentPort::new(pool.clone(), jobs(&pool), authority, changes.clone()).unwrap();
    let others: Vec<_> = (1..CONNECTIONS_OF_AN_AGENT)
        .map(|_| port.places.of_agent(name).unwrap())
        .collect();
    let place = Arc::new(Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap());
    let (client, server) = duplex(64 * 1024);
    let connection = tokio::spawn(port.clone().answer(server, place));
    let mut stream = shake_hands(client, &certificate, Some(own)).await;
    let body = serde_json::to_string(&join_request().0).unwrap();
    let request = request(&format!("POST {JOIN_PATH} HTTP/1.1"), &body);
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    wait_for_changes(&changes, 2).await;
    connection.abort();
    assert!(connection.await.is_err_and(|error| error.is_cancelled()));
    assert!(
        port.places.of_agent(name).is_none(),
        "the join has no place"
    );
    wait_for_changes(&changes, 0).await;
    assert!(port.places.of_agent(name).is_some(), "the place stays");
    drop(others);
}
