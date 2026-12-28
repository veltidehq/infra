//! Tests of the connections with a client certificate: which one gets an answer, and that no log has a part of one.

use super::*;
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
        let port = AgentPort::new(pool, authority, TaskTracker::new()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let runs = tokio::spawn(port.serve(listener));
        for path in [WORK_PATH, RENEWAL_PATH, "/agent/v1/do-not-log-me"] {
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
    let port = AgentPort::new(pool, own, TaskTracker::new()).unwrap();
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
