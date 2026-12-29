//! Tests of the requests of an Agent that joined: who gets them, and which answers it refuses.

use infra_protocol::PROTOCOL_VERSION;
use rustls::HandshakeKind;

use super::*;
use crate::pretend_server::ServerOfAgents;

/// An Agent of `authority` that connects to this address.
fn link(authority: &Authority, address: &Address) -> Link {
    let identity = authority.identity(&new_key(), address).open().unwrap();
    Link::new(identity, Limits::of_an_agent()).unwrap()
}

fn request(request_number: u64) -> AgentRequest {
    AgentRequest {
        protocol_version: PROTOCOL_VERSION,
        session_id: "an ID".to_owned(),
        request_number,
    }
}

#[tokio::test]
async fn an_agent_sends_its_requests_only_to_its_server() {
    let authority = Authority::new();
    let other = PretendServer::start(Shown::by(&Authority::new()), |_| Answer::End).await;
    let error = link(&authority, &other.address)
        .ask_for_work(&request(1))
        .await;
    assert!(matches!(error.err(), Some(Error::NotTheServer)));
    assert_eq!(other.received.await.unwrap(), b"");

    // The control: its own Server gets one request on each connection, with the certificate.
    let answers = [
        json!({"operation": null, "is_renewal_due": true}),
        json!({"certificate": "one"}),
    ];
    let answers = answers.map(|answer| Answer::Text(http(200, &answer.to_string())));
    let server = ServerOfAgents::start(&authority, answers.into());
    let link = link(&authority, &server.address);
    assert!(link.ask_for_work(&request(1)).await.unwrap().is_renewal_due);
    assert_eq!(link.renew(&request(2)).await.unwrap().certificate, "one");
    let heard = server.heard.await.unwrap();
    for (heard, (path, number)) in heard
        .iter()
        .zip([("/agent/v1/work", 1), ("/agent/v1/renewal", 2)])
    {
        assert!(heard.certificate.is_some(), "{path}");
        // A session that continues has no new check of the two certificates.
        assert_eq!(heard.handshake, Some(HandshakeKind::Full), "{path}");
        let said = String::from_utf8_lossy(&heard.said);
        assert!(
            said.starts_with(&format!("POST {path} HTTP/1.1\r\n")),
            "{said}"
        );
        let body =
            format!(r#"{{"protocol_version":1,"session_id":"an ID","request_number":{number}}}"#);
        assert!(said.ends_with(&body), "{said}");
    }
}

#[tokio::test]
async fn an_agent_refuses_each_other_answer() {
    let refusal = |code: &str| json!({"error": {"code": code}}).to_string();
    let good = json!({"operation": null, "is_renewal_due": false}).to_string();
    let too_long = good.clone() + &" ".repeat(64 * 1024);
    for (answer, said) in [
        (http(401, &refusal("certificate_expired")), "ended"),
        (http(403, &refusal("identity_unknown")), "the identity"),
        (
            http(403, &refusal("identity_revoked")),
            "Somebody revoked this Agent in Infra. The README of Infra says how to join again.",
        ),
        (
            http(403, &refusal("identity_conflict")),
            "Two Agents use this identity, so Infra accepts nothing from them. The README of Infra says how to join again.",
        ),
        (
            http(409, &refusal("session_unknown")),
            "Infra does not know the session of this Agent, so the Agent opens a new one.",
        ),
        (
            http(409, &refusal("session_replaced")),
            "Infra has a newer session with the identity of this Agent.",
        ),
        (http(403, &refusal("other_machine")), "another Machine"),
        (http(503, &refusal("not_ready")), "database"),
        (
            http(404, &refusal("not_found")),
            "refused the request (404)",
        ),
        (http(201, &good), "(201)"),
        (http(200, "[null, false]"), "(200)"),
        (http(200, &too_long), "(200)"),
    ] {
        let authority = Authority::new();
        let server = ServerOfAgents::start(&authority, vec![Answer::Text(answer)]);
        let error = link(&authority, &server.address)
            .ask_for_work(&request(1))
            .await;
        let error = error.err().unwrap().to_string();
        assert!(error.contains(said), "{said}: {error}");
    }
}

/// The long wait for an answer is not one for a connection. The clock jumps when nothing else can happen.
#[tokio::test(start_paused = true)]
async fn an_agent_gives_up_a_silent_connection_after_10_s() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Address::read(&silent.local_addr().unwrap().to_string()).unwrap();
    let link = link(&Authority::new(), &address);
    let start = Instant::now();
    let error = link.ask_for_work(&request(1)).await.err().unwrap();
    assert!(matches!(error, Error::NoConnection(_)), "{error:?}");
    assert_eq!(start.elapsed().as_secs(), 10);
}

/// Longer than the 60 s for which the Server holds a request.
#[tokio::test]
async fn an_agent_waits_90_s_for_an_answer() {
    let authority = Authority::new();
    let server = PretendServer::start(Shown::by(&authority), |_| {
        tokio::time::pause();
        Answer::Silence
    })
    .await;
    let link = link(&authority, &server.address);
    let start = Instant::now();
    let error = link.ask_for_work(&request(1)).await.err().unwrap();
    assert!(matches!(error, Error::NoAnswer(_)), "{error:?}");
    let seconds = start.elapsed().as_secs_f32();
    assert!((89.0..91.0).contains(&seconds), "{seconds} s");
}
