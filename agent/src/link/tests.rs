//! Tests of the connection with real TLS: who gets the request, and what the Agent says about each answer.

mod of_an_agent;

use infra_protocol::{PROTOCOL_VERSION, SERVER_NAME};
use rcgen::{ExtendedKeyUsagePurpose, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::*;
use crate::pretend_server::{
    Answer, Authority, PretendServer, Shown, assert_nobody_connected, http, new_key,
};

const PROOF: &str = "a proof";

fn request() -> JoinRequest {
    JoinRequest {
        protocol_version: PROTOCOL_VERSION,
        proof: PROOF.to_owned(),
        certificate_request: "a request".to_owned(),
        name: "web-01".to_owned(),
        hardware_id: None,
    }
}

async fn ask(server: &PretendServer, authority: &Authority) -> Result<JoinAnswer, Error> {
    ask_with(server, &authority.fingerprint()).await
}

async fn ask_with(server: &PretendServer, fingerprint: &Fingerprint) -> Result<JoinAnswer, Error> {
    let answer = join(&server.address, fingerprint, &request(), Limits::default()).await;
    answer.inspect_err(assert_shows_no_proof)
}

fn assert_shows_no_proof(error: &Error) {
    let said = format!("{error} {error:?}");
    assert!(!said.contains(PROOF), "{said}");
}

/// The Agent stops at this Server and sends nothing.
async fn assert_no_byte(name: &str, authority: &Authority, shown: Shown) {
    assert_no_byte_with(name, &authority.fingerprint(), shown).await;
}

async fn assert_no_byte_with(name: &str, fingerprint: &Fingerprint, shown: Shown) {
    let server = PretendServer::start(shown, |_| Answer::End).await;
    let error = ask_with(&server, fingerprint).await.err().unwrap();
    assert!(matches!(error, Error::NotTheServer), "{name}: {error:?}");
    assert!(!error.has_possibly_joined(), "{name}");
    assert_eq!(server.received.await.unwrap(), b"", "{name}");
}

#[tokio::test]
async fn another_authority_gets_no_byte_of_the_request() {
    let authority = Authority::new();
    let other = Authority::new();
    assert_no_byte("another authority", &authority, Shown::by(&other)).await;
    // The true authority beside the certificate of another one, and a chain without the authority.
    let mut mixed = Shown::by(&other);
    mixed.chain[1] = authority.certificate.der().clone();
    assert_no_byte("a mixed chain", &authority, mixed).await;
    // Everybody can see the certificate of the true authority and show it behind an own chain that is complete.
    let mut both = Shown::by(&other);
    both.chain.push(authority.certificate.der().clone());
    assert_no_byte("both authorities", &authority, both).await;
    let mut alone = Shown::by(&authority);
    alone.chain.truncate(1);
    assert_no_byte("no authority", &authority, alone).await;
    // Somebody can make an authority whose fingerprint is the same in a part, so each byte counts.
    for place in 0..32 {
        let mut almost = authority.fingerprint();
        almost[place] ^= 1;
        let name = format!("another byte {place}");
        assert_no_byte_with(&name, &almost, Shown::by(&authority)).await;
    }

    // The control: the Server that made the proof gets the request, so each check above can fail.
    let server = PretendServer::start(Shown::by(&authority), |_| Answer::End).await;
    let error = ask(&server, &authority).await.err().unwrap();
    assert!(matches!(error, Error::NoAnswer(_)), "{error:?}");
    let received = server.received.await.unwrap();
    assert!(received.starts_with(b"POST /agent/v1/join HTTP/1.1\r\n"));
}

#[tokio::test]
async fn the_true_certificates_with_another_key_get_no_byte() {
    let authority = Authority::new();
    for (name, key) in [
        ("the same curve", new_key()),
        (
            "another curve",
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
        ),
    ] {
        let shown = Shown {
            key,
            ..Shown::by(&authority)
        };
        assert_no_byte(name, &authority, shown).await;
    }
}

#[tokio::test]
async fn the_certificate_of_an_agent_is_no_server() {
    use ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};
    let authority = Authority::new();
    for (name, names, key_use) in [
        ("an Agent", &["agent.example"][..], ClientAuth),
        ("an Agent with the name", &[SERVER_NAME], ClientAuth),
        ("a Server with another name", &["127.0.0.1"], ServerAuth),
    ] {
        let key = new_key();
        let own = authority.sign(&key, names, key_use);
        let mut shown = Shown::by(&authority);
        shown.chain[0] = own;
        shown.key = key;
        assert_no_byte(name, &authority, shown).await;
    }
    // The authority itself is no Server either.
    let mut shown = Shown::by(&authority);
    shown.chain.remove(0);
    assert_no_byte("the authority", &authority, shown).await;
}

#[tokio::test]
async fn an_older_tls_gets_no_byte() {
    let authority = Authority::new();
    let shown = Shown {
        version: &rustls::version::TLS12,
        ..Shown::by(&authority)
    };
    let server = PretendServer::start(shown, |_| Answer::End).await;
    let error = ask(&server, &authority).await.err().unwrap();
    assert!(matches!(error, Error::NoConnection(_)), "{error:?}");
    assert_eq!(server.received.await.unwrap(), b"");
}

#[tokio::test]
async fn each_answer_has_its_sentence() {
    let refusal = |code: &str| json!({"error": {"code": code}}).to_string();
    let good = json!({"machine_id": "an ID", "certificate": "one", "certificate_authority": "two"});
    let mut unknown_field = good.clone();
    unknown_field["later"] = json!(1);
    let elsewhere = "HTTP/1.1 307 X\r\nLocation: https://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n";
    for (answer, said, has_possibly_joined) in [
        (http(403, &refusal("proof_ended")), "ended", false),
        (http(403, &refusal("proof_withdrawn")), "withdrew", false),
        (http(403, &refusal("proof_unknown")), "does not know", false),
        (http(400, &refusal("invalid_request")), "(400)", false),
        (
            http(503, &refusal("not_ready")),
            "Infra cannot use its database now.",
            true,
        ),
        (http(502, "<h1>Bad Gateway</h1>"), "(502)", true),
        (http(201, &unknown_field.to_string()), "(201)", true),
        (http(201, "no JSON"), "(201)", true),
        (http(200, &good.to_string()), "(200)", true),
        (elsewhere.to_owned(), "(307)", true),
        (http(201, &"x".repeat(ANSWER_LIMIT + 1)), "(201)", true),
        ("HTTP/1.1 201 X\r\nContent-Le".to_owned(), "no answer", true),
    ] {
        let authority = Authority::new();
        let server = PretendServer::start(Shown::by(&authority), |_| Answer::Text(answer)).await;
        let error = ask(&server, &authority).await.err().unwrap();
        assert!(error.to_string().contains(said), "{said}: {error}");
        assert_eq!(error.has_possibly_joined(), has_possibly_joined, "{said}");
        // A second request after a lost answer would add a second Machine.
        assert_nobody_connected(&server.port);
    }
    let authority = Authority::new();
    let answer = http(201, &good.to_string());
    let server = PretendServer::start(Shown::by(&authority), |_| Answer::Text(answer)).await;
    assert_eq!(ask(&server, &authority).await.unwrap().machine_id, "an ID");
}

/// The clock jumps when nothing else can happen.
#[tokio::test(start_paused = true)]
async fn a_server_that_is_silent_gives_up_the_connection_after_10_s() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let text = silent.local_addr().unwrap().to_string();
    let address = Address::read(&text).unwrap();
    let start = Instant::now();
    let error = join(&address, &[0; 32], &request(), Limits::default()).await;
    let error = error.err().unwrap();
    assert_shows_no_proof(&error);
    assert_eq!(start.elapsed().as_secs(), 10);
    assert!(!error.has_possibly_joined());
    assert!(error.to_string().contains(&text), "{error}");
}

async fn assert_ends_after_30_s(answer: Answer) {
    let authority = Authority::new();
    // Real time until the request is there. Then the clock jumps to the next limit.
    let server = PretendServer::start(Shown::by(&authority), |_| {
        tokio::time::pause();
        answer
    })
    .await;
    let start = Instant::now();
    let error = ask(&server, &authority).await.err().unwrap();
    assert!(matches!(error, Error::NoAnswer(_)), "{error:?}");
    let address = server.address.to_string();
    assert!(error.to_string().contains(&address), "{error}");
    let seconds = start.elapsed().as_secs_f32();
    assert!((29.0..31.0).contains(&seconds), "{seconds} s");
}

#[tokio::test]
async fn an_answer_that_never_comes_ends_the_join_after_30_s() {
    assert_ends_after_30_s(Answer::Silence).await;
}

/// The limit is for all of the answer, and not for each part of it.
#[tokio::test]
async fn an_answer_that_comes_slowly_ends_the_join_after_30_s() {
    let begin = "HTTP/1.1 201 X\r\nContent-Length: 100\r\n\r\n".to_owned();
    assert_ends_after_30_s(Answer::Slow(begin)).await;
}

#[test]
fn an_address_is_only_a_host_and_a_port() {
    for good in [
        "infra.example:8443",
        "infra.example:443",
        "10.1.2.3:9443",
        "[2001:db8::1]:8443",
    ] {
        assert_eq!(Address::read(good).unwrap().to_string(), good);
    }
    for bad in [
        "",
        "infra.example",
        "infra.example:",
        "infra.example:0",
        "infra.example:99999",
        "infra.example:+1",
        ":8443",
        "https://infra.example:8443",
        "infra.example:8443/agent",
        "infra.example/a:8443",
        "infra.example\\a:8443",
        "/infra.example:8443",
        "//infra.example:8443",
        "\\infra.example:8443",
        "infra.example?a:8443",
        "infra.example#a:8443",
        "somebody@infra.example:8443",
        "infra.example:8443 ",
        "infra\n.example:8443",
    ] {
        assert!(Address::read(bad).is_none(), "{bad:?}");
    }
}
