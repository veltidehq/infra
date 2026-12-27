//! Tests of the Agent port with real TLS and without a database: no log and no answer has a part of a join.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use super::*;
use crate::machines::{assert_no_secret, authority, join_request, log_of};

/// Sends one join over a connection of its own and gives the text of the answer.
async fn ask(address: &str, authority: &CertificateDer<'static>, body: &str) -> String {
    let mut roots = RootCertStore::empty();
    roots.add(authority.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(infra_protocol::SERVER_NAME).unwrap();
    let stream = TcpStream::connect(address).await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector.connect(name, stream).await.unwrap();
    let length = body.len();
    let request =
        format!("POST {JOIN_PATH} HTTP/1.1\r\nHost: infra\r\nContent-Length: {length}\r\n\r\n");
    stream.write_all((request + body).as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut answer = Vec::new();
    // An end without its last message is an end too. The text shows if the answer is complete.
    let _ = stream.read_to_end(&mut answer).await;
    String::from_utf8(answer).unwrap()
}

#[tokio::test]
async fn no_log_and_no_answer_has_a_part_of_a_join() {
    let (request, secrets) = join_request();
    let authority = authority();
    let certificate = CertificateDer::from_pem_slice(authority.pem().as_bytes()).unwrap();
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let good = serde_json::to_value(&request).unwrap();
    let mut unreadable = good.clone();
    unreadable["protocol_version"] = json!("1");
    let log = log_of(async {
        let port = AgentPort::new(pool, authority, TaskTracker::new()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let runs = tokio::spawn(port.serve(listener));
        for (body, status, code) in [
            (good, 503, "not_ready"),
            (unreadable, 400, "invalid_request"),
        ] {
            let answer = ask(&address, &certificate, &body.to_string()).await;
            assert_no_secret(&answer, &secrets);
            assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")), "{code}");
            assert!(answer.contains(code), "{answer}");
        }
        runs.abort();
    })
    .await;
    assert_no_secret(&log, &secrets);
}
