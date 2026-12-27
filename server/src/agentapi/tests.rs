//! Tests of the Agent port with real TLS and without a database: no log and no answer has a part of a join, and what a
//! join keeps until it ends.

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

/// Waits until the program would wait for so many tasks.
async fn wait_for_changes(changes: &TaskTracker, count: usize) {
    let is_reached = async {
        while changes.len() != count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let reached = timeout(Duration::from_secs(5), is_reached).await;
    assert!(reached.is_ok(), "{} and not {count}", changes.len());
}

#[tokio::test]
async fn a_stop_waits_for_the_answer_and_a_join_keeps_its_place_without_its_connection() {
    // It never answers, so each join runs for its 2 s.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let database = silent.local_addr().unwrap().port();
    let pool = PgPool::connect_lazy(&format!("postgres://infra@127.0.0.1:{database}/infra"));
    let authority = authority();
    let certificate = CertificateDer::from_pem_slice(authority.pem().as_bytes()).unwrap();
    let changes = TaskTracker::new();
    let port = AgentPort::new(pool.unwrap(), authority, changes.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let body = serde_json::to_string(&join_request().0).unwrap();
    let places = Arc::new(Semaphore::new(1));
    for is_cut_off in [false, true] {
        let place = Arc::new(places.clone().try_acquire_owned().unwrap());
        let connects = async { listener.accept().await.unwrap().0 };
        let answers = async {
            let connection = tokio::spawn(port.clone().answer(connects.await, place));
            // The join, and its connection for the answer.
            wait_for_changes(&changes, 2).await;
            if is_cut_off {
                // As at the end of its 10 s.
                connection.abort();
                assert!(connection.await.is_err_and(|error| error.is_cancelled()));
                assert_eq!(changes.len(), 1, "the join ended with its connection");
                assert_eq!(places.available_permits(), 0, "the join lost its place");
            }
        };
        let (answer, ()) = tokio::join!(ask(&address, &certificate, &body), answers);
        assert_eq!(answer.starts_with("HTTP/1.1 503 "), !is_cut_off, "{answer}");
        wait_for_changes(&changes, 0).await;
        assert_eq!(places.available_permits(), 1);
    }
}
