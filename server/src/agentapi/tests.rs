//! Tests of the Agent port with real TLS and without a database: no log and no answer has a part of a join, and what a
//! join keeps until it ends.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, split};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::*;
use crate::machines::{assert_no_secret, authority, join_request, log_of};

/// Sends one join over a connection of its own and gives the text of the answer.
async fn ask(address: &str, authority: &CertificateDer<'static>, body: &str) -> String {
    let head = format!("POST {JOIN_PATH} HTTP/1.1");
    ask_with(address, authority, &head, body).await
}

/// `head` is the first line of the request, and possibly more headers.
async fn ask_with(
    address: &str,
    authority: &CertificateDer<'static>,
    head: &str,
    body: &str,
) -> String {
    let stream = TcpStream::connect(address).await.unwrap();
    let mut stream = shake_hands(stream, authority).await;
    let request = request(head, body);
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut answer = Vec::new();
    // An end without its last message is an end too. The text shows if the answer is complete.
    let _ = stream.read_to_end(&mut answer).await;
    String::from_utf8(answer).unwrap()
}

fn request(head: &str, body: &str) -> String {
    let length = body.len();
    format!("{head}\r\nHost: infra\r\nContent-Length: {length}\r\n\r\n{body}")
}

async fn shake_hands<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    authority: &CertificateDer<'static>,
) -> TlsStream<S> {
    let mut roots = RootCertStore::empty();
    roots.add(authority.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(infra_protocol::SERVER_NAME).unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    connector.connect(name, stream).await.unwrap()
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
    let mut other_name = good.clone();
    other_name["name"] = json!("web 01");
    let join = format!("POST {JOIN_PATH} HTTP/1.1");
    let proof = &request.proof;
    // Not a join, so nothing reads the proof in its address, its header and its body.
    let elsewhere =
        format!("POST /agent/v1/report?proof={proof} HTTP/1.1\r\nAuthorization: Bearer {proof}");
    let log = log_of(async {
        let port = AgentPort::new(pool, authority, TaskTracker::new()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let runs = tokio::spawn(port.serve(listener));
        for (head, body, status, code) in [
            (&join, &good, 503, "not_ready"),
            (&join, &unreadable, 400, "invalid_request"),
            (&join, &other_name, 400, "invalid_request"),
            (&elsewhere, &good, 401, "certificate_required"),
        ] {
            let answer = ask_with(&address, &certificate, head, &body.to_string()).await;
            assert_no_secret(&answer, &secrets);
            assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")), "{code}");
            assert!(answer.contains(code), "{answer}");
        }
        runs.abort();
    })
    .await;
    assert_no_secret(&log, &secrets);
}

/// Ends when the program would wait for so many tasks.
async fn changes_are(changes: &TaskTracker, count: usize) {
    while changes.len() != count {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn wait_for_changes(changes: &TaskTracker, count: usize) {
    let reached = timeout(Duration::from_secs(5), changes_are(changes, count)).await;
    assert!(reached.is_ok(), "{} and not {count}", changes.len());
}

/// It never answers, so each join runs for its 2 s.
async fn silent_database() -> (TcpListener, PgPool) {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let pool = PgPool::connect_lazy(&format!("postgres://infra@127.0.0.1:{port}/infra"));
    (silent, pool.unwrap())
}

#[tokio::test]
async fn a_stop_waits_for_a_join_and_a_join_keeps_its_place_without_its_connection() {
    let (_silent, pool) = silent_database().await;
    let authority = authority();
    let certificate = CertificateDer::from_pem_slice(authority.pem().as_bytes()).unwrap();
    let changes = TaskTracker::new();
    let port = AgentPort::new(pool, authority, changes.clone()).unwrap();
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

/// Without this, a stop between the end of a join and its answer leaves a Machine in Infra that has no identity.
#[tokio::test]
async fn a_stop_waits_until_the_answer_of_a_join_is_written() {
    let (_silent, pool) = silent_database().await;
    let authority = authority();
    let certificate = CertificateDer::from_pem_slice(authority.pem().as_bytes()).unwrap();
    let changes = TaskTracker::new();
    let port = AgentPort::new(pool, authority, changes.clone()).unwrap();
    let place = Arc::new(Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap());
    // Less than an answer, so the Server cannot write all of it before the client reads.
    let (client, server) = duplex(64);
    let connection = tokio::spawn(port.answer(server, place));
    let stream = shake_hands(client, &certificate).await;
    let (mut from_server, mut to_server) = split(stream);
    let head = format!("POST {JOIN_PATH} HTTP/1.1");
    let request = request(&head, &serde_json::to_string(&join_request().0).unwrap());
    let sends = async {
        to_server.write_all(request.as_bytes()).await.unwrap();
        to_server.flush().await.unwrap();
        wait_for_changes(&changes, 2).await;
    };
    // It also reads what TLS sends after the handshake, or the Server waits for that.
    tokio::select! {
        _ = from_server.read_u8() => panic!("an answer before the end of the join"),
        () = sends => {}
    }
    wait_for_changes(&changes, 1).await;
    let is_over = timeout(Duration::from_millis(200), changes_are(&changes, 0)).await;
    assert!(is_over.is_err(), "nothing waits for the answer");
    let mut answer = Vec::new();
    from_server.read_to_end(&mut answer).await.unwrap();
    assert!(answer.starts_with(b"HTTP/1.1 503 "), "another answer");
    connection.await.unwrap();
    assert_eq!(changes.len(), 0, "the connection ended");
}
