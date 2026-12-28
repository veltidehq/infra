//! Tests of the Agent port with real TLS and without a database: no log and no answer has a part of a join, and what a
//! join keeps until it ends.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, split};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::places::CONNECTIONS;
use super::*;
use crate::machines::{agent_of, assert_no_secret, authority, join_request, log_of};
use tokio::sync::Semaphore;
use tokio::time::timeout;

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
    let stream = shake_hands(stream, authority, None).await;
    say(stream, head, body).await
}

async fn say(mut stream: TlsStream<TcpStream>, head: &str, body: &str) -> String {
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

type Own = (CertificateDer<'static>, PrivateKeyDer<'static>);

async fn shake_hands<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    authority: &CertificateDer<'static>,
    own: Option<Own>,
) -> TlsStream<S> {
    let mut roots = RootCertStore::empty();
    roots.add(authority.clone()).unwrap();
    let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let config = match own {
        Some((certificate, key)) => builder.with_client_auth_cert(vec![certificate], key),
        None => Ok(builder.with_no_client_auth()),
    };
    let config = config.unwrap();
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
    let stream = shake_hands(client, &certificate, None).await;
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

/// Gives silent connections without an end, and counts them.
struct SilentClients(
    Arc<std::sync::atomic::AtomicUsize>,
    Vec<tokio::io::DuplexStream>,
);

impl Listener for SilentClients {
    type Io = tokio::io::DuplexStream;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, ()) {
        tokio::time::sleep(Duration::from_millis(1)).await;
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (client, server) = duplex(64);
        self.1.push(client);
        (server, ())
    }

    fn local_addr(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Else each silent client costs an open socket of the program, and the web interface can get none.
#[tokio::test(start_paused = true)]
async fn the_port_takes_no_connection_without_a_place() {
    let (_silent, pool) = silent_database().await;
    let port = AgentPort::new(pool, authority(), TaskTracker::new()).unwrap();
    let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let runs = tokio::spawn(port.serve(SilentClients(taken.clone(), Vec::new())));
    tokio::time::sleep(CONNECTION_LIMIT / 2).await;
    assert_eq!(
        taken.load(std::sync::atomic::Ordering::Relaxed),
        CONNECTIONS
    );
    tokio::time::sleep(CONNECTION_LIMIT).await;
    assert_eq!(
        taken.load(std::sync::atomic::Ordering::Relaxed),
        2 * CONNECTIONS
    );
    runs.abort();
}
