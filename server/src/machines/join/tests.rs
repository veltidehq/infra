//! Tests of a join without a database: its answer comes in time, and the log has nothing of its request.

use std::io::{self, Read};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::PKCS_ECDSA_P384_SHA384;
use tokio::net::TcpListener;
use tokio::time::Instant;
use tracing_subscriber::filter::LevelFilter;

use super::super::certificates::tests::{authority, request_with};
use super::*;

const HARDWARE_ID: &str = "4c4c4544-0042-3510-8052-b4c04f4d3432";

/// A join that Infra can read, and each text of it that no log can have.
pub fn join_request() -> (JoinRequest, Vec<String>) {
    let [fingerprint, secret] = [[7; 32], [9; 32]].map(|part| URL_SAFE_NO_PAD.encode(part));
    let certificate_request = request_with(&PKCS_ECDSA_P384_SHA384);
    let lines = certificate_request.lines().filter(|line| line.len() == 64);
    let mut secrets: Vec<_> = lines.map(str::to_owned).collect();
    assert!(!secrets.is_empty(), "no whole line of the request");
    secrets.push(secret.clone());
    let request = JoinRequest {
        protocol_version: infra_protocol::PROTOCOL_VERSION,
        proof: format!("infra-agent.{fingerprint}.{secret}"),
        certificate_request,
        name: "web-01".to_owned(),
        hardware_id: Some(HARDWARE_ID.to_owned()),
    };
    secrets.push(HARDWARE_ID.to_owned());
    (request, secrets)
}

/// Runs `work` and gives all that this thread logs in that time.
/// NOTE: only with nextest, as each test that follows the log: one process for each test.
pub async fn log_of(work: impl Future<Output = ()>) -> String {
    let (mut log, writer) = io::pipe().unwrap();
    // Reads at once, because a full pipe stops the writer.
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        log.read_to_string(&mut text).map(|_| text)
    });
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(LevelFilter::TRACE)
        .with_ansi(false)
        .with_writer(Arc::new(writer))
        .finish();
    let follows = tracing::subscriber::set_default(subscriber);
    work.await;
    tracing::trace!("the end of the test");
    drop(follows);
    let text = reader.join().unwrap().unwrap();
    assert!(text.contains("the end of the test"), "no log");
    text
}

/// The messages give only the position, because CodeQL refuses a secret in the output of a test too.
pub fn assert_no_secret(text: &str, secrets: &[String]) {
    for (position, secret) in secrets.iter().enumerate() {
        assert!(!text.contains(secret), "there is secret {position}");
    }
}

/// The Agent waits for its answer, and the connection has only 10 s for all.
#[tokio::test(start_paused = true)]
async fn a_join_ends_in_time_when_the_database_is_away_or_silent() {
    let (request, secrets) = join_request();
    let authority = authority();
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    let log = log_of(async {
        for port in [1, silent_port] {
            let pool = PgPool::connect_lazy(&format!("postgres://infra@127.0.0.1:{port}/infra"));
            let start = Instant::now();
            let joined = join(&pool.unwrap(), &authority, &request).await;
            assert!(matches!(joined, Err(Error::Database(_))), "port {port}");
            assert!(start.elapsed() < Duration::from_millis(2400));
        }
    })
    .await;
    assert_no_secret(&log, &secrets);
}
