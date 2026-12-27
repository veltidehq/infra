//! Tests of a join without a database: its answer comes in time.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::PKCS_ECDSA_P384_SHA384;
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::super::certificates::tests::{authority, request_with};
use super::*;

/// The Agent waits for its answer, and the connection has only 10 s for all.
#[tokio::test(start_paused = true)]
async fn a_join_ends_in_time_when_the_database_is_away_or_silent() {
    let part = URL_SAFE_NO_PAD.encode([7; 32]);
    let request = JoinRequest {
        protocol_version: infra_protocol::PROTOCOL_VERSION,
        proof: format!("infra-agent.{part}.{part}"),
        certificate_request: request_with(&PKCS_ECDSA_P384_SHA384),
        name: "web-01".to_owned(),
    };
    let authority = authority();
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for port in [1, silent.local_addr().unwrap().port()] {
        let pool = PgPool::connect_lazy(&format!("postgres://infra@127.0.0.1:{port}/infra"));
        let start = Instant::now();
        let joined = join(&pool.unwrap(), &authority, &request).await;
        assert!(matches!(joined, Err(Error::Database(_))), "port {port}");
        assert!(start.elapsed() < Duration::from_millis(2400));
    }
}
