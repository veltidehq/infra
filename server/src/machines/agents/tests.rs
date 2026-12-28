//! Tests of the identity check and the renewal without a database. `server/tests/agents/` has the ones with one.

use rcgen::PKCS_ECDSA_P384_SHA384;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::net::TcpListener;
use tokio::time::{Duration, Instant};
use x509_parser::time::ASN1Time;

use super::super::certificates::AgentKey;
use super::super::certificates::tests::{authority, request_with};
use super::super::client_certificate::AgentName;
use super::super::join::tests::{assert_no_secret, log_of};
use super::*;

const NAME: AgentName = AgentName {
    identity: Uuid::from_u128(7),
    generation: 3,
};

fn read(pem: &str) -> ClientCertificate {
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    ClientCertificate::read(&der).unwrap()
}

fn shown_by(authority: &OpenAuthority) -> ClientCertificate {
    let key = AgentKey::read(&request_with(&PKCS_ECDSA_P384_SHA384)).unwrap();
    let pem = authority.sign_agent(&key, NAME.identity, NAME.generation);
    read(&pem.unwrap())
}

#[tokio::test]
async fn a_database_that_is_away_or_silent_gives_not_ready_in_time() {
    let away = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ports = [&away, &silent].map(|one| one.local_addr().unwrap().port());
    drop(away);
    let shown = shown_by(&authority());
    for port in ports {
        let pool = PgPool::connect_lazy(&format!("postgres://infra@127.0.0.1:{port}/infra"));
        let begin = Instant::now();
        let error = identify(&pool.unwrap(), &shown).await.err().unwrap();
        assert!(matches!(error, Error::Database(_)), "{error}");
        assert!(begin.elapsed() < Duration::from_secs(4));
    }
}

#[test]
fn a_renewal_keeps_the_name_the_key_and_the_begin() {
    let authority = authority();
    let mut shown = shown_by(&authority);
    assert!(!shown.has_ended() && !shown.is_renewal_due());
    // Else a new begin date is the same one, because both certificates are of this second.
    shown.begin = ASN1Time::from_timestamp(0).unwrap();
    let renewed = read(
        &renew(&authority, Uuid::now_v7(), &shown)
            .unwrap()
            .certificate,
    );
    assert_eq!(renewed.name, Some(NAME));
    assert!(renewed.public_key == shown.public_key, "another key");
    assert_eq!(renewed.begin, shown.begin);
    assert!(!renewed.is_renewal_due());
}

/// The Server shows only INFO and above without another setting, and a renewal has no other trace.
#[tokio::test]
async fn the_log_has_each_renewal_and_each_unknown_identity_and_no_certificate() {
    let authority = authority();
    let shown = shown_by(&authority);
    let machine = Uuid::now_v7();
    let mut certificate = String::new();
    let log = log_of(async {
        certificate = renew(&authority, machine, &shown).unwrap().certificate;
    })
    .await;
    let lines = certificate.lines().filter(|line| line.len() == 64);
    let lines: Vec<_> = lines.map(str::to_owned).collect();
    assert!(!lines.is_empty(), "no whole line of the certificate");
    assert_no_secret(&log, &lines);
    let has = |level: &str, text: &str| {
        let mut lines = log.lines();
        lines.any(|line| line.contains(level) && line.contains(text))
    };
    assert!(has(" INFO ", &machine.to_string()), "no renewal");

    let mut without_a_name = shown;
    without_a_name.name = None;
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let log = log_of(async {
        let error = identify(&pool, &without_a_name).await.err();
        assert!(matches!(error, Some(Error::IdentityUnknown)));
    })
    .await;
    assert!(log.lines().any(|line| line.contains(" WARN ")), "no line");
}
