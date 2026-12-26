//! The certificate of an Agent: the Server takes only the public key of the request and sets each other field itself.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use uuid::Uuid;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use super::ask_to_join;
use super::join::identity;
use crate::joining::new_proof;
use crate::pretend_agent::{Joined, PretendAgent, SERVER_NAME};
use crate::running_infra::Infra;
use crate::{TestResult, secrets, signed_in_browser};

const DIGITAL_SIGNATURE_ONLY: u16 = 1;
const HOUR: i64 = 60 * 60;

/// The Server set each field, and the certificate is good for this Agent only and never for a Server.
pub fn assert_set_by_the_server(joined: &Joined, identity: Uuid, key: &KeyPair) -> TestResult {
    let (rest, read) = parse_x509_certificate(&joined.certificate)?;
    let (_, authority) = parse_x509_certificate(&joined.authority)?;
    assert!(rest.is_empty(), "bytes after the certificate");
    assert_eq!(read.subject().to_string(), format!("CN={identity}"));
    assert_eq!(read.issuer(), authority.subject());
    let public_key = &read.public_key().subject_public_key.data;
    assert_eq!(**public_key, *key.public_key_raw(), "the key of the Agent");

    let names = read.subject_alternative_name()?.ok_or("no name")?;
    let own_name = format!("urn:infra:agent:{identity}:1");
    assert_eq!(names.value.general_names, [GeneralName::URI(&own_name)]);
    let usage = read.key_usage()?.ok_or("no key usage")?;
    assert_eq!(usage.value.flags, DIGITAL_SIGNATURE_ONLY);
    let uses = read.extended_key_usage()?.ok_or("no use")?.value;
    let other_uses = uses.any
        || uses.server_auth
        || uses.code_signing
        || uses.email_protection
        || uses.time_stamping
        || uses.ocsp_signing
        || !uses.other.is_empty();
    assert!(uses.client_auth && !other_uses, "{uses:?}");
    assert!(!read.is_ca(), "an Agent is no authority");

    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let begin = now - read.validity().not_before.timestamp();
    let end = read.validity().not_after.timestamp() - now;
    // One minute for the time that the join needed.
    assert!((begin - HOUR).abs() <= 60, "it began {begin} s ago");
    assert!((end - 90 * 24 * HOUR).abs() <= 60, "it ends in {end} s");
    let serial = read.raw_serial();
    assert!((8..=20).contains(&serial.len()), "{} bytes", serial.len());

    // The library that both sides use says the same: signed by the authority, for a client and for no Server.
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(joined.authority.clone()))?;
    let roots = Arc::new(roots);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certificate = CertificateDer::from(joined.certificate.clone());
    let as_agent = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone());
    let time = UnixTime::now();
    as_agent
        .build()?
        .verify_client_cert(&certificate, &[], time)?;
    let as_server = WebPkiServerVerifier::builder_with_provider(roots, provider).build()?;
    let name = ServerName::try_from(SERVER_NAME)?;
    let accepted = as_server.verify_server_cert(&certificate, &[], &name, &[], time);
    assert!(accepted.is_err(), "the certificate is good for a Server");
    Ok(())
}

/// A request that asks for the rights of the Server, of an authority and of another Agent.
fn greedy() -> TestResult<CertificateParams> {
    let mut params = CertificateParams::new(vec![SERVER_NAME.to_owned(), "10.1.2.3".to_owned()])?;
    let other_agent = format!("urn:infra:agent:{}:7", Uuid::now_v7());
    params
        .subject_alt_names
        .push(SanType::URI(other_agent.try_into()?));
    params
        .distinguished_name
        .push(DnType::CommonName, "administrator");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::Any,
    ];
    Ok(params)
}

#[tokio::test]
async fn container_the_server_takes_only_the_public_key_of_a_request() -> TestResult {
    let infra = Infra::start("only_the_key").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let agent = PretendAgent::asking_for(&greedy()?)?;
    let answer = ask_to_join(&infra, &agent.body(&proof.token, "web-01")).await?;
    let joined = Joined::read(&answer)?;
    let (id, ..) = identity(&infra, joined.machine_id).await?;
    assert_set_by_the_server(&joined, id, &agent.key)?;
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
