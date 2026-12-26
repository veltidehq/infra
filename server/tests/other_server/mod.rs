//! A Server that is not the one that made the proof. It keeps each byte that an Agent sends after the handshake.

use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P384_SHA384,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::{default_provider, sign::any_ecdsa_type};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::pretend_agent::SERVER_NAME;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The Agent gives a connection 10 s and all of a join 30 s.
const AGENT_LIMIT: Duration = Duration::from_secs(40);
/// An Agent that sends its request does it directly after the handshake.
const REQUEST_LIMIT: Duration = Duration::from_secs(5);

/// The certificates that a Server shows, its own one first, and the key that it has.
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: KeyPair,
}

impl Identity {
    /// All that a true Server has, from another authority.
    pub fn of_another_authority() -> TestResult<Self> {
        let mut authority = CertificateParams::default();
        authority.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        authority.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let authority_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let certificate = authority.self_signed(&authority_key)?.der().clone();
        let issuer = Issuer::new(authority, authority_key);

        let mut own = CertificateParams::new(vec![SERVER_NAME.to_owned()])?;
        own.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        own.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let own = own.signed_by(&key, &issuer)?.der().clone();
        let chain = vec![own, certificate];
        Ok(Self { chain, key })
    }
}

/// `None` when nobody connected. An empty text when the Agent stopped at the handshake.
type Received = Option<Vec<u8>>;

/// Waits for one Agent.
pub struct OtherServer {
    pub address: String,
    received: JoinHandle<Result<Received, String>>,
}

impl OtherServer {
    /// NOTE: does not check that the key belongs to the certificate, because a thief of certificates has another key.
    pub async fn start(identity: &Identity) -> TestResult<Self> {
        let key = PrivatePkcs8KeyDer::from(identity.key.serialize_der());
        let key = any_ecdsa_type(&PrivateKeyDer::from(key))?;
        let shown = CertifiedKey::new(identity.chain.clone(), key);
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(shown)));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?.to_string();
        let received = tokio::spawn(async move {
            let Ok(accepted) = timeout(AGENT_LIMIT, listener.accept()).await else {
                return Ok(None);
            };
            let (stream, _) = accepted.map_err(|error| error.to_string())?;
            let mut said = Vec::new();
            // An Agent that refuses this Server ends the handshake, or closes the connection directly after it.
            if let Ok(Ok(mut stream)) = timeout(AGENT_LIMIT, acceptor.accept(stream)).await {
                let _ = timeout(REQUEST_LIMIT, stream.read_to_end(&mut said)).await;
            }
            Ok(Some(said))
        });
        Ok(Self { address, received })
    }

    pub async fn received(self) -> TestResult<Received> {
        Ok(self.received.await??)
    }
}
