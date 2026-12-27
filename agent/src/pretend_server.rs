//! A pretend Server with real TLS for the tests: its certificates, its key and its one answer are free to choose.

use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use infra_protocol::SERVER_NAME;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::aws_lc_rs::sign::any_ecdsa_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ServerConfig, SupportedProtocolVersion};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::link::{Address, sha_256};
use crate::proof::Fingerprint;

pub struct Authority {
    pub certificate: rcgen::Certificate,
    issuer: Issuer<'static, KeyPair>,
}

impl Authority {
    pub fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = new_key();
        let certificate = params.self_signed(&key).unwrap();
        let issuer = Issuer::new(params, key);
        Self {
            certificate,
            issuer,
        }
    }

    pub fn fingerprint(&self) -> Fingerprint {
        sha_256(self.certificate.der())
    }

    /// The certificate of a Server.
    pub fn sign_server(&self, key: &KeyPair) -> CertificateDer<'static> {
        self.sign(key, &[SERVER_NAME], ExtendedKeyUsagePurpose::ServerAuth)
    }

    pub fn sign(
        &self,
        key: &KeyPair,
        names: &[&str],
        key_use: ExtendedKeyUsagePurpose,
    ) -> CertificateDer<'static> {
        let names: Vec<_> = names.iter().map(|&name| name.to_owned()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![key_use];
        params.signed_by(key, &self.issuer).unwrap().into()
    }

    /// The good answer to a join, as the Server gives it.
    pub fn answer(&self, request: &Value) -> Value {
        let request = request["certificate_request"].as_str().unwrap();
        let request = CertificateSigningRequestParams::from_pem(request).unwrap();
        json!({
            "machine_id": uuid::Uuid::now_v7().to_string(),
            "certificate": request.signed_by(&self.issuer).unwrap().pem(),
            "certificate_authority": self.certificate.pem(),
        })
    }
}

pub fn new_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap()
}

/// What the Server showed in the handshake, and with which key and version.
pub struct Shown {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: KeyPair,
    pub version: &'static SupportedProtocolVersion,
}

impl Shown {
    /// All that a true Server of this authority has.
    pub fn by(authority: &Authority) -> Self {
        let key = new_key();
        let own = authority.sign_server(&key);
        let chain = vec![own, authority.certificate.der().clone()];
        let version = &rustls::version::TLS13;
        Self {
            chain,
            key,
            version,
        }
    }
}

/// What comes after a complete request.
pub enum Answer {
    /// The text of an HTTP answer, and then the end of the connection.
    Text(String),
    /// Only the end of the connection.
    End,
    /// Nothing, and the connection stays open.
    Silence,
    /// This text, one byte more after 20 s, and then nothing.
    Slow(String),
}

pub struct PretendServer {
    pub address: Address,
    /// The bytes that came after the handshake.
    pub received: JoinHandle<Vec<u8>>,
    /// Stays open after the one answer, so that a test sees who connects again.
    pub port: std::net::TcpListener,
}

impl PretendServer {
    /// Reads one request and gives `answer`.
    /// NOTE: does not check that the key belongs to the certificate, because a thief of certificates has another key.
    pub async fn start(
        shown: Shown,
        answer: impl FnOnce(Value) -> Answer + Send + 'static,
    ) -> Self {
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(shown.key.serialize_der()));
        let shown_key = CertifiedKey::new(shown.chain, any_ecdsa_type(&key).unwrap());
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[shown.version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(shown_key)));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        port.set_nonblocking(true).unwrap();
        let listener = TcpListener::from_std(port.try_clone().unwrap()).unwrap();
        let address = Address::read(&listener.local_addr().unwrap().to_string()).unwrap();
        let received = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            // NOTE: else the system holds a short answer for 40 ms, and a clock that jumps ends the join before it comes.
            stream.set_nodelay(true).unwrap();
            let mut said = Vec::new();
            let Ok(mut stream) = acceptor.accept(stream).await else {
                return said;
            };
            while stream.read_buf(&mut said).await.is_ok_and(|read| read > 0) {
                let Some(request) = whole_request(&said) else {
                    continue;
                };
                match answer(request) {
                    // The Agent can stop before it read all of an answer that is too long.
                    Answer::Text(text) => drop(stream.write_all(text.as_bytes()).await),
                    Answer::End => {}
                    Answer::Silence => std::future::pending().await,
                    Answer::Slow(begin) => {
                        stream.write_all(begin.as_bytes()).await.unwrap();
                        tokio::time::sleep(Duration::from_secs(20)).await;
                        stream.write_all(b"x").await.unwrap();
                        std::future::pending().await
                    }
                }
                let _ = stream.shutdown().await;
                break;
            }
            said
        });
        Self {
            address,
            received,
            port,
        }
    }
}

/// No connection waits at this port, which must not block.
pub fn assert_nobody_connected(port: &std::net::TcpListener) {
    let nobody = port.accept().err().map(|error| error.kind());
    assert_eq!(nobody, Some(ErrorKind::WouldBlock), "the Agent connected");
}

/// The JSON of a request that is complete.
pub fn whole_request(said: &[u8]) -> Option<Value> {
    let said = std::str::from_utf8(said).ok()?;
    let (_, body) = said.split_once("\r\n\r\n")?;
    serde_json::from_str(body).ok()
}

/// The text of an HTTP answer.
pub fn http(status: u16, body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 {status} X\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}")
}
