//! A pretend Server with real TLS for the tests: its certificates, its key and its answers are free to choose.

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
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{HandshakeKind, RootCertStore, ServerConfig, SupportedProtocolVersion};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::identity::{FORMAT_VERSION, Identity};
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
        self.certificate_for(key, names, key_use).into()
    }

    fn certificate_for(
        &self,
        key: &KeyPair,
        names: &[&str],
        key_use: ExtendedKeyUsagePurpose,
    ) -> rcgen::Certificate {
        let names: Vec<_> = names.iter().map(|&name| name.to_owned()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![key_use];
        params.signed_by(key, &self.issuer).unwrap()
    }

    /// A new certificate of an Agent in PEM.
    pub fn agent_certificate(&self, key: &KeyPair) -> String {
        let certificate =
            self.certificate_for(key, &["agent.example"], ExtendedKeyUsagePurpose::ClientAuth);
        certificate.pem()
    }

    /// What an Agent has after its join.
    pub fn identity(&self, key: &KeyPair, address: &Address) -> Identity {
        Identity {
            format_version: FORMAT_VERSION,
            address: address.to_string(),
            machine_id: uuid::Uuid::now_v7().to_string(),
            private_key: key.serialize_pem(),
            certificate: self.agent_certificate(key),
            certificate_authority: self.certificate.pem(),
        }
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
    /// The same, and from now on the clock jumps when nothing else can happen.
    SilenceInNoTime,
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

/// One connection of a client.
#[derive(Default)]
pub struct Heard {
    /// The bytes that came after the handshake.
    pub said: Vec<u8>,
    /// The certificate that the client showed, in DER.
    pub certificate: Option<Vec<u8>>,
    pub handshake: Option<HandshakeKind>,
}

/// NOTE: does not check that the key belongs to the certificate, because a thief of certificates has another key.
fn acceptor(shown: Shown, clients_of: Option<&Authority>) -> TlsAcceptor {
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(shown.key.serialize_der()));
    let shown_key = CertifiedKey::new(shown.chain, any_ecdsa_type(&key).unwrap());
    let provider = Arc::new(default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[shown.version])
        .unwrap();
    let builder = match clients_of {
        Some(authority) => {
            let mut roots = RootCertStore::empty();
            roots.add(authority.certificate.der().clone()).unwrap();
            let check = WebPkiClientVerifier::builder_with_provider(roots.into(), provider);
            builder.with_client_cert_verifier(check.build().unwrap())
        }
        None => builder.with_no_client_auth(),
    };
    let config = builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(shown_key)));
    TlsAcceptor::from(Arc::new(config))
}

/// Reads one request and gives `answer`.
async fn serve(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    answer: impl FnOnce(Value) -> Answer,
) -> Heard {
    // NOTE: else the system holds a short answer for 40 ms, and a clock that jumps ends the join before it comes.
    stream.set_nodelay(true).unwrap();
    let mut heard = Heard::default();
    let Ok(mut stream) = acceptor.accept(stream).await else {
        return heard;
    };
    let chain = stream.get_ref().1.peer_certificates();
    heard.certificate = chain.map(|chain| chain[0].to_vec());
    heard.handshake = stream.get_ref().1.handshake_kind();
    while stream
        .read_buf(&mut heard.said)
        .await
        .is_ok_and(|read| read > 0)
    {
        let Some(request) = whole_request(&heard.said) else {
            continue;
        };
        match answer(request) {
            // The Agent can stop before it read all of an answer that is too long.
            Answer::Text(text) => drop(stream.write_all(text.as_bytes()).await),
            Answer::End => {}
            Answer::Silence => std::future::pending().await,
            Answer::SilenceInNoTime => {
                tokio::time::pause();
                std::future::pending().await
            }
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
    heard
}

fn listen() -> (std::net::TcpListener, TcpListener, Address) {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    port.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(port.try_clone().unwrap()).unwrap();
    let address = Address::read(&listener.local_addr().unwrap().to_string()).unwrap();
    (port, listener, address)
}

impl PretendServer {
    /// Gives `answer` to one request.
    pub async fn start(
        shown: Shown,
        answer: impl FnOnce(Value) -> Answer + Send + 'static,
    ) -> Self {
        let acceptor = acceptor(shown, None);
        let (port, listener, address) = listen();
        let received = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve(&acceptor, stream, answer).await.said
        });
        Self {
            address,
            received,
            port,
        }
    }
}

/// A Server that wants the certificate of an Agent and gives each of its answers one time.
pub struct ServerOfAgents {
    pub address: Address,
    pub heard: JoinHandle<Vec<Heard>>,
}

impl ServerOfAgents {
    pub fn start(authority: &Authority, answers: Vec<Answer>) -> Self {
        let acceptor = acceptor(Shown::by(authority), Some(authority));
        let (_, listener, address) = listen();
        let heard = tokio::spawn(async move {
            let mut heard = Vec::new();
            for answer in answers {
                let (stream, _) = listener.accept().await.unwrap();
                heard.push(serve(&acceptor, stream, |_| answer).await);
            }
            heard
        });
        Self { address, heard }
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
