//! A pretend Agent: its key, its certificate request, and each request that it sends over TLS to the Agent port.

use std::io::{ErrorKind, Write};
use std::net::Shutdown;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::crypto::aws_lc_rs::sign::any_ecdsa_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, ClientConnection, RootCertStore, SupportedProtocolVersion};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use uuid::Uuid;

use crate::running_infra::{Answer, forms_in_a_log};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub const JOIN: &str = "/agent/v1/join";
/// The one name in the certificate of each Server, at each address.
pub const SERVER_NAME: &str = "server.infra.internal";
/// The Server gives a connection without a certificate 10 s, and each join 2 s.
const ANSWER_LIMIT: Duration = Duration::from_secs(20);

/// What a Machine makes for one join.
pub struct PretendAgent {
    pub key: KeyPair,
    /// PKCS#10 in PEM.
    pub request: String,
    /// The one of its Machine. `None` for an Agent that sends no such field, as an older one.
    pub hardware_id: Option<String>,
}

impl PretendAgent {
    pub fn new() -> TestResult<Self> {
        Self::asking_for(&CertificateParams::default())
    }

    /// An Agent whose certificate request also asks for the names and the uses of `params`.
    pub fn asking_for(params: &CertificateParams) -> TestResult<Self> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let request = params.serialize_request(&key)?.pem()?;
        Ok(Self {
            key,
            request,
            hardware_id: None,
        })
    }

    /// The body of a join in version 1.
    pub fn body(&self, proof: &str, name: &str) -> Value {
        let mut body = json!({
            "protocol_version": 1,
            "proof": proof,
            "certificate_request": self.request,
            "name": name,
        });
        if let Some(hardware_id) = &self.hardware_id {
            body["hardware_id"] = json!(hardware_id);
        }
        body
    }

    /// Each form in which a log can have the private key or the request.
    pub fn secrets(&self) -> Vec<String> {
        let pem = self.key.serialize_pem() + &self.request;
        // The last line of a PEM text can be short, and the titles are the same for each key.
        let lines = pem.lines().filter(|line| line.len() == 64);
        let mut forms: Vec<_> = lines.map(str::to_owned).collect();
        forms.extend(forms_in_a_log(self.key.serialized_der()));
        forms
    }
}

/// The good answer of a join.
pub struct Joined {
    pub machine_id: Uuid,
    /// X.509 in DER, as the authority.
    pub certificate: Vec<u8>,
    pub authority: Vec<u8>,
}

impl Joined {
    pub fn read(answer: &Answer) -> TestResult<Self> {
        if answer.status != 201 {
            return Err(format!("the join answered {answer:?}").into());
        }
        let body = answer.json()?;
        let fields: Vec<_> = body.as_object().into_iter().flatten().collect();
        let names: Vec<_> = fields.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            ["certificate", "certificate_authority", "machine_id"]
        );
        let certificate = |field: &str| -> TestResult<Vec<u8>> {
            let pem = body[field].as_str().ok_or("a certificate is no text")?;
            Ok(CertificateDer::from_pem_slice(pem.as_bytes())?.to_vec())
        };
        Ok(Self {
            machine_id: body["machine_id"].as_str().ok_or("no ID")?.parse()?,
            certificate: certificate("certificate")?,
            authority: certificate("certificate_authority")?,
        })
    }
}

/// The certificates that a client shows, its own one first, with the key that it has.
/// NOTE: nothing here checks that the two belong together, because a thief of a certificate has another key.
pub fn shown(chain: &[&[u8]], key: &KeyPair) -> TestResult<CertifiedKey> {
    let chain = chain.iter().map(|one| CertificateDer::from(one.to_vec()));
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
    Ok(CertifiedKey::new(chain.collect(), any_ecdsa_type(&key)?))
}

fn trusts_only(
    authority: &[u8],
    version: &'static SupportedProtocolVersion,
) -> TestResult<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(authority.to_vec()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

/// The settings of a client that shows this certificate. Two connections with the same ones can continue one session.
pub fn settings(authority: &[u8], shown: Option<&CertifiedKey>) -> TestResult<Arc<ClientConfig>> {
    let mut config = trusts_only(authority, &rustls::version::TLS13)?;
    if let Some(shown) = shown {
        config.client_auth_cert_resolver = Arc::new(SingleCertAndKey::from(shown.clone()));
    }
    Ok(Arc::new(config))
}

/// Sends the end of the handshake, a join and the end of the connection in one piece, and reads no answer.
pub fn join_and_leave(address: &str, settings: Arc<ClientConfig>, body: &str) -> TestResult {
    let mut client = ClientConnection::new(settings, ServerName::try_from(SERVER_NAME)?)?;
    let mut stream = std::net::TcpStream::connect(address)?;
    stream.set_read_timeout(Some(ANSWER_LIMIT))?;
    while client.is_handshaking() {
        while client.wants_write() {
            client.write_tls(&mut stream)?;
        }
        client.read_tls(&mut stream)?;
        client.process_new_packets()?;
    }
    let length = body.len();
    let head =
        format!("POST {JOIN} HTTP/1.1\r\nHost: {SERVER_NAME}\r\nContent-Length: {length}\r\n\r\n");
    client.writer().write_all((head + body).as_bytes())?;
    client.send_close_notify();
    let mut last = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut last)?;
    }
    stream.write_all(&last)?;
    Ok(stream.shutdown(Shutdown::Write)?)
}

/// A connection that trusts only this authority and `SERVER_NAME`. The handshake fails for each other Server.
pub async fn connect(address: &str, authority: &[u8]) -> TestResult<TlsStream<TcpStream>> {
    connect_with(address, authority, &rustls::version::TLS13).await
}

pub async fn connect_with(
    address: &str,
    authority: &[u8],
    version: &'static SupportedProtocolVersion,
) -> TestResult<TlsStream<TcpStream>> {
    shake_hands(TcpStream::connect(address).await?, authority, version).await
}

/// The handshake of `connect` on a connection that is there already.
pub async fn shake_hands(
    stream: TcpStream,
    authority: &[u8],
    version: &'static SupportedProtocolVersion,
) -> TestResult<TlsStream<TcpStream>> {
    let settings = Arc::new(trusts_only(authority, version)?);
    shake_hands_with(stream, settings).await
}

/// NOTE: with TLS 1.3 this succeeds before the Server checks the certificate of the client. The next read says more.
pub async fn shake_hands_with(
    stream: TcpStream,
    settings: Arc<ClientConfig>,
) -> TestResult<TlsStream<TcpStream>> {
    let connector = TlsConnector::from(settings);
    let connecting = connector.connect(ServerName::try_from(SERVER_NAME)?, stream);
    Ok(timeout(ANSWER_LIMIT, connecting).await??)
}

/// The certificates that the Server showed, its own one first.
pub fn chain(stream: &TlsStream<TcpStream>) -> TestResult<Vec<CertificateDer<'static>>> {
    let (_, session) = stream.get_ref();
    let chain = session.peer_certificates().ok_or("no certificate")?;
    Ok(chain.iter().map(|one| one.clone().into_owned()).collect())
}

/// Sends a request as text. Its `head` has no line end after the last header.
pub async fn send(stream: &mut TlsStream<TcpStream>, head: &str, body: &str) -> TestResult<Answer> {
    let request = format!("{head}\r\nHost: {SERVER_NAME}\r\nConnection: close\r\n\r\n{body}");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut answer = Vec::new();
    match timeout(ANSWER_LIMIT, stream.read_to_end(&mut answer)).await? {
        // The answer itself shows whether it is complete.
        Err(error) if error.kind() != ErrorKind::UnexpectedEof => return Err(error.into()),
        _ => {}
    }
    Answer::read(&String::from_utf8(answer)?)
}

/// One request with a JSON body on a connection of its own.
pub async fn ask(
    address: &str,
    authority: &[u8],
    method: &str,
    path: &str,
    body: &str,
) -> TestResult<Answer> {
    let mut stream = connect(address, authority).await?;
    let length = body.len();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {length}"
    );
    send(&mut stream, &head, body).await
}
