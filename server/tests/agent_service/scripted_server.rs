//! A Server with a certificate of the true authority whose answers a test writes. It keeps what each request had.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rcgen::{ExtendedKeyUsagePurpose, KeyPair, PKCS_ECDSA_P384_SHA384, SanType};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::TestResult;
use crate::pretend_agent::SERVER_NAME;
use crate::signer::{DAY, Fields, HOUR, Signer};

/// More than the longest wait that a test here reaches.
const REQUEST_LIMIT: Duration = Duration::from_secs(40);
/// For a change that needs a few requests of the Agent.
const CHANGE_LIMIT: Duration = Duration::from_secs(20);
/// An Agent that uses one connection for one request ends it directly after the answer.
const END_LIMIT: Duration = Duration::from_secs(5);

/// One request with a certificate that this authority signed and that did not end.
pub struct Asked {
    pub at: Instant,
    pub path: String,
    pub body: Value,
    /// The certificate that the client showed, in DER.
    pub certificate: Vec<u8>,
}

/// The status and the body of an answer.
pub type Answer = (u16, String);

pub struct ScriptedServer(UnboundedReceiver<Result<Asked, String>>);

/// Reads one request and answers it. The connection stays open, and only the client ends it.
async fn serve(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    answer: &mut (impl FnMut(&Asked) -> Answer + Send),
) -> Result<Asked, String> {
    let text = |error: std::io::Error| error.to_string();
    let mut stream = acceptor.accept(stream).await.map_err(text)?;
    let shown = stream.get_ref().1.peer_certificates();
    let shown = shown.and_then(|chain| chain.first());
    let certificate = shown.ok_or("no certificate")?.to_vec();
    let mut said = Vec::new();
    let (head, body) = loop {
        if stream.read_buf(&mut said).await.map_err(text)? == 0 {
            return Err("the connection ended before its request".to_owned());
        }
        let said = String::from_utf8_lossy(&said);
        let Some((head, body)) = said.split_once("\r\n\r\n") else {
            continue;
        };
        if let Ok(body) = serde_json::from_str(body) {
            break (head.to_owned(), body);
        }
    };
    let path = head.strip_prefix("POST ").and_then(|head| {
        let (path, _) = head.split_once(" HTTP/1.1\r\n")?;
        Some(path.to_owned())
    });
    let asked = Asked {
        at: Instant::now(),
        path: path.ok_or("no POST")?,
        body,
        certificate,
    };
    let (status, body) = answer(&asked);
    let length = body.len();
    let answer = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n{body}"
    );
    stream.write_all(answer.as_bytes()).await.map_err(text)?;
    stream.flush().await.map_err(text)?;
    let mut rest = Vec::new();
    let end = timeout(END_LIMIT, stream.read_to_end(&mut rest)).await;
    if end.is_err() || !rest.is_empty() {
        return Err("the Agent used one connection for more than one request".to_owned());
    }
    Ok(asked)
}

impl ScriptedServer {
    /// Listens at the address of a Server that stopped. `answer` gives the answer to each request.
    pub async fn start(
        address: &str,
        signer: &Signer,
        authority: Vec<u8>,
        mut answer: impl FnMut(&Asked) -> Answer + Send + 'static,
    ) -> TestResult<Self> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let own = Fields {
            subject: "Infra Server".to_owned(),
            name: Some(SanType::DnsName(SERVER_NAME.try_into()?)),
            key_use: ExtendedKeyUsagePurpose::ServerAuth,
            begin: -HOUR,
            end: DAY,
        };
        let own = CertificateDer::from(signer.sign(&own, &key)?);
        let authority = CertificateDer::from(authority);
        let mut roots = RootCertStore::empty();
        roots.add(authority.clone())?;
        let provider = Arc::new(default_provider());
        let check = WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone());
        let key = PrivatePkcs8KeyDer::from(key.serialize_der());
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(check.build()?)
            .with_single_cert(vec![own, authority], key.into())?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(address).await?;
        let (sender, asked) = unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let asked = serve(&acceptor, stream, &mut answer).await;
                if sender.send(asked).is_err() {
                    return;
                }
            }
        });
        Ok(Self(asked))
    }

    /// The next request, which can be there already.
    pub async fn next(&mut self) -> TestResult<Asked> {
        let asked = timeout(REQUEST_LIMIT, self.0.recv()).await;
        let asked = asked.map_err(|_| "the Agent does not ask again")?;
        Ok(asked.ok_or("the Server ended")??)
    }

    /// The first request that fits. `missing` says what is wrong when none comes.
    /// NOTE: a time and not a number, because the Agent goes on asking while a slow command in a container runs.
    pub async fn next_that(
        &mut self,
        fits: impl Fn(&Asked) -> bool,
        missing: &str,
    ) -> TestResult<Asked> {
        let found = timeout(CHANGE_LIMIT, async {
            loop {
                let asked = self.next().await?;
                if fits(&asked) {
                    return Ok(asked);
                }
            }
        });
        found.await.map_err(|_| missing)?
    }
}
