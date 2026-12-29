//! The connection to the Server. The Agent connects, and nothing ever connects to the Agent.

mod error;
mod server_identity;

use std::fmt;
use std::time::Duration;

use aws_lc_rs::digest;
use infra_protocol::{
    AgentRequest, HOLD, JOIN_PATH, JoinAnswer, JoinRequest, RENEWAL_PATH, REPORT_PATH,
    RenewalAnswer, Report, ReportAnswer, SESSION_PATH, SessionAnswer, WORK_PATH, WorkAnswer, read,
};
use reqwest::header::CONTENT_TYPE;
use reqwest::redirect::Policy;
use reqwest::{Client, Response, StatusCode, Url};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::identity::OwnIdentity;
use crate::proof::Fingerprint;
pub use error::Error;
use error::is_refused_certificate;

/// Longer than each answer of the Server.
const ANSWER_LIMIT: usize = 64 * 1024;

pub fn sha_256(bytes: &[u8]) -> Fingerprint {
    let mut hash = [0; 32];
    hash.copy_from_slice(digest::digest(&digest::SHA256, bytes).as_ref());
    hash
}

/// Where the Server listens for Agents: a host and a port.
#[derive(Clone)]
pub struct Address {
    text: String,
    base: Url,
}

impl Address {
    /// `None` for each text with more than a host and a port, or with less.
    pub fn read(text: &str) -> Option<Self> {
        let (_, port) = text.rsplit_once(':')?;
        let is_port = port.bytes().all(|sign| sign.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|port| port > 0);
        // `Url` removes some of these signs and says nothing, also a slash before the host.
        let is_other =
            |sign: char| sign.is_whitespace() || sign.is_control() || "@/\\".contains(sign);
        let base = Url::parse(&format!("https://{text}/")).ok()?;
        let has_no_more = base.path() == "/"
            && base.query().is_none()
            && base.fragment().is_none()
            && !text.contains(is_other);
        (is_port && has_no_more).then(|| Self {
            text: text.to_owned(),
            base,
        })
    }

    fn at(&self, path: &str) -> Url {
        let mut url = self.base.clone();
        url.set_path(path);
        url
    }
}

impl fmt::Display for Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    /// Until the end of the TLS handshake.
    connect: Duration,
    /// Until the last byte of the answer.
    all: Duration,
}

impl Limits {
    /// For an Agent that joined. An answer can come after the whole time that the Server holds a request.
    pub fn of_an_agent() -> Self {
        Self {
            all: HOLD + Duration::from_secs(30),
            ..Self::default()
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            all: Duration::from_secs(30),
        }
    }
}

/// Sends the request one time, and only to the Server whose authority has this fingerprint.
pub async fn join(
    address: &Address,
    fingerprint: &Fingerprint,
    request: &JoinRequest,
    limits: Limits,
) -> Result<JoinAnswer, Error> {
    let client = client(fingerprint, None, limits)?;
    send(&client, address, JOIN_PATH, request, StatusCode::CREATED).await
}

/// An Agent that joined: its Server, and the certificate that it shows there.
pub struct Link {
    client: Client,
    address: Address,
}

impl Link {
    /// A new certificate needs a new one of these.
    pub fn new(identity: OwnIdentity, limits: Limits) -> Result<Self, Error> {
        let own = (identity.certificate, identity.private_key);
        Ok(Self {
            client: client(&identity.authority, Some(own), limits)?,
            address: identity.address,
        })
    }

    pub async fn open_session(&self, request: &AgentRequest) -> Result<SessionAnswer, Error> {
        self.ask(SESSION_PATH, request).await
    }

    pub async fn ask_for_work(&self, request: &AgentRequest) -> Result<WorkAnswer, Error> {
        self.ask(WORK_PATH, request).await
    }

    pub async fn renew(&self, request: &AgentRequest) -> Result<RenewalAnswer, Error> {
        self.ask(RENEWAL_PATH, request).await
    }

    pub async fn report(&self, report: &Report) -> Result<ReportAnswer, Error> {
        self.ask(REPORT_PATH, report).await
    }

    async fn ask<T: DeserializeOwned>(
        &self,
        path: &str,
        request: &impl Serialize,
    ) -> Result<T, Error> {
        send(&self.client, &self.address, path, request, StatusCode::OK).await
    }
}

fn client(
    fingerprint: &Fingerprint,
    own: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    limits: Limits,
) -> Result<Client, Error> {
    let tls = server_identity::tls(*fingerprint, own).map_err(|_| Error::NoClient)?;
    Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        // One request uses one connection, so the Server checks the certificate each time.
        .pool_max_idle_per_host(0)
        .connect_timeout(limits.connect)
        .timeout(limits.all)
        .build()
        .map_err(|_| Error::NoClient)
}

/// Sends the request one time. Each answer with another status than `good`, or in another form, is an error.
async fn send<T: DeserializeOwned>(
    client: &Client,
    address: &Address,
    path: &str,
    request: &impl Serialize,
    good: StatusCode,
) -> Result<T, Error> {
    let body = serde_json::to_vec(request).map_err(|_| Error::NoClient)?;
    let sent = client
        .post(address.at(path))
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await;
    let answer = sent.map_err(|error| {
        if is_refused_certificate(&error) {
            Error::NotTheServer
        } else if error.is_connect() {
            Error::NoConnection(address.to_string())
        } else {
            Error::NoAnswer(address.to_string())
        }
    })?;
    let status = answer.status();
    let body = body_of(answer).await;
    let body = body.map_err(|_| Error::NoAnswer(address.to_string()))?;
    let body = body.ok_or(Error::UnknownAnswer(status))?;
    if status == good {
        return read(&body).ok_or(Error::UnknownAnswer(status));
    }
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    Err(Error::of_answer(status, body["error"]["code"].as_str()))
}

/// `None` when the answer is too long, and an error when it ends too early or comes too late.
async fn body_of(mut answer: Response) -> reqwest::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    while let Some(part) = answer.chunk().await? {
        body.extend_from_slice(&part);
        if body.len() > ANSWER_LIMIT {
            return Ok(None);
        }
    }
    Ok(Some(body))
}

#[cfg(test)]
mod tests;
