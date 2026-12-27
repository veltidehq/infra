//! The connection to the Server. The Agent connects, and nothing ever connects to the Agent.

mod server_identity;

use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::time::Duration;

use aws_lc_rs::digest;
use infra_protocol::{JOIN_PATH, JoinAnswer, JoinRequest};
use reqwest::header::CONTENT_TYPE;
use reqwest::redirect::Policy;
use reqwest::{Client, Response, StatusCode, Url};
use serde_json::Value;

use crate::proof::Fingerprint;

/// Longer than each answer to a join.
const ANSWER_LIMIT: usize = 64 * 1024;

pub fn sha_256(bytes: &[u8]) -> Fingerprint {
    let mut hash = [0; 32];
    hash.copy_from_slice(digest::digest(&digest::SHA256, bytes).as_ref());
    hash
}

/// Where the Server listens for Agents: a host and a port.
pub struct Address {
    text: String,
    join: Url,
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
        let join = Url::parse(&format!("https://{text}{JOIN_PATH}")).ok()?;
        let has_no_more = join.path() == JOIN_PATH
            && join.query().is_none()
            && join.fragment().is_none()
            && !text.contains(is_other);
        (is_port && has_no_more).then(|| Self {
            text: text.to_owned(),
            join,
        })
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

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            all: Duration::from_secs(30),
        }
    }
}

#[derive(Debug)]
pub enum Error {
    /// This program cannot start TLS or HTTP.
    NoClient,
    NotTheServer,
    /// Nothing went out. With the address.
    NoConnection(String),
    /// The request went out. With the address.
    NoAnswer(String),
    NoDatabase,
    UnknownAnswer(StatusCode),
    ProofEnded,
    ProofWithdrawn,
    ProofUnknown,
    /// Another refusal.
    Refused(StatusCode),
}

impl Error {
    /// Whether the Server can have saved the join all the same.
    pub fn has_possibly_joined(&self) -> bool {
        matches!(
            self,
            Self::NoAnswer(_) | Self::NoDatabase | Self::UnknownAnswer(_)
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoClient => formatter.write_str("The Agent cannot start a connection."),
            Self::NotTheServer => {
                formatter.write_str("This is not the Server that made the proof.")
            }
            Self::NoConnection(address) => {
                write!(formatter, "The Agent cannot connect to Infra at {address}.")
            }
            Self::NoAnswer(address) => write!(formatter, "Infra gave no answer at {address}."),
            Self::NoDatabase => formatter.write_str("Infra cannot use its database now."),
            Self::UnknownAnswer(status) => write!(
                formatter,
                "Infra gave an answer that this Agent does not know ({}).",
                status.as_u16()
            ),
            Self::ProofEnded => {
                formatter.write_str("The proof to join ended. Create a new one in Infra.")
            }
            Self::ProofWithdrawn => formatter
                .write_str("Somebody withdrew this proof to join. Create a new one in Infra."),
            Self::ProofUnknown => formatter
                .write_str("Infra does not know this proof to join. Create a new one in Infra."),
            Self::Refused(status) => {
                write!(formatter, "Infra refused the join ({}).", status.as_u16())
            }
        }
    }
}

impl StdError for Error {}

/// Sends the request one time, and only to the Server whose authority has this fingerprint.
pub async fn join(
    address: &Address,
    fingerprint: &Fingerprint,
    request: &JoinRequest,
    limits: Limits,
) -> Result<JoinAnswer, Error> {
    let tls = server_identity::tls(*fingerprint).map_err(|_| Error::NoClient)?;
    let client = Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(limits.connect)
        .timeout(limits.all)
        .build()
        .map_err(|_| Error::NoClient)?;
    let body = serde_json::to_vec(request).map_err(|_| Error::NoClient)?;
    let sent = client
        .post(address.join.clone())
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
    let body = read(answer).await;
    let body = body.ok_or_else(|| Error::NoAnswer(address.to_string()))?;
    if status == StatusCode::CREATED {
        return serde_json::from_slice(&body).map_err(|_| Error::UnknownAnswer(status));
    }
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    Err(match body["error"]["code"].as_str() {
        Some("proof_ended") => Error::ProofEnded,
        Some("proof_withdrawn") => Error::ProofWithdrawn,
        Some("proof_unknown") => Error::ProofUnknown,
        Some("not_ready") => Error::NoDatabase,
        _ if status.is_client_error() => Error::Refused(status),
        _ => Error::UnknownAnswer(status),
    })
}

/// `None` when the answer ends too early, comes too late or is too long.
async fn read(mut answer: Response) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(part) = answer.chunk().await.ok()? {
        body.extend_from_slice(&part);
        if body.len() > ANSWER_LIMIT {
            return None;
        }
    }
    Some(body)
}

/// Whether the check of the Server failed, which is deep in the causes of the error.
fn is_refused_certificate(error: &(dyn StdError + 'static)) -> bool {
    let is_refusal = |error: &(dyn StdError + 'static)| {
        let tls = error.downcast_ref::<rustls::Error>();
        matches!(tls, Some(rustls::Error::InvalidCertificate(_)))
    };
    let mut cause = Some(error);
    while let Some(one) = cause {
        // NOTE: the source of an `io::Error` is the source of the error in it, and not that error.
        let within = one.downcast_ref::<io::Error>().and_then(io::Error::get_ref);
        let within = within.map(|error| error as &(dyn StdError + 'static));
        if is_refusal(within.unwrap_or(one)) {
            return true;
        }
        cause = within.or_else(|| one.source());
    }
    false
}

#[cfg(test)]
mod tests;
