//! Why a request to the Server failed, in words for a person. No text has a part of an answer.

use std::error::Error as StdError;
use std::fmt;
use std::io;

use reqwest::StatusCode;

#[derive(Debug)]
pub enum Error {
    /// This program cannot start TLS or HTTP.
    NoClient,
    NotTheServer,
    /// Nothing went out. With the address.
    NoConnection(String),
    /// The request went out. With the address. NOTE: also when the Server refuses the certificate of the Agent, because
    /// the handshake of the Agent is over then.
    NoAnswer(String),
    NoDatabase,
    UnknownAnswer(StatusCode),
    ProofEnded,
    ProofWithdrawn,
    ProofUnknown,
    /// The certificate opens only the renewal now.
    CertificateExpired,
    IdentityUnknown,
    IdentityRevoked,
    /// A second Agent has the same identity.
    IdentityConflict,
    /// The Agent must open a new session.
    SessionUnknown,
    /// Infra knows a newer session of this identity. NOTE: a new one here would hide a second Agent.
    SessionReplaced,
    /// The report names another Machine than the certificate.
    OtherMachine,
    /// Another refusal.
    Refused(StatusCode),
}

impl Error {
    /// The error that this answer means. `code` is the one of the Server, when it has one.
    pub fn of_answer(status: StatusCode, code: Option<&str>) -> Self {
        match code {
            Some("proof_ended") => Self::ProofEnded,
            Some("proof_withdrawn") => Self::ProofWithdrawn,
            Some("proof_unknown") => Self::ProofUnknown,
            Some("certificate_expired") => Self::CertificateExpired,
            Some("identity_unknown") => Self::IdentityUnknown,
            Some("identity_revoked") => Self::IdentityRevoked,
            Some("identity_conflict") => Self::IdentityConflict,
            Some("session_unknown") => Self::SessionUnknown,
            Some("session_replaced") => Self::SessionReplaced,
            Some("other_machine") => Self::OtherMachine,
            Some("not_ready") => Self::NoDatabase,
            _ if status.is_client_error() => Self::Refused(status),
            _ => Self::UnknownAnswer(status),
        }
    }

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
            Self::CertificateExpired => formatter.write_str("The certificate of this Agent ended."),
            Self::IdentityUnknown => {
                formatter.write_str("Infra does not know the identity of this Agent. The README of Infra says how to join again.")
            }
            Self::IdentityRevoked => formatter.write_str(
                "Somebody revoked this Agent in Infra. The README of Infra says how to join again.",
            ),
            Self::IdentityConflict => formatter.write_str(
                "Two Agents use this identity, so Infra accepts nothing from them. The README of Infra says how to join again.",
            ),
            Self::SessionUnknown => formatter
                .write_str("Infra does not know the session of this Agent, so the Agent opens a new one."),
            Self::SessionReplaced => formatter
                .write_str("Infra has a newer session with the identity of this Agent."),
            Self::OtherMachine => formatter
                .write_str("Infra refused a report that names another Machine than the certificate."),
            Self::Refused(status) => {
                write!(
                    formatter,
                    "Infra refused the request ({}).",
                    status.as_u16()
                )
            }
        }
    }
}

impl StdError for Error {}

/// Whether the check of the Server failed, which is deep in the causes of the error.
pub fn is_refused_certificate(error: &(dyn StdError + 'static)) -> bool {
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
