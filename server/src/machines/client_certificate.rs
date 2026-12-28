//! What the certificate says that a client showed at the Agent port. TLS checked its authority, its use and its key.

use uuid::Uuid;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;
use x509_parser::time::ASN1Time;

/// The Agent renews its certificate when less than this remains of the 90 days.
const RENEWAL_BEFORE: i64 = 30 * 24 * 60 * 60;
const NAME: &str = "urn:infra:agent:";

/// The name of an identity in the certificate of an Agent. Each new generation is another name.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AgentName {
    pub identity: Uuid,
    pub generation: i32,
}

impl AgentName {
    /// Only the one form that the Server writes.
    fn read(text: &str) -> Option<Self> {
        let (identity, generation) = text.strip_prefix(NAME)?.rsplit_once(':')?;
        let name = Self {
            identity: identity.parse().ok()?,
            generation: generation.parse().ok()?,
        };
        (name.uri() == text).then_some(name)
    }

    pub fn uri(&self) -> String {
        format!("{NAME}{}:{}", self.identity, self.generation)
    }
}

pub struct ClientCertificate {
    /// `None` when it has not exactly one name, which is the one of an Agent.
    pub name: Option<AgentName>,
    /// SubjectPublicKeyInfo in DER.
    pub public_key: Vec<u8>,
    pub begin: ASN1Time,
    end: ASN1Time,
}

impl ClientCertificate {
    /// `None` when this is no certificate in DER.
    pub fn read(der: &[u8]) -> Option<Self> {
        let (_, read) = X509Certificate::from_der(der).ok()?;
        let names = read.subject_alternative_name().ok()?;
        let name = names.and_then(|names| match names.value.general_names.as_slice() {
            &[GeneralName::URI(name)] => AgentName::read(name),
            _ => None,
        });
        Some(Self {
            name,
            public_key: read.public_key().raw.to_vec(),
            begin: read.validity().not_before,
            end: read.validity().not_after,
        })
    }

    pub fn has_ended(&self) -> bool {
        self.remaining() < 0
    }

    pub fn is_renewal_due(&self) -> bool {
        self.remaining() < RENEWAL_BEFORE
    }

    /// In seconds, by the clock of the Server.
    fn remaining(&self) -> i64 {
        self.end.timestamp() - ASN1Time::now().timestamp()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_has_only_the_form_that_the_server_writes() {
        let identity = Uuid::now_v7();
        let good = AgentName {
            identity,
            generation: 7,
        };
        assert_eq!(good.uri(), format!("urn:infra:agent:{identity}:7"));
        assert_eq!(AgentName::read(&good.uri()), Some(good));
        for other in [
            String::new(),
            "urn:infra:agent:".to_owned(),
            format!("urn:infra:agent:{identity}"),
            format!("urn:infra:agent:{identity}:"),
            format!("urn:infra:agent:{identity}:+7"),
            format!("urn:infra:agent:{identity}:07"),
            format!("urn:infra:agent:{identity}:7:7"),
            format!("urn:infra:agent:{}:7", identity.simple()),
            format!("urn:infra:reader:{identity}:7"),
        ] {
            assert_eq!(AgentName::read(&other), None, "{other}");
        }
    }
}
