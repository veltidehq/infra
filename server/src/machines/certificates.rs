//! The certificates that the authority of this Server signs: its own one for the Agent port, and one for each Agent.

use std::time::{Duration, SystemTime};

use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use infra_protocol::SERVER_NAME;
use rcgen::{
    CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, PublicKey,
    PublicKeyData, SanType, SerialNumber, SubjectPublicKeyInfo,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateSigningRequestDer, PrivateKeyDer};
use uuid::Uuid;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::oid_registry::{OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384};
use x509_parser::prelude::FromDer;
use x509_parser::time::ASN1Time;

use super::Error;
use super::client_certificate::{AgentName, ClientCertificate};

const HOUR: Duration = Duration::from_secs(60 * 60);
/// A clock of a Machine that is behind by less than this does not refuse a new certificate.
const BEGIN_BEFORE: Duration = HOUR;
const LIFETIME: Duration = Duration::from_secs(90 * 24 * 60 * 60);
/// A point on the curve P-384 that is not compressed: the byte 4 and two numbers of 48 bytes.
const POINT_LENGTH: usize = 1 + 2 * 48;
const POINT_START: u8 = 4;

/// The authority with its private key. NOTE: no `Debug`, so that no log can have it.
pub struct OpenAuthority {
    certificate: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

/// What the Server shows at the Agent port. The key is only in memory.
pub struct ServerIdentity {
    /// Its own certificate, then the authority, in which an Agent looks for the fingerprint.
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl OpenAuthority {
    pub fn new(certificate: Vec<u8>, key: KeyPair) -> Result<Self, Error> {
        let certificate = CertificateDer::from(certificate);
        let issuer = Issuer::from_ca_cert_der(&certificate, key).map_err(|_| Error::Certificate)?;
        Ok(Self {
            certificate,
            issuer,
        })
    }

    /// Who signs the certificate of each Agent.
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    pub fn pem(&self) -> String {
        pem(&self.certificate)
    }

    /// A new key and its certificate, for one start of the Server.
    pub fn server_identity(&self) -> Result<ServerIdentity, Error> {
        let mut params = params("Infra Server", KeyUse::Server)?;
        let name = SERVER_NAME.try_into().map_err(|_| Error::Certificate)?;
        params.subject_alt_names = vec![SanType::DnsName(name)];
        // NOTE: the dates stay those of the authority, 1975 to 4096, so that a wrong clock of a Machine cuts nothing off.
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(|_| Error::Certificate)?;
        let own = self.sign(&params, &key)?;
        Ok(ServerIdentity {
            chain: vec![own, self.certificate.clone()],
            key: PrivateKeyDer::try_from(key.serialize_der()).map_err(|_| Error::Certificate)?,
        })
    }

    /// The certificate of an Agent in PEM. Only the key comes from its request.
    pub fn sign_agent(
        &self,
        key: &AgentKey,
        identity: Uuid,
        generation: i32,
    ) -> Result<String, Error> {
        let name = AgentName {
            identity,
            generation,
        };
        let begin = ASN1Time::new((SystemTime::now() - BEGIN_BEFORE).into());
        self.sign_until_90_days(&key.0, name, begin)
    }

    /// The same certificate with a new end date and a new serial number.
    /// NOTE: the begin date stays, or a Server clock that was ahead would give each Agent one in the future.
    pub fn renew(&self, shown: &ClientCertificate) -> Result<String, Error> {
        let name = shown.name.ok_or(Error::IdentityUnknown)?;
        let key = SubjectPublicKeyInfo::from_der(&shown.public_key);
        let key = key.map_err(|_| Error::Certificate)?;
        self.sign_until_90_days(&key, name, shown.begin)
    }

    fn sign_until_90_days(
        &self,
        key: &impl PublicKeyData,
        name: AgentName,
        begin: ASN1Time,
    ) -> Result<String, Error> {
        let mut params = params(&name.identity.to_string(), KeyUse::Agent)?;
        let uri = name.uri().try_into().map_err(|_| Error::Certificate)?;
        params.subject_alt_names = vec![SanType::URI(uri)];
        params.not_before = begin.to_datetime();
        params.not_after = (SystemTime::now() + LIFETIME).into();
        Ok(pem(&self.sign(&params, key)?))
    }

    fn sign(
        &self,
        params: &CertificateParams,
        key: &impl PublicKeyData,
    ) -> Result<CertificateDer<'static>, Error> {
        let signed = params.signed_by(key, &self.issuer);
        Ok(signed.map_err(|_| Error::Certificate)?.into())
    }
}

enum KeyUse {
    Server,
    Agent,
}

/// NOTE: without a serial number, the library makes it from the key, and two certificates of one key get the same.
fn params(subject: &str, key_use: KeyUse) -> Result<CertificateParams, Error> {
    let mut serial = [0; 16];
    rand::fill(&mut serial).map_err(|_| Error::Random)?;
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, subject);
    let mut params = CertificateParams::default();
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    params.distinguished_name = distinguished_name;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![match key_use {
        KeyUse::Server => ExtendedKeyUsagePurpose::ServerAuth,
        KeyUse::Agent => ExtendedKeyUsagePurpose::ClientAuth,
    }];
    Ok(params)
}

/// The public key of an Agent, which proved that it has the private one.
pub struct AgentKey(PublicKey);

impl AgentKey {
    /// Takes the key of a PKCS#10 request in PEM, and nothing else of it. `None` when it is no key on the curve P-384.
    pub fn read(request: &str) -> Option<Self> {
        let der = CertificateSigningRequestDer::from_pem_slice(request.as_bytes()).ok()?;
        let (rest, read) = X509CertificationRequest::from_der(&der).ok()?;
        let key = &read.certification_request_info.subject_pki;
        // NOTE: `algorithm` of the library is the one of the signature, and P-256 can sign with SHA-384 too.
        let curve = key.algorithm.parameters.as_ref()?.as_oid().ok()?;
        let is_p384 = key.algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
            && curve == OID_NIST_EC_P384
            && key.subject_public_key.data.len() == POINT_LENGTH
            && key.subject_public_key.data.first() == Some(&POINT_START);
        if !rest.is_empty() || !is_p384 {
            return None;
        }
        // This checks the signature.
        let request = CertificateSigningRequestParams::from_der(&der).ok()?;
        let has_its_signature = request.public_key.algorithm() == &PKCS_ECDSA_P384_SHA384;
        has_its_signature.then_some(Self(request.public_key))
    }

    /// SubjectPublicKeyInfo in DER.
    pub fn der(&self) -> Vec<u8> {
        self.0.subject_public_key_info()
    }
}

fn pem(certificate: &CertificateDer<'_>) -> String {
    let text = STANDARD.encode(certificate);
    let mut pem = "-----BEGIN CERTIFICATE-----\n".to_owned();
    for (place, sign) in text.chars().enumerate() {
        if place > 0 && place % 64 == 0 {
            pem.push('\n');
        }
        pem.push(sign);
    }
    pem + "\n-----END CERTIFICATE-----\n"
}

#[cfg(test)]
pub mod tests;
