//! Signs certificates that no Server signs, for example one that ended, with the true authority or with another one.

use std::time::{Duration, SystemTime};

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, SanType,
};
use rustls::pki_types::CertificateDer;
use uuid::Uuid;

use crate::running_infra::Infra;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const AUTHORITY: &str = "SELECT id, certificate, sealed_key FROM machines.certificate_authorities";
/// What the encryption binds to the key before the ID and the hash, as `server/src/secrets/mod.rs` does.
const PURPOSE: &[u8] = b"authority_key\n";
pub const HOUR: i64 = 60 * 60;
pub const DAY: i64 = 24 * HOUR;

/// What a certificate says. The two times are seconds from now, and a time in the past is below 0.
pub struct Fields {
    pub subject: String,
    pub name: Option<SanType>,
    pub key_use: ExtendedKeyUsagePurpose,
    pub begin: i64,
    pub end: i64,
}

impl Fields {
    /// As the Server signs them for an Agent.
    pub fn of_an_agent(identity: Uuid, generation: i32) -> TestResult<Self> {
        let name = format!("urn:infra:agent:{identity}:{generation}");
        Ok(Self {
            subject: identity.to_string(),
            name: Some(SanType::URI(name.try_into()?)),
            key_use: ExtendedKeyUsagePurpose::ClientAuth,
            begin: -HOUR,
            end: 90 * DAY,
        })
    }

    /// The same for a certificate that ended yesterday, after its 90 days.
    pub fn of_an_expired_agent(identity: Uuid, generation: i32) -> TestResult<Self> {
        Ok(Self {
            begin: -91 * DAY,
            end: -DAY,
            ..Self::of_an_agent(identity, generation)?
        })
    }
}

fn moment(seconds_from_now: i64) -> SystemTime {
    let distance = Duration::from_secs(seconds_from_now.unsigned_abs());
    if seconds_from_now < 0 {
        SystemTime::now() - distance
    } else {
        SystemTime::now() + distance
    }
}

/// An authority with its private key. NOTE: no `Debug`, so that no message can have it.
pub struct Signer(Issuer<'static, KeyPair>);

impl Signer {
    /// The true authority of this Server, opened with its master key.
    pub async fn of(infra: &Infra) -> TestResult<Self> {
        let row = sqlx::query_as(AUTHORITY).fetch_one(&infra.database.pool);
        let (id, certificate, sealed): (Uuid, Vec<u8>, Vec<u8>) = row.await?;
        let master_key = STANDARD.decode(&infra.master_key)?;
        let master_key = RandomizedNonceKey::new(&AES_256_GCM, &master_key)?;
        let (nonce, encrypted) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce)?;
        let hash = digest::digest(&digest::SHA256, &certificate);
        let row = Aad::from([PURPOSE, id.as_bytes(), hash.as_ref()].concat());
        let mut key = encrypted.to_vec();
        let key = master_key.open_in_place(nonce, row, &mut key)?;
        Self::from_parts(&certificate, KeyPair::try_from(&*key)?)
    }

    /// An authority that looks like the true one, with another key.
    pub fn another() -> TestResult<Self> {
        let mut params = CertificateParams::default();
        let name = &mut params.distinguished_name;
        name.push(DnType::CommonName, "Infra certificate authority");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let certificate = params.self_signed(&key)?;
        Self::from_parts(certificate.der(), key)
    }

    /// Somebody who signs with the key of this certificate, also when it is not one of an authority.
    pub fn from_parts(certificate: &[u8], key: KeyPair) -> TestResult<Self> {
        let certificate = CertificateDer::from(certificate);
        Ok(Self(Issuer::from_ca_cert_der(&certificate, key)?))
    }

    /// X.509 in DER for the public key of `key`.
    pub fn sign(&self, fields: &Fields, key: &KeyPair) -> TestResult<Vec<u8>> {
        let mut params = CertificateParams::default();
        let name = &mut params.distinguished_name;
        name.push(DnType::CommonName, fields.subject.as_str());
        params.subject_alt_names = fields.name.iter().cloned().collect();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![fields.key_use.clone()];
        params.not_before = moment(fields.begin).into();
        params.not_after = moment(fields.end).into();
        Ok(params.signed_by(key, &self.0)?.der().to_vec())
    }
}
