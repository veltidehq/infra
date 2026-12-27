//! The certificate authority of this Server. It is made one time and never replaced, because each Agent trusts only this one.

use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P384_SHA384,
};
use sqlx::{Connection, FromRow, PgConnection, Postgres, Transaction};
use uuid::Uuid;
use x509_parser::parse_x509_certificate;

use super::Error;
use super::certificates::OpenAuthority;
use crate::history::{self, Action, Outcome, Person};
use crate::secrets::{MasterKey, Purpose};

const HAS_MACHINES: &str = "SELECT EXISTS (SELECT FROM machines.machines)";

#[derive(FromRow)]
struct Authority {
    id: Uuid,
    /// X.509 in DER.
    certificate: Vec<u8>,
    sealed_key: Vec<u8>,
}

impl Authority {
    fn create(master_key: &MasterKey) -> Result<Self, Error> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Infra certificate authority");
        // It signs certificates of Servers and Agents, and no other authority.
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        // NOTE: the dates stay 1975 to 4096, because an end date or a wrong clock would cut off all Agents at one time.
        // Named here, so that a new version of the library cannot change the key of a new install.
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(|_| Error::Certificate)?;
        let certificate = params.self_signed(&key).map_err(|_| Error::Certificate)?;
        let certificate = certificate.der().to_vec();
        let id = Uuid::now_v7();
        let sealed_key = master_key
            .seal(
                Purpose::AuthorityKey,
                &row(id, &certificate),
                key.serialized_der(),
            )
            .map_err(Error::Encryption)?;
        Ok(Self {
            id,
            certificate,
            sealed_key,
        })
    }

    /// The private key, when it opens with this master key and is the one of the certificate.
    fn key(&self, master_key: &MasterKey) -> Option<KeyPair> {
        let row = row(self.id, &self.certificate);
        let key = master_key.open(Purpose::AuthorityKey, &row, &self.sealed_key)?;
        let key = KeyPair::try_from(key).ok()?;
        let (_, certificate) = parse_x509_certificate(&self.certificate).ok()?;
        let public_key = &certificate.public_key().subject_public_key.data;
        (*key.public_key_raw() == **public_key).then_some(key)
    }

    fn open(self, master_key: &MasterKey) -> Result<OpenAuthority, Error> {
        let key = self.key(master_key).ok_or(Error::MasterKeyDoesNotFit)?;
        OpenAuthority::new(self.certificate, key)
    }
}

/// The bytes that bind the private key to its row. Both parts have a fixed length.
fn row(id: Uuid, certificate: &[u8]) -> Vec<u8> {
    [id.as_bytes(), sha_256(certificate).as_ref()].concat()
}

fn sha_256(bytes: &[u8]) -> digest::Digest {
    digest::digest(&digest::SHA256, bytes)
}

/// The SHA-256 of a certificate in DER, in base64url without padding. An Agent compares this text.
fn fingerprint_of(certificate: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(sha_256(certificate))
}

/// Opens the certificate authority. Makes it when there is none and no Machine trusts a lost one.
pub async fn ensure_identity(
    connection: &mut PgConnection,
    master_key: &MasterKey,
) -> Result<OpenAuthority, Error> {
    let mut transaction = connection.begin().await?;
    let known: Option<Authority> =
        sqlx::query_as("SELECT id, certificate, sealed_key FROM machines.certificate_authorities")
            .fetch_optional(&mut *transaction)
            .await?;
    if let Some(authority) = known {
        // Else the connection of the lock stays in this transaction until its next use.
        transaction.rollback().await?;
        return authority.open(master_key);
    }
    if sqlx::query_scalar(HAS_MACHINES)
        .fetch_one(&mut *transaction)
        .await?
    {
        return Err(Error::LostAuthority);
    }
    let authority = Authority::create(master_key)?;
    sqlx::query(
        "INSERT INTO machines.certificate_authorities (id, certificate, sealed_key)
         VALUES ($1, $2, $3)",
    )
    .bind(authority.id)
    .bind(&authority.certificate)
    .bind(&authority.sealed_key)
    .execute(&mut *transaction)
    .await?;
    let (action, person) = (Action::ServerIdentityCreated, Person::Infra);
    history::record(&mut transaction, action, person, Outcome::Done).await?;
    transaction.commit().await?;
    tracing::info!("the Server has a new certificate authority");
    authority.open(master_key)
}

/// The SHA-256 of the certificate, with which a new Agent recognises this Server.
pub async fn fingerprint(transaction: &mut Transaction<'_, Postgres>) -> Result<String, Error> {
    let certificate: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT certificate FROM machines.certificate_authorities")
            .fetch_optional(&mut **transaction)
            .await?;
    let certificate = certificate.ok_or(Error::NoIdentity)?;
    Ok(fingerprint_of(&certificate))
}

#[cfg(test)]
mod tests;
