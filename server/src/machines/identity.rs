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
use crate::history::{self, Action, Outcome, Person};
use crate::secrets::{MasterKey, Purpose};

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

    /// The private key opens with this master key, and it is the one of the certificate.
    fn fits(&self, master_key: &MasterKey) -> bool {
        let row = row(self.id, &self.certificate);
        let key = master_key.open(Purpose::AuthorityKey, &row, &self.sealed_key);
        let key = key.and_then(|key| KeyPair::try_from(key).ok());
        let certificate = parse_x509_certificate(&self.certificate).ok();
        key.zip(certificate).is_some_and(|(key, (_, certificate))| {
            *key.public_key_raw() == *certificate.public_key().subject_public_key.data
        })
    }
}

/// The bytes that bind the private key to its row. Both parts have a fixed length.
fn row(id: Uuid, certificate: &[u8]) -> Vec<u8> {
    [id.as_bytes(), sha_256(certificate).as_ref()].concat()
}

fn sha_256(bytes: &[u8]) -> digest::Digest {
    digest::digest(&digest::SHA256, bytes)
}

/// Makes the certificate authority at the first start. At each later start, refuses a master key that does not open it.
pub async fn ensure_identity(
    connection: &mut PgConnection,
    master_key: &MasterKey,
) -> Result<(), Error> {
    let mut transaction = connection.begin().await?;
    let known: Option<Authority> =
        sqlx::query_as("SELECT id, certificate, sealed_key FROM machines.certificate_authorities")
            .fetch_optional(&mut *transaction)
            .await?;
    if let Some(authority) = known {
        // Else the connection of the lock stays in this transaction until its next use.
        transaction.rollback().await?;
        return if authority.fits(master_key) {
            Ok(())
        } else {
            Err(Error::MasterKeyDoesNotFit)
        };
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
    Ok(())
}

/// The SHA-256 of the certificate, with which a new Agent recognises this Server.
pub async fn fingerprint(transaction: &mut Transaction<'_, Postgres>) -> Result<String, Error> {
    let certificate: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT certificate FROM machines.certificate_authorities")
            .fetch_optional(&mut **transaction)
            .await?;
    let certificate = certificate.ok_or(Error::NoIdentity)?;
    Ok(URL_SAFE_NO_PAD.encode(sha_256(&certificate)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::KEY;
    use base64::engine::general_purpose::STANDARD;

    fn master_key(byte: u8) -> MasterKey {
        let text = STANDARD.encode([byte; 32]);
        MasterKey::read(|name| (name == KEY).then(|| text.clone())).unwrap()
    }

    #[test]
    fn an_authority_fits_only_its_master_key_and_its_own_row() {
        let authority = Authority::create(&master_key(1)).unwrap();
        assert!(authority.fits(&master_key(1)));
        assert!(!authority.fits(&master_key(2)));
        let other = Authority::create(&master_key(1)).unwrap();
        let other_id = Authority {
            id: other.id,
            certificate: authority.certificate.clone(),
            sealed_key: authority.sealed_key.clone(),
        };
        assert!(!other_id.fits(&master_key(1)));
        let other_certificate = Authority {
            certificate: other.certificate,
            ..authority
        };
        assert!(!other_certificate.fits(&master_key(1)));
    }

    /// NOTE: the binding is written out here. A change of it locks each database that exists out of its authority.
    #[test]
    fn the_key_is_bound_to_the_id_and_then_to_the_hash_of_the_certificate() {
        let master_key = master_key(1);
        let authority = Authority::create(&master_key).unwrap();
        let hash = digest::digest(&digest::SHA256, &authority.certificate);
        let bound = [authority.id.as_bytes().as_slice(), hash.as_ref()].concat();
        assert_eq!(bound.len(), 16 + 32);
        let key = master_key.open(Purpose::AuthorityKey, &bound, &authority.sealed_key);
        // The value is PKCS#8 in DER, with a key on the curve P-384.
        let key = KeyPair::try_from(key.unwrap()).unwrap();
        assert!(key.algorithm() == &PKCS_ECDSA_P384_SHA384);
        let (_, certificate) = parse_x509_certificate(&authority.certificate).unwrap();
        let public_key = &certificate.public_key().subject_public_key.data;
        assert_eq!(*key.public_key_raw(), **public_key);
        let ecdsa_with_sha384 = "1.2.840.10045.4.3.3";
        let signed_with = certificate.signature_algorithm.algorithm.to_id_string();
        assert_eq!(signed_with, ecdsa_with_sha384);
    }

    /// The key opens here, so only the comparison with the certificate can refuse it.
    #[test]
    fn a_key_that_opens_and_is_not_the_one_of_the_certificate_does_not_fit() {
        let master_key = master_key(1);
        let mut authority = Authority::create(&master_key).unwrap();
        let row = row(authority.id, &authority.certificate);
        let purpose = Purpose::AuthorityKey;
        let own = master_key.open(purpose, &row, &authority.sealed_key);
        let foreign = KeyPair::generate().unwrap().serialize_der();
        for (key, fits) in [
            (own.unwrap(), true),
            (foreign, false),
            (b"no key".to_vec(), false),
        ] {
            authority.sealed_key = master_key.seal(purpose, &row, &key).unwrap();
            assert_eq!(authority.fits(&master_key), fits);
        }
    }
}
