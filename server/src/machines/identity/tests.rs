//! Tests of the certificate authority: its row, its key and what the log shows.

use std::io::{self, Read};
use std::sync::Arc;

use super::*;
use crate::secrets::KEY;
use aws_lc_rs::rand;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use tracing_subscriber::filter::LevelFilter;

/// Made at run time, because CodeQL refuses a secret in the code of a test too.
fn master_key() -> MasterKey {
    let mut key = [0; 32];
    rand::fill(&mut key).unwrap();
    let text = STANDARD.encode(key);
    MasterKey::read(|name| (name == KEY).then(|| text.clone())).unwrap()
}

#[test]
fn an_authority_fits_only_its_master_key_and_its_own_row() {
    let own_key = master_key();
    let authority = Authority::create(&own_key).unwrap();
    assert!(authority.key(&own_key).is_some());
    assert!(!authority.key(&master_key()).is_some());
    let other = Authority::create(&own_key).unwrap();
    let other_id = Authority {
        id: other.id,
        certificate: authority.certificate.clone(),
        sealed_key: authority.sealed_key.clone(),
    };
    assert!(!other_id.key(&own_key).is_some());
    let other_certificate = Authority {
        certificate: other.certificate,
        ..authority
    };
    assert!(!other_certificate.key(&own_key).is_some());
}

/// NOTE: only with nextest, as each test that follows the log: one process for each test.
#[test]
fn no_log_has_the_private_key() {
    let master_key = master_key();
    let (mut log, writer) = io::pipe().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(LevelFilter::TRACE)
        .with_ansi(false)
        .with_writer(Arc::new(writer))
        .finish();
    let (row, sealed_key, server_key) = tracing::subscriber::with_default(subscriber, || {
        let authority = Authority::create(&master_key).unwrap();
        let row = row(authority.id, &authority.certificate);
        let sealed_key = authority.sealed_key.clone();
        // Each start of the Server does this too.
        let server = authority.open(&master_key).unwrap().server_identity();
        tracing::trace!("the end of the test");
        (row, sealed_key, server.unwrap().key)
    });
    let mut text = String::new();
    log.read_to_string(&mut text).unwrap();
    assert!(text.contains("the end of the test"), "no log");

    let key = master_key.open(Purpose::AuthorityKey, &row, &sealed_key);
    let forms = |key: &[u8]| -> [String; 4] {
        [
            key.iter().map(|byte| format!("{byte:02x}")).collect(),
            format!("{key:?}"),
            STANDARD_NO_PAD.encode(key),
            URL_SAFE_NO_PAD.encode(key),
        ]
    };
    // The messages give only the position, because CodeQL refuses a secret in the output of a test too.
    for (name, key) in [
        ("the authority", &key.unwrap()[..]),
        ("the Server", server_key.secret_der()),
    ] {
        for (position, form) in forms(key).iter().enumerate() {
            assert!(!text.contains(form), "{name}: the log has form {position}");
        }
    }
    assert!(!text.contains("PRIVATE KEY"), "the log has a title of PEM");
}

#[test]
fn an_authority_signs_only_certificates_and_has_no_practical_end() {
    let authority = Authority::create(&master_key()).unwrap();
    let (_, certificate) = parse_x509_certificate(&authority.certificate).unwrap();
    let constraints = certificate.basic_constraints().unwrap().unwrap();
    let limits = (constraints.value.ca, constraints.value.path_len_constraint);
    assert_eq!(limits, (true, Some(0)), "an authority below it");
    let usage = certificate.key_usage().unwrap().unwrap();
    let certificate_signing_only = 1 << 5;
    assert_eq!(usage.value.flags, certificate_signing_only);
    let validity = certificate.validity();
    let years = [validity.not_before, validity.not_after].map(|one| one.to_datetime().year());
    assert_eq!(years, [1975, 4096]);
}

/// NOTE: the binding is written out here. A change of it locks each database that exists out of its authority.
#[test]
fn the_key_is_bound_to_the_id_and_then_to_the_hash_of_the_certificate() {
    let master_key = master_key();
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
    let master_key = master_key();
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
        assert_eq!(authority.key(&master_key).is_some(), fits);
    }
}

/// The first example of FIPS 180-4. Its hash has a `-` and a `_`, so another base64 or a padding fails each time.
#[test]
fn the_fingerprint_is_the_sha_256_in_base64url_without_padding() {
    let expected = "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0";
    assert_eq!(fingerprint_of(b"abc"), expected);
}
