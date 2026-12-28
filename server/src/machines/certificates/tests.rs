//! Tests of the certificates without a database: which key the Server takes, and what it signs.

use super::*;
use rcgen::{
    BasicConstraints, IsCa, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P521_SHA384, PKCS_ED25519,
    SignatureAlgorithm,
};
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

/// A key on the curve P-256 with a signature of ECDSA with SHA-384, as `openssl req -sha384` makes it.
const P256_WITH_SHA384: &str = "-----BEGIN CERTIFICATE REQUEST-----
MIHMMHMCAQAwETEPMA0GA1UEAwwGd2ViLTAxMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAE3n8glUiqgtc7TX7pZcou/1qmDDZ2b0Qj7jPqeq4rUeaqD5S32HuIeAvp
JsHYF5rUng1DE6uov0FAKPGHdfPyeKAAMAoGCCqGSM49BAMDA0kAMEYCIQC/9R0y
G4mHB7aWg+ZeBnCX0RqcsFducpI9Js8YAWhJQQIhAO/+KdZEPHyQG3zukh++Psbh
8uJnczulq8NkQerGM1t+
-----END CERTIFICATE REQUEST-----
";

/// A good signature, and a point on the curve P-384 in its short form, as `openssl ec -conv_form compressed` gives it.
const COMPRESSED_POINT: &str = "-----BEGIN CERTIFICATE REQUEST-----
MIHYMGACAQAwETEPMA0GA1UEAwwGd2ViLTAxMEYwEAYHKoZIzj0CAQYFK4EEACID
MgACC3cmg45QGiygMzCYOUuQ5kJCH3mT0P9S/zwFbZhNNMmh6M6p1bDte97ftPHT
PbP1oAAwCgYIKoZIzj0EAwMDaAAwZQIxAP2M8gnE3NIP86Nxeg/2X6xYW3Lc/5CD
UaBC6j2lsqtT8BUTWfmgl25oQT8JabrKuAIwIelG0gHOAVgoXEUDtgU/yBc6Mp93
ZymJ3HmkyWTcnyocpOGmgqEx0jO4MjZSRdtN
-----END CERTIFICATE REQUEST-----
";

pub fn authority() -> OpenAuthority {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let certificate = params.self_signed(&key).unwrap();
    OpenAuthority::new(certificate.der().to_vec(), key).unwrap()
}

/// A request in PEM that is signed with a new key of this type.
pub fn request_with(algorithm: &'static SignatureAlgorithm) -> String {
    let key = KeyPair::generate_for(algorithm).unwrap();
    let request = CertificateParams::default().serialize_request(&key);
    request.unwrap().pem().unwrap()
}

/// The certificate and the key of an Agent of this authority.
pub fn agent_of(authority: &OpenAuthority) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let request = CertificateParams::default().serialize_request(&key);
    let request = AgentKey::read(&request.unwrap().pem().unwrap()).unwrap();
    let pem = authority.sign_agent(&request, Uuid::now_v7(), 1).unwrap();
    let certificate = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    (certificate, key)
}

/// A certificate of this authority that ended, and its key.
pub fn ended(
    authority: &OpenAuthority,
    is_of_a_server: bool,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let key_use = if is_of_a_server {
        KeyUse::Server
    } else {
        KeyUse::Agent
    };
    let mut params = params("one", key_use).unwrap();
    params.not_after = rcgen::date_time_ymd(2020, 1, 1);
    let certificate = authority.sign(&params, &key).unwrap();
    let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    (certificate, key)
}

#[test]
fn only_a_signed_request_with_a_key_on_p_384_is_read() {
    let good = request_with(&PKCS_ECDSA_P384_SHA384);
    assert!(AgentKey::read(&good).is_some());
    let mut other_signature = CertificateSigningRequestDer::from_pem_slice(good.as_bytes())
        .unwrap()
        .to_vec();
    *other_signature.last_mut().unwrap() ^= 1;
    let other_signature = STANDARD.encode(other_signature);
    let title = "CERTIFICATE REQUEST-----";
    for (name, request) in [
        ("no PEM", "a request".to_owned()),
        (
            "another signature",
            format!("-----BEGIN {title}\n{other_signature}\n-----END {title}\n"),
        ),
        ("P-256", request_with(&PKCS_ECDSA_P256_SHA256)),
        ("P-256 with SHA-384", P256_WITH_SHA384.to_owned()),
        ("P-521 with SHA-384", request_with(&PKCS_ECDSA_P521_SHA384)),
        ("Ed25519", request_with(&PKCS_ED25519)),
        ("a compressed point", COMPRESSED_POINT.to_owned()),
    ] {
        assert!(AgentKey::read(&request).is_none(), "{name}");
    }
}

#[test]
fn the_certificate_of_an_agent_names_its_identity_and_ends_after_90_days() {
    let key = AgentKey::read(&request_with(&PKCS_ECDSA_P384_SHA384)).unwrap();
    let identity = Uuid::now_v7();
    let pem = authority().sign_agent(&key, identity, 7).unwrap();
    let certificate = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let (_, certificate) = parse_x509_certificate(&certificate).unwrap();
    assert_eq!(certificate.subject().to_string(), format!("CN={identity}"));
    let names = certificate.subject_alternative_name().unwrap().unwrap();
    let own_name = format!("urn:infra:agent:{identity}:7");
    assert_eq!(names.value.general_names, [GeneralName::URI(&own_name)]);
    let usage = certificate.key_usage().unwrap().unwrap();
    let digital_signature_only = 1;
    assert_eq!(usage.value.flags, digital_signature_only);
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let now = i64::try_from(now.unwrap().as_secs()).unwrap();
    let validity = certificate.validity();
    let begin = now - validity.not_before.timestamp();
    let end = validity.not_after.timestamp() - now;
    let (hour, minute) = (60 * 60, 60);
    assert!((begin - hour).abs() < minute, "it began {begin} s ago");
    assert!((end - 90 * 24 * hour).abs() < minute, "it ends in {end} s");
}

/// The trust of the certificate has its test in `server/tests/machines/certificate.rs`.
#[test]
fn a_certificate_has_only_the_use_of_its_owner_and_a_serial_number_of_its_own() {
    let authority = authority();
    let key = AgentKey::read(&request_with(&PKCS_ECDSA_P384_SHA384)).unwrap();
    let sign = || authority.sign_agent(&key, Uuid::now_v7(), 1).unwrap();
    let read = |pem: String| CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let agents = [read(sign()), read(sign())];
    let server = authority.server_identity().unwrap().chain.remove(0);
    let mut serials = Vec::new();
    for (certificate, is_server) in [(&agents[0], false), (&agents[1], false), (&server, true)] {
        let (_, certificate) = parse_x509_certificate(certificate).unwrap();
        let uses = certificate.extended_key_usage().unwrap().unwrap().value;
        assert_eq!(
            (uses.server_auth, uses.client_auth),
            (is_server, !is_server)
        );
        assert!(!certificate.is_ca());
        serials.push(certificate.raw_serial().to_vec());
    }
    serials.sort_unstable();
    serials.dedup();
    assert_eq!(serials.len(), 3, "two certificates have one serial number");
}

#[test]
fn a_serial_number_is_random() {
    let authority = authority();
    let key = AgentKey::read(&request_with(&PKCS_ECDSA_P384_SHA384)).unwrap();
    // Each bit that was 1 one time, and each bit that was 0 one time. The sign can take a bit of the first byte.
    let (mut ones, mut zeros) = ([0_u8; 15], [0_u8; 15]);
    for _ in 0..100 {
        let pem = authority.sign_agent(&key, Uuid::now_v7(), 1).unwrap();
        let certificate = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let (_, certificate) = parse_x509_certificate(&certificate).unwrap();
        // From the end, because DER leaves out the zeros at the begin.
        let serial = certificate.raw_serial().iter().rev();
        for (place, byte) in serial.chain(std::iter::repeat(&0)).take(15).enumerate() {
            ones[place] |= byte;
            zeros[place] |= !byte;
        }
    }
    assert_eq!((ones, zeros), ([0xff; 15], [0xff; 15]));
}

#[test]
fn the_certificate_of_the_server_has_its_name_and_the_dates_of_the_authority() {
    let chain = authority().server_identity().unwrap().chain;
    let [own, authority] = &chain[..] else {
        panic!("{} certificates", chain.len());
    };
    let (_, own) = parse_x509_certificate(own).unwrap();
    let (_, authority) = parse_x509_certificate(authority).unwrap();
    let names = own.subject_alternative_name().unwrap().unwrap();
    let expected = [GeneralName::DNSName("server.infra.internal")];
    assert_eq!(names.value.general_names, expected);
    assert_eq!(own.validity(), authority.validity());
}
