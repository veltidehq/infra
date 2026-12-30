//! Tests of the whole command with a pretend Server and a folder of its own.

use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::CertificateSigningRequestParams;
use rustls::pki_types::CertificateSigningRequestDer;
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};

use super::*;
use crate::identity::tests::Place;
use crate::pretend_server::{
    Answer, Authority, PretendServer, Shown, assert_nobody_connected, http, whole_request,
};

const SECRET: [u8; 32] = [7; 32];
const NO_PROOF: &str = "not-a-proof-of-infra";

fn proof(authority: &Authority) -> String {
    let [fingerprint, secret] =
        [authority.fingerprint(), SECRET].map(|part| URL_SAFE_NO_PAD.encode(part));
    format!("infra-agent.{fingerprint}.{secret}\n")
}

/// What the Agent says about a join that failed. NOTE: a failure here does not show the text, because it has a secret.
fn said(error: &Error) -> String {
    let text = format!("{error} {error:?}");
    let secret = URL_SAFE_NO_PAD.encode(SECRET);
    let has_secret = [secret.as_str(), "PRIVATE KEY", NO_PROOF]
        .iter()
        .any(|one| text.contains(one));
    assert!(!has_secret, "a message has the proof or the private key");
    error.to_string()
}

fn file(place: &Place) -> PathBuf {
    place.folder().join("identity.json")
}

type Change = fn(&mut Value);

/// Joins a pretend Server that changes its good answer with `change`.
async fn join_with(place: &Place, change: Change) -> Result<String, Error> {
    join_and_answer(place, move |mut answer| {
        change(&mut answer);
        http(201, &answer.to_string())
    })
    .await
}

/// Joins a pretend Server that makes the text of its answer from the good one.
async fn join_and_answer(
    place: &Place,
    answer: impl FnOnce(Value) -> String + Send + 'static,
) -> Result<String, Error> {
    let authority = Arc::new(Authority::new());
    let signer = authority.clone();
    let server = PretendServer::start(Shown::by(&authority), move |request| {
        Answer::Text(answer(signer.answer(&request)))
    })
    .await;
    join(
        &place.folder(),
        &server.address,
        proof(&authority).as_bytes(),
    )
    .await
}

/// The bytes of the private key itself, which PKCS#8 has after the version of the inner key and its own length.
fn private_number(key: &KeyPair) -> Vec<u8> {
    let begin = [2, 1, 1, 4, 48];
    let der = key.serialized_der();
    let place = der.windows(begin.len()).position(|part| part == begin);
    let number = &der[place.unwrap() + begin.len()..][..48];
    number.to_vec()
}

/// The private key never leaves the Machine, in no field and no part of the request. No message shows a value.
fn assert_only_the_public_key_went_out(request: &Value, private_key: &str) {
    let text = request["certificate_request"].as_str().unwrap();
    assert_eq!(text.matches("-----BEGIN ").count(), 1, "one PEM block");
    let title = "CERTIFICATE REQUEST-----";
    let is_all = text.starts_with(&format!("-----BEGIN {title}"))
        && text.trim_end().ends_with(&format!("-----END {title}"));
    assert!(is_all, "text beside the certificate request");
    let der = CertificateSigningRequestDer::from_pem_slice(text.as_bytes()).unwrap();
    let has = |part: &[u8]| der.windows(part.len()).any(|one| one == part);
    let key = KeyPair::from_pem(private_key).unwrap();
    // The control: the search finds the public key.
    assert!(has(key.public_key_raw()), "the request of another key");
    assert!(!has(&private_number(&key)), "the private key in DER");
    let lines = private_key.lines().filter(|line| line.len() == 64);
    let lines: Vec<_> = lines.collect();
    assert!(!lines.is_empty(), "no whole line of the private key");
    assert!(!lines.iter().any(|line| has(line.as_bytes())), "in PEM");
    // The key in another form needs a place, and the request has only what the library always writes.
    let read = CertificateSigningRequestParams::from_der(&der).unwrap();
    let asks_for_nothing = read.params == CertificateParams::default();
    assert!(asks_for_nothing, "a name or an extension in the request");
}

#[tokio::test]
async fn a_good_answer_is_saved() {
    let place = Place::new();
    let authority = Arc::new(Authority::new());
    let signer = authority.clone();
    let server = PretendServer::start(Shown::by(&authority), move |request| {
        Answer::Text(http(201, &signer.answer(&request).to_string()))
    })
    .await;
    let proof = proof(&authority);
    let name = join(&place.folder(), &server.address, proof.as_bytes()).await;
    let name = name.unwrap();
    // The name that the Machine has now. `/etc/hostname` can have another one, or be absent.
    assert_eq!(HOST_NAME, "/proc/sys/kernel/hostname");
    assert_eq!(Some(&name), host_name(Path::new(HOST_NAME)).as_ref());
    let saved: Value = serde_json::from_slice(&std::fs::read(file(&place)).unwrap()).unwrap();
    assert_eq!(saved["format_version"], 1);
    assert_eq!(saved["address"], server.address.to_string());
    let private_key = saved["private_key"].as_str().unwrap();
    let key = KeyPair::from_pem(private_key).unwrap();
    assert!(key.algorithm() == &PKCS_ECDSA_P384_SHA384, "another curve");

    let request = whole_request(&server.received.await.unwrap()).unwrap();
    let fields: Vec<_> = request.as_object().unwrap().keys().collect();
    let expected = [
        "certificate_request",
        "hardware_id",
        "name",
        "proof",
        "protocol_version",
    ];
    assert_eq!(fields, expected);
    assert_eq!(request["hardware_id"], json!(hardware_id(Path::new("/"))));
    assert_eq!(request["protocol_version"], 1);
    assert_eq!(request["name"], name);
    assert!(request["proof"] == proof.trim_end(), "another proof");
    assert_only_the_public_key_went_out(&request, private_key);

    // The next one stops before it reads the proof or connects.
    let address = Address::read("127.0.0.1:1").unwrap();
    let mut input = &b"a line that nobody reads"[..];
    let error = join(&place.folder(), &address, &mut input).await;
    let error = said(&error.err().unwrap());
    assert!(error.contains(file(&place).to_str().unwrap()), "{error}");
    assert!(input.starts_with(b"a line"), "it read the input");
}

#[tokio::test]
async fn each_join_makes_its_own_key() {
    let mut keys = Vec::new();
    for place in [Place::new(), Place::new()] {
        join_with(&place, |_| ()).await.unwrap();
        let saved: Value = serde_json::from_slice(&std::fs::read(file(&place)).unwrap()).unwrap();
        keys.push(saved["private_key"].as_str().unwrap().to_owned());
    }
    // No message has a key.
    assert!(keys[0] != keys[1], "two Machines have the same key");
}

#[tokio::test]
async fn an_answer_that_does_not_fit_leaves_no_identity() {
    let changes: [(&str, Change); 5] = [
        ("another authority", |answer| {
            answer["certificate_authority"] = Authority::new().certificate.pem().into();
        }),
        ("the certificate of another key", |answer| {
            answer["certificate"] = Authority::new().certificate.pem().into();
        }),
        ("no certificate", |answer| {
            answer["certificate"] = "one".into()
        }),
        ("no ID", |answer| answer["machine_id"] = "../1".into()),
        ("an unknown field", |answer| answer["later"] = true.into()),
    ];
    for (name, change) in changes {
        let place = Place::new();
        let error = said(&join_with(&place, change).await.err().unwrap());
        assert!(error.contains(POSSIBLY_ADDED), "{name}: {error}");
        assert_eq!(std::fs::read_dir(place.folder()).unwrap().count(), 0);
    }
}

/// A port that sees each connection, also one that ends without a byte.
fn watched_port() -> (TcpListener, Address) {
    let port = TcpListener::bind("127.0.0.1:0").unwrap();
    port.set_nonblocking(true).unwrap();
    let address = Address::read(&port.local_addr().unwrap().to_string()).unwrap();
    // The control: it sees a connection.
    drop(TcpStream::connect(port.local_addr().unwrap()).unwrap());
    assert!(port.accept().is_ok());
    (port, address)
}

#[tokio::test]
async fn without_a_proof_nothing_goes_out() {
    let (port, address) = watched_port();
    for input in [String::new(), format!("{NO_PROOF}\n")] {
        let place = Place::new();
        let error = join(&place.folder(), &address, input.as_bytes()).await;
        let error = error.err().unwrap();
        said(&error);
        assert!(matches!(error, Error::NoProof));
        assert!(!file(&place).exists());
    }
    assert_nobody_connected(&port);
}

#[tokio::test]
async fn a_machine_that_cannot_save_its_identity_says_that_infra_possibly_has_it() {
    let place = Place::new();
    let in_the_way = file(&place);
    let joined = join_and_answer(&place, move |answer| {
        // Nothing can replace a folder with a file.
        std::fs::create_dir(in_the_way).unwrap();
        http(201, &answer.to_string())
    });
    let error = joined.await.err().unwrap();
    assert!(matches!(error, Error::NotSaved(_)));
    let error = said(&error);
    assert!(error.contains(POSSIBLY_ADDED), "{error}");
    assert!(file(&place).is_dir());
}

#[tokio::test]
async fn a_clear_refusal_does_not_say_that_infra_possibly_has_the_machine() {
    for code in ["proof_ended", "proof_withdrawn", "proof_unknown"] {
        let place = Place::new();
        let body = format!(r#"{{"error": {{"code": "{code}"}}}}"#);
        let error = join_and_answer(&place, move |_| http(403, &body)).await;
        let error = said(&error.err().unwrap());
        assert!(!error.contains("possibly"), "{code}: {error}");
    }
}

#[tokio::test]
async fn a_folder_that_takes_no_file_stops_the_join_before_it_connects() {
    let (port, address) = watched_port();
    let place = Place::new();
    // Nobody can remove this as a file, also not root.
    std::fs::create_dir_all(place.folder().join("identity.json.new")).unwrap();
    let proof = proof(&Authority::new());
    let error = join(&place.folder(), &address, proof.as_bytes()).await;
    let error = error.err().unwrap();
    said(&error);
    assert!(matches!(error, Error::Folder(_)));
    assert_nobody_connected(&port);
}

#[test]
fn only_a_name_that_infra_can_use_is_the_name_of_the_machine() {
    let place = Place::new();
    std::fs::create_dir(place.folder()).unwrap();
    let file = place.folder().join("hostname");
    for (text, expected) in [
        ("web-01\n", Some("web-01")),
        ("Web-01.example\n", Some("Web-01.example")),
        ("w\u{e9}b\n", None),
        ("web 01\n", None),
        ("(none)\n", None),
        ("\n", None),
    ] {
        std::fs::write(&file, text).unwrap();
        assert_eq!(host_name(&file).as_deref(), expected, "{text:?}");
    }
}

#[test]
fn only_a_uuid_of_a_machine_with_systemd_that_is_no_container_is_a_hardware_id() {
    let place = Place::new();
    let root = place.folder();
    std::fs::create_dir_all(root.join(SYSTEMD_RUNS)).unwrap();
    assert_eq!(hardware_id(&root), None, "no file");
    let file = root.join(PRODUCT_UUID);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let id = "4C4C4544-0042-3510-8052-B4C04F4D3432";
    for (text, expected) in [
        ("", None),
        ("Not Settable\n", None),
        ("4C4C4544-0042\n", None),
        (&format!("{id}\n"), Some(id)),
    ] {
        std::fs::write(&file, text).unwrap();
        assert_eq!(hardware_id(&root).as_deref(), expected, "{text:?}");
    }
    for mark in ["run/systemd/container", ".dockerenv"] {
        let mark = root.join(mark);
        std::fs::write(&mark, "").unwrap();
        assert_eq!(hardware_id(&root), None, "a container with {mark:?}");
        std::fs::remove_file(mark).unwrap();
        assert_eq!(hardware_id(&root).as_deref(), Some(id), "no container");
    }
    std::fs::remove_dir(root.join(SYSTEMD_RUNS)).unwrap();
    assert_eq!(hardware_id(&root), None, "a container without systemd");
}
