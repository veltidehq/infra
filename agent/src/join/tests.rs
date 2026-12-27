//! Tests of the whole command with a pretend Server and a folder of its own.

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use super::*;
use crate::identity::tests::Place;
use crate::pretend_server::{Answer, Authority, PretendServer, Shown, http};

fn proof(authority: &Authority) -> String {
    let [fingerprint, secret] =
        [authority.fingerprint(), [7; 32]].map(|part| URL_SAFE_NO_PAD.encode(part));
    format!("infra-agent.{fingerprint}.{secret}\n")
}

fn file(place: &Place) -> PathBuf {
    place.folder().join("identity.json")
}

type Change = fn(&mut Value);

/// Joins a pretend Server that changes its good answer with `change`.
async fn join_with(place: &Place, change: Change) -> Result<String, Error> {
    let authority = Arc::new(Authority::new());
    let signer = authority.clone();
    let server = PretendServer::start(Shown::by(&authority), move |request| {
        let mut answer = signer.answer(&request);
        change(&mut answer);
        Answer::Text(http(201, &answer.to_string()))
    })
    .await;
    join(
        &place.folder(),
        &server.address,
        proof(&authority).as_bytes(),
    )
    .await
}

#[tokio::test]
async fn a_good_answer_is_saved() {
    let place = Place::new();
    let name = join_with(&place, |_| ()).await.unwrap();
    assert_eq!(Some(name), host_name());
    let saved: Value = serde_json::from_slice(&std::fs::read(file(&place)).unwrap()).unwrap();
    assert_eq!(saved["format_version"], 1);

    // The next one stops before it reads the proof or connects.
    let address = Address::read("127.0.0.1:1").unwrap();
    let mut input = &b"a line that nobody reads"[..];
    let error = join(&place.folder(), &address, &mut input).await;
    let error = error.err().unwrap().to_string();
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
        let error = join_with(&place, change).await.err().unwrap().to_string();
        assert!(error.contains(POSSIBLY_ADDED), "{name}: {error}");
        assert_eq!(std::fs::read_dir(place.folder()).unwrap().count(), 0);
    }
}

#[tokio::test]
async fn without_a_proof_nothing_goes_out() {
    let authority = Authority::new();
    let server = PretendServer::start(Shown::by(&authority), |_| Answer::End).await;
    for input in ["", "not-a-proof-of-infra\n"] {
        let place = Place::new();
        let error = join(&place.folder(), &server.address, input.as_bytes()).await;
        assert!(matches!(error, Err(Error::NoProof)));
        assert!(!file(&place).exists());
    }
    assert!(!server.received.is_finished(), "the Agent connected");
}
