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

#[tokio::test]
async fn a_good_answer_is_saved() {
    let place = Place::new();
    let name = join_with(&place, |_| ()).await.unwrap();
    assert_eq!(Some(name), host_name(Path::new(HOST_NAME)));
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
    assert!(error.to_string().contains(POSSIBLY_ADDED), "{error}");
    assert!(file(&place).is_dir());
}

#[tokio::test]
async fn a_clear_refusal_does_not_say_that_infra_possibly_has_the_machine() {
    for code in ["proof_ended", "proof_withdrawn", "proof_unknown"] {
        let place = Place::new();
        let body = format!(r#"{{"error": {{"code": "{code}"}}}}"#);
        let error = join_and_answer(&place, move |_| http(403, &body)).await;
        let error = error.err().unwrap().to_string();
        assert!(!error.contains("possibly"), "{code}: {error}");
    }
}

#[tokio::test]
async fn a_folder_that_takes_no_file_stops_the_join_before_it_connects() {
    let authority = Authority::new();
    let server = PretendServer::start(Shown::by(&authority), |_| Answer::End).await;
    let place = Place::new();
    // Nobody can remove this as a file, also not root.
    std::fs::create_dir_all(place.folder().join("identity.json.new")).unwrap();
    let proof = proof(&authority);
    let error = join(&place.folder(), &server.address, proof.as_bytes()).await;
    assert!(matches!(error, Err(Error::Folder(_))));
    assert!(!server.received.is_finished(), "the Agent connected");
}

#[test]
fn only_a_name_that_infra_can_use_is_the_name_of_the_machine() {
    let place = Place::new();
    std::fs::create_dir(place.folder()).unwrap();
    let file = place.folder().join("hostname");
    for (text, expected) in [
        ("web-01\n", Some("web-01")),
        ("w\u{e9}b\n", None),
        ("web 01\n", None),
        ("(none)\n", None),
        ("\n", None),
    ] {
        std::fs::write(&file, text).unwrap();
        assert_eq!(host_name(&file).as_deref(), expected, "{text:?}");
    }
}
