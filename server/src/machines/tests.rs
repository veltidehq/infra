//! Tests of the errors of this module: their status and code, and the codes that reach the History.

use super::*;
use axum::body::to_bytes;

/// Does not compile with a new error until somebody adds it here. Then it also needs its row in `each_error`.
fn has_a_row(error: &Error) {
    match error {
        Error::InvalidRequest | Error::EndNotPermitted | Error::NoProof => {}
        Error::NoMachine | Error::ReplacementNotOpen | Error::IdentityRevoked => {}
        Error::IdentityConflict | Error::SessionUnknown | Error::SessionReplaced => {}
        Error::ProofEnded | Error::ProofWithdrawn | Error::ProofUnknown => {}
        Error::IdentityUnknown | Error::CertificateExpired | Error::OtherMachine => {}
        Error::LostAuthority | Error::MasterKeyDoesNotFit | Error::NoIdentity => {}
        Error::Database(_) | Error::Random | Error::Certificate => {}
        Error::Encryption(_) | Error::History(_) => {}
    }
}

fn each_error() -> Vec<(Error, u16, &'static str)> {
    let encryption = Error::Encryption(secrets::Error::Encryption);
    vec![
        (Error::InvalidRequest, 400, "invalid_request"),
        (Error::EndNotPermitted, 400, "end_not_permitted"),
        (Error::NoProof, 404, "not_found"),
        (Error::NoMachine, 404, "not_found"),
        (Error::ReplacementNotOpen, 409, "replacement_not_open"),
        (Error::ProofEnded, 403, "proof_ended"),
        (Error::ProofWithdrawn, 403, "proof_withdrawn"),
        (Error::ProofUnknown, 403, "proof_unknown"),
        (Error::IdentityUnknown, 403, "identity_unknown"),
        (Error::IdentityRevoked, 403, "identity_revoked"),
        (Error::IdentityConflict, 403, "identity_conflict"),
        (Error::SessionUnknown, 409, "session_unknown"),
        (Error::SessionReplaced, 409, "session_replaced"),
        (Error::CertificateExpired, 401, "certificate_expired"),
        (Error::OtherMachine, 403, "other_machine"),
        (Error::LostAuthority, 503, "not_ready"),
        (Error::MasterKeyDoesNotFit, 503, "not_ready"),
        (Error::NoIdentity, 503, "not_ready"),
        (Error::Database("a cause".to_owned()), 503, "not_ready"),
        (Error::Random, 503, "not_ready"),
        (Error::Certificate, 503, "not_ready"),
        (encryption, 503, "not_ready"),
        (Error::History(history::Error::NotWritten), 503, "not_ready"),
    ]
}

#[tokio::test]
async fn each_error_has_its_status_and_code() {
    for (error, status, code) in each_error() {
        has_a_row(&error);
        let name = error.to_string();
        let answer = error.into_response();
        assert_eq!(answer.status().as_u16(), status, "{name}");
        let body = to_bytes(answer.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["code"], code, "{name}");
    }
}

/// The Agent port writes an entry for each join that it refuses with 403. The web tests compare the list with the words.
#[test]
fn the_contract_names_each_refusal_of_a_join_in_the_history() {
    let contract = include_str!("../../../api/openapi.yaml");
    let contract: serde_yaml::Value = serde_yaml::from_str(contract).unwrap();
    let refusal = &contract["components"]["schemas"]["HistoryEntry"]["properties"]["refusal"];
    let named = refusal["x-agent-port-codes"].as_sequence().unwrap();
    let named: Vec<_> = named.iter().filter_map(|code| code.as_str()).collect();
    let refused = each_error()
        .into_iter()
        .filter(|(_, status, _)| *status == 403);
    // Only a request with a certificate gets these four, and it has no entry.
    let of_an_agent = |error: &Error| {
        matches!(
            error,
            Error::IdentityUnknown
                | Error::IdentityRevoked
                | Error::IdentityConflict
                | Error::OtherMachine
        )
    };
    let of_a_join = refused.filter(|(error, ..)| !of_an_agent(error));
    let codes: Vec<_> = of_a_join.map(|(.., code)| code).collect();
    assert_eq!(named, codes);
}
