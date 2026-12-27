//! What the Server and the Agent say to each other. This crate has no network, file or database code.

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

/// The version of the messages here. The answer to a newer Agent has the fields of this version too.
pub const PROTOCOL_VERSION: NonZeroU32 = NonZeroU32::MIN;
/// The one address of the Agent port that needs no certificate.
pub const JOIN_PATH: &str = "/agent/v1/join";
/// The one name in the certificate of each Server. An Agent never checks the address, so the address can change.
pub const SERVER_NAME: &str = "server.infra.internal";
/// The longest request to join, in bytes.
pub const JOIN_LIMIT: usize = 16 * 1024;
const MACHINE_NAME_LIMIT: usize = 64;

/// Everything that the Server can ask an Agent to do. The set is closed: an unknown operation is refused.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Report,
    Update,
    Reboot,
    RunScript,
    UpgradeAgent,
}

/// What a new Agent sends to join. The Server ignores a field that it does not know, because the Agent can be newer.
/// NOTE: no `Debug`, so that no log can have the proof.
#[derive(Deserialize, Serialize)]
pub struct JoinRequest {
    pub protocol_version: NonZeroU32,
    pub proof: String,
    /// PKCS#10 in PEM. The Server takes only its public key.
    pub certificate_request: String,
    /// The host name of the Machine.
    pub name: String,
}

/// The answer to a join. Both certificates are PEM.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JoinAnswer {
    pub machine_id: String,
    pub certificate: String,
    pub certificate_authority: String,
}

/// Whether a Machine can have this name. The Agent and the Server both ask.
pub fn is_machine_name(name: &str) -> bool {
    let is_sign = |sign: u8| sign.is_ascii_alphanumeric() || b".-_".contains(&sign);
    (1..=MACHINE_NAME_LIMIT).contains(&name.len()) && name.bytes().all(is_sign)
}

#[cfg(test)]
mod tests {
    use super::Operation::{self, Reboot, Report, RunScript, Update, UpgradeAgent};
    use super::{JoinAnswer, JoinRequest, PROTOCOL_VERSION, is_machine_name};
    use serde_json::json;

    #[test]
    fn the_five_operations_keep_their_names() {
        let operations = [Report, Update, Reboot, RunScript, UpgradeAgent];
        let names = r#"["report","update","reboot","run_script","upgrade_agent"]"#;
        assert_eq!(serde_json::to_string(&operations).unwrap(), names);
        let read: [Operation; 5] = serde_json::from_str(names).unwrap();
        assert_eq!(read, operations);
    }

    #[test]
    fn an_unknown_operation_is_refused() {
        for name in [r#""shell""#, r#""Report""#, r#""""#, r#"{"report":{}}"#] {
            assert!(serde_json::from_str::<Operation>(name).is_err(), "{name}");
        }
    }

    #[test]
    fn a_join_has_the_fields_of_version_1() {
        let request = JoinRequest {
            protocol_version: PROTOCOL_VERSION,
            proof: "a proof".to_owned(),
            certificate_request: "a request".to_owned(),
            name: "web-01".to_owned(),
        };
        let mut sent = json!({
            "protocol_version": 1,
            "proof": "a proof",
            "certificate_request": "a request",
            "name": "web-01",
        });
        assert_eq!(json!(request), sent);
        // A newer Agent can send more, and the Server still reads the request.
        sent["protocol_version"] = json!(2);
        sent["hardware"] = json!({});
        assert!(serde_json::from_value::<JoinRequest>(sent.clone()).is_ok());
        sent["protocol_version"] = json!(0);
        assert!(serde_json::from_value::<JoinRequest>(sent).is_err());
    }

    #[test]
    fn an_agent_refuses_an_unknown_field_of_the_answer() {
        let mut answer =
            json!({"machine_id": "an ID", "certificate": "one", "certificate_authority": "two"});
        assert!(serde_json::from_value::<JoinAnswer>(answer.clone()).is_ok());
        answer["later"] = json!(true);
        assert!(serde_json::from_value::<JoinAnswer>(answer).is_err());
    }

    #[test]
    fn a_name_has_1_to_64_letters_digits_and_three_other_signs() {
        let longest = "a".repeat(64);
        for name in ["a", "web-01.example", "Web_01", "-", longest.as_str()] {
            assert!(is_machine_name(name), "{name}");
        }
        let too_long = "a".repeat(65);
        for name in [
            "",
            "web 01",
            "web/01",
            "wéb",
            "web-01\n",
            "<b>",
            too_long.as_str(),
        ] {
            assert!(!is_machine_name(name), "{name:?}");
        }
    }
}
