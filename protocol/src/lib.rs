//! What the Server and the Agent say to each other. This crate has no network, file or database code.

mod report;

use std::num::NonZeroU32;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub use report::{
    Fact, Facts, LIST_LIMIT, ManagedNode, ORIGINS_LIMIT, OldVersion, Package, Reason, Report,
    ReportAnswer, Service, Snap, System, TEXT_LIMIT, Update, clean,
};

/// The version of the messages here. The answer to a newer Agent has the fields of this version too.
pub const PROTOCOL_VERSION: NonZeroU32 = NonZeroU32::MIN;
/// The one address of the Agent port that needs no certificate.
pub const JOIN_PATH: &str = "/agent/v1/join";
/// The first request of each start of an Agent goes here. It opens the session of all later ones.
pub const SESSION_PATH: &str = "/agent/v1/session";
/// An Agent asks here for work. The Server holds the request for `HOLD` when it has none.
pub const WORK_PATH: &str = "/agent/v1/work";
/// An Agent sends its report here when the Server asked for it.
pub const REPORT_PATH: &str = "/agent/v1/report";
/// The one address that a certificate still opens after its end date.
pub const RENEWAL_PATH: &str = "/agent/v1/renewal";
/// The one name in the certificate of each Server. An Agent never checks the address, so the address can change.
pub const SERVER_NAME: &str = "server.infra.internal";
/// The longest request to join, in bytes.
pub const JOIN_LIMIT: usize = 16 * 1024;
/// The longest request of an Agent that joined, in bytes.
pub const AGENT_REQUEST_LIMIT: usize = 1024;
/// The longest report, in bytes.
pub const REPORT_LIMIT: usize = 4 * 1024 * 1024;
/// How long a request for work waits at the Server. The time limit of the Agent must be longer.
pub const HOLD: Duration = Duration::from_secs(60);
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
    /// The UUID in the firmware of the Machine. `None` without one, and an older Agent sends no such field.
    /// NOTE: a copy or another computer can say the same, so it proves nothing.
    #[serde(default)]
    pub hardware_id: Option<String>,
}

/// The answer to a join. Both certificates are PEM.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JoinAnswer {
    pub machine_id: String,
    pub certificate: String,
    pub certificate_authority: String,
}

/// What an Agent sends to open its session, for work and for a renewal. NOTE: its certificate says who it is, and no message does.
#[derive(Deserialize, Serialize)]
pub struct AgentRequest {
    pub protocol_version: NonZeroU32,
    /// A UUID that each start of an Agent makes for itself. A second Agent with the same certificate has another one.
    pub session_id: String,
    /// From 1. Each request of a session has another one, also a repeat.
    pub request_number: u64,
}

/// The answer to an opening. The Agent only needs to know that Infra has its session.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAnswer {}

/// The answer to a request for work.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkAnswer {
    /// `None` when the Server has no work. NOTE: without its own reader, serde takes a missing field as `None` too.
    #[serde(deserialize_with = "Option::deserialize")]
    pub operation: Option<Operation>,
    /// By the clock of the Server, because the one of a Machine can be wrong.
    pub is_renewal_due: bool,
}

/// The answer to a renewal: the new certificate in PEM, for the same key.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RenewalAnswer {
    pub certificate: String,
}

/// Reads a message, which is one JSON object. NOTE: serde also makes a struct from a list of its values.
pub fn read<T: DeserializeOwned>(message: &[u8]) -> Option<T> {
    let is_object = message.trim_ascii_start().starts_with(b"{");
    is_object.then(|| serde_json::from_slice(message).ok())?
}

/// Whether a Machine can have this name. The Agent and the Server both ask.
pub fn is_machine_name(name: &str) -> bool {
    let is_sign = |sign: u8| sign.is_ascii_alphanumeric() || b".-_".contains(&sign);
    (1..=MACHINE_NAME_LIMIT).contains(&name.len()) && name.bytes().all(is_sign)
}

#[cfg(test)]
mod tests {
    use super::Operation::{self, Reboot, Report, RunScript, Update, UpgradeAgent};
    use super::{
        AgentRequest, JoinAnswer, JoinRequest, RenewalAnswer, WorkAnswer, is_machine_name, read,
    };
    use serde_json::{Value, json};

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

    fn with(message: &Value, field: &str, value: Value) -> Value {
        let mut message = message.clone();
        message[field] = value;
        message
    }

    #[test]
    fn a_join_has_the_fields_of_version_1() {
        let mut sent = json!({
            "protocol_version": 1,
            "proof": "a proof",
            "certificate_request": "a request",
            "name": "web-01",
            "hardware_id": "4c4c4544-0042-3510-8052-b4c04f4d3432",
        });
        let request: JoinRequest = serde_json::from_value(sent.clone()).unwrap();
        assert_eq!(json!(request), sent);
        // An older Agent does not have the field, and a Machine can have no such ID.
        let mut older = sent.clone();
        older.as_object_mut().unwrap().remove("hardware_id");
        for without in [older, with(&sent, "hardware_id", json!(null))] {
            let request: JoinRequest = serde_json::from_value(without).unwrap();
            assert_eq!(json!(request)["hardware_id"], json!(null));
        }
        let wrong = with(&sent, "hardware_id", json!(7));
        assert!(serde_json::from_value::<JoinRequest>(wrong).is_err());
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
    fn an_agent_says_only_its_version_its_session_and_a_number() {
        let sent = json!({"protocol_version": 1, "session_id": "an ID", "request_number": 7});
        let read = |request: &Value| read::<AgentRequest>(request.to_string().as_bytes());
        let request = read(&sent).unwrap();
        assert_eq!(json!(request), sent);
        let mut newer = sent.clone();
        newer["protocol_version"] = json!(2);
        newer["later"] = json!({});
        assert!(read(&newer).is_some());
        for (field, wrong) in [
            ("protocol_version", json!(0)),
            ("session_id", json!(7)),
            ("session_id", json!(null)),
            ("request_number", json!(-1)),
            ("request_number", json!("7")),
            ("request_number", json!(null)),
        ] {
            let mut request = sent.clone();
            request[field] = wrong.clone();
            assert!(read(&request).is_none(), "{field}: {wrong}");
            request.as_object_mut().unwrap().remove(field);
            assert!(read(&request).is_none(), "without {field}");
        }
        for other in [json!({}), json!([1, "an ID", 7]), json!(1)] {
            assert!(read(&other).is_none(), "{other}");
        }
    }

    #[test]
    fn an_agent_refuses_work_in_another_form() {
        let no_work = WorkAnswer {
            operation: None,
            is_renewal_due: false,
        };
        let expected = json!({"operation": null, "is_renewal_due": false});
        assert_eq!(json!(no_work), expected);
        let work = |text: &str| read::<WorkAnswer>(text.as_bytes());
        assert!(work(&expected.to_string()).is_some_and(|work| work.operation.is_none()));
        let reboot = work(r#"{"operation": "reboot", "is_renewal_due": true}"#).unwrap();
        assert_eq!(
            (reboot.operation, reboot.is_renewal_due),
            (Some(Reboot), true)
        );
        for text in [
            r#"{"operation": "shell", "is_renewal_due": false}"#,
            r#"{"operation": null, "is_renewal_due": false, "later": 1}"#,
            r#"{"is_renewal_due": false}"#,
            r#"{"operation": null}"#,
            r#"{"operation": null, "is_renewal_due": null}"#,
            r#"{"operation": null, "is_renewal_due": false} {}"#,
            "[null, false]",
            "null",
            "",
        ] {
            assert!(work(text).is_none(), "{text}");
        }
    }

    #[test]
    fn an_agent_refuses_a_renewal_in_another_form() {
        let renewal = |text: &str| read::<RenewalAnswer>(text.as_bytes());
        let good = renewal(r#"{"certificate": "one"}"#).unwrap();
        assert_eq!(good.certificate, "one");
        for text in [r#"{"certificate": "one", "later": 1}"#, "{}", r#"["one"]"#] {
            assert!(renewal(text).is_none(), "{text}");
        }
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
