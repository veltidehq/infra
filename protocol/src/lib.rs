//! What the Server and the Agent say to each other. This crate has no network, file or database code.

use serde::{Deserialize, Serialize};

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

#[cfg(test)]
mod tests {
    use super::Operation::{self, Reboot, Report, RunScript, Update, UpgradeAgent};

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
}
