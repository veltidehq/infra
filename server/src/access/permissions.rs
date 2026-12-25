//! The permissions of FR-19 and the Role that has all of them.

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    View,
    Update,
    Reboot,
    AcceptRisk,
    ExportHistory,
    ViewScriptOutput,
    ManageMachines,
    ManageTags,
    ManageScripts,
    ManageRoles,
    ManageSettings,
    OperateServer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Administrator,
}

impl Role {
    pub const fn permissions(self) -> &'static [Permission] {
        match self {
            Self::Administrator => &[
                Permission::View,
                Permission::Update,
                Permission::Reboot,
                Permission::AcceptRisk,
                Permission::ExportHistory,
                Permission::ViewScriptOutput,
                Permission::ManageMachines,
                Permission::ManageTags,
                Permission::ManageScripts,
                Permission::ManageRoles,
                Permission::ManageSettings,
                Permission::OperateServer,
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_administrator_has_the_twelve_permissions() {
        let expected = [
            "view",
            "update",
            "reboot",
            "accept_risk",
            "export_history",
            "view_script_output",
            "manage_machines",
            "manage_tags",
            "manage_scripts",
            "manage_roles",
            "manage_settings",
            "operate_server",
        ];
        assert_eq!(json!(Role::Administrator.permissions()), json!(expected));
    }
}
