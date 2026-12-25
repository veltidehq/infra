//! Reads `api/openapi.yaml`: each operation, its access, the action of its History entry and the refusals that it names.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

/// The contract of this repository.
const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../api/openapi.yaml");

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];
const RESPONSES: &str = "#/components/responses/";

/// The twelve permissions of FR-19.
pub const PERMISSIONS: [&str; 12] = [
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

/// The `x-access` of one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// `public`, `signed_in` or one of `PERMISSIONS`.
    pub permission: String,
    pub limited_to_machines: bool,
    pub recent_sign_in: bool,
}

#[derive(Debug)]
pub struct Operation {
    /// In capital letters, as a request has it.
    pub method: String,
    /// The template of the address, for example `/api/v1/sessions/current`.
    pub path: String,
    pub access: Access,
    /// The `x-history` of a change: the action of its History entry. A `GET` has none.
    pub history: Option<String>,
    /// The description of each answer, which names its codes between backticks.
    answers: BTreeMap<u16, String>,
}

impl Operation {
    /// Says whether the contract names this code for this status of the operation.
    pub fn declares(&self, status: u16, code: &str) -> bool {
        let names_it = |text: &String| text.contains(&format!("`{code}`"));
        self.answers.get(&status).is_some_and(names_it)
    }
}

/// The text of the contract. It is read when the test runs, so that a missing file fails only the tests that need it.
pub fn file() -> Result<String, String> {
    std::fs::read_to_string(PATH).map_err(|error| format!("api/openapi.yaml: {error}"))
}

/// Each operation of a contract. Refuses a contract in which one operation declares less than the Server needs.
pub fn read(contract: &str) -> Result<Vec<Operation>, String> {
    let contract: Value = serde_yaml::from_str(contract)
        .map_err(|error| format!("the contract is not YAML: {error}"))?;
    if contract["security"] != json!([{"session": []}]) {
        return Err("the contract does not ask for a session by default".to_owned());
    }
    let paths = contract["paths"]
        .as_object()
        .ok_or("the contract has no paths")?;
    let mut operations = Vec::new();
    for (path, item) in paths {
        let item = item.as_object().ok_or(format!("{path} is not a map"))?;
        let methods = item
            .iter()
            .filter(|(key, _)| METHODS.contains(&key.as_str()));
        for (method, operation) in methods {
            let method = method.to_ascii_uppercase();
            let in_operation = |problem| format!("{method} {path}: {problem}");
            let access = access(&operation["x-access"]).map_err(in_operation)?;
            security(operation, &access).map_err(in_operation)?;
            operations.push(Operation {
                access,
                history: history(&contract, &method, operation).map_err(in_operation)?,
                answers: answers(&contract, operation).map_err(in_operation)?,
                path: path.clone(),
                method,
            });
        }
    }
    if operations.is_empty() {
        return Err("the contract has no operations".to_owned());
    }
    Ok(operations)
}

/// Only the values that the Server can enforce pass. A later story adds a value here and in the Server together.
fn access(declared: &Value) -> Result<Access, String> {
    let declared = declared.as_object().ok_or("no x-access")?;
    let known = ["permission", "limited_to_machines", "recent_sign_in"];
    if let Some(unknown) = declared.keys().find(|key| !known.contains(&key.as_str())) {
        return Err(format!("x-access has the unknown field {unknown}"));
    }
    let permission = declared
        .get("permission")
        .ok_or("x-access has no permission")?;
    let permission = permission.as_str().ok_or("permission is not a word")?;
    let is_known =
        ["public", "signed_in"].contains(&permission) || PERMISSIONS.contains(&permission);
    if !is_known {
        return Err(format!("x-access has the unknown permission {permission}"));
    }
    let limited_to_machines = truth(declared, "limited_to_machines")?;
    if limited_to_machines {
        // NOTE: the first story with an operation about Machines adds the scope of AD-17, then removes this refusal.
        return Err("the Server cannot enforce limited_to_machines yet".to_owned());
    }
    let recent_sign_in = truth(declared, "recent_sign_in")?;
    if permission == "public" && recent_sign_in {
        return Err("a public operation has nobody with a recent sign-in".to_owned());
    }
    Ok(Access {
        permission: permission.to_owned(),
        limited_to_machines,
        recent_sign_in,
    })
}

/// `security: []` says "no session" to each other reader of the contract, so it must agree with `x-access`.
fn security(operation: &Value, access: &Access) -> Result<(), String> {
    let is_open = match operation.get("security") {
        None => false,
        Some(security) if *security == json!([]) => true,
        Some(_) => return Err("an operation can only have `security: []`".to_owned()),
    };
    match (access.permission == "public", is_open) {
        (true, false) => Err("a public operation needs `security: []`".to_owned()),
        (false, true) => Err("`security: []` is only for a public operation".to_owned()),
        _ => Ok(()),
    }
}

/// Each value of `HistoryAction`: the changes that Infra records, also the ones that are no operation.
pub fn history_actions(contract: &str) -> Result<Vec<String>, String> {
    let contract: Value = serde_yaml::from_str(contract)
        .map_err(|error| format!("the contract is not YAML: {error}"))?;
    let actions = actions(&contract)?;
    Ok(actions.into_iter().map(str::to_owned).collect())
}

/// Each `person` of `HistoryEntry`: who an entry can name.
pub fn history_persons(contract: &str) -> Result<Vec<String>, String> {
    let contract: Value = serde_yaml::from_str(contract)
        .map_err(|error| format!("the contract is not YAML: {error}"))?;
    let persons = &contract["components"]["schemas"]["HistoryEntry"]["properties"]["person"];
    let persons = words(&persons["enum"]).ok_or("the contract has no person of a HistoryEntry")?;
    Ok(persons.into_iter().map(str::to_owned).collect())
}

fn actions(contract: &Value) -> Result<Vec<&str>, String> {
    let actions = &contract["components"]["schemas"]["HistoryAction"]["enum"];
    words(actions).ok_or("the contract has no HistoryAction".to_owned())
}

/// The words of an `enum`. `None` when it is missing or empty, or when a value is not a word.
fn words(list: &Value) -> Option<Vec<&str>> {
    let list = list.as_array().filter(|list| !list.is_empty())?;
    list.iter().map(Value::as_str).collect()
}

/// Each operation that is not a `GET` changes something, so it names the action of its entry. A `GET` names none.
fn history(contract: &Value, method: &str, operation: &Value) -> Result<Option<String>, String> {
    let declared = operation.get("x-history");
    if method == "GET" {
        return declared.map_or(Ok(None), |_| Err("a GET has no x-history".to_owned()));
    }
    let action = declared.ok_or("no x-history")?;
    let action = action.as_str().ok_or("x-history is not one word")?;
    if !actions(contract)?.contains(&action) {
        return Err(format!("x-history has the unknown action {action}"));
    }
    Ok(Some(action.to_owned()))
}

fn truth(declared: &Map<String, Value>, name: &str) -> Result<bool, String> {
    let value = declared
        .get(name)
        .ok_or(format!("x-access has no {name}"))?;
    let truth = value
        .as_bool()
        .ok_or(format!("{name} is not true or false"))?;
    Ok(truth)
}

fn answers(contract: &Value, operation: &Value) -> Result<BTreeMap<u16, String>, String> {
    let responses = operation["responses"].as_object().ok_or("no responses")?;
    let mut answers = BTreeMap::new();
    for (status, response) in responses {
        let shared = response["$ref"].as_str().map(|address| {
            let name = address.strip_prefix(RESPONSES).unwrap_or_default();
            &contract["components"]["responses"][name]
        });
        let description = shared.unwrap_or(response)["description"].as_str();
        let description = description.ok_or(format!("the answer {status} has no description"))?;
        let status = status
            .parse()
            .map_err(|_| format!("{status} is no status"))?;
        answers.insert(status, description.to_owned());
    }
    Ok(answers)
}
